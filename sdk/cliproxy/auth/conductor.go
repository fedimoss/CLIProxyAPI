package auth

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

// ProviderExecutor 定义 Manager 执行提供商调用所需的契约接口。
type ProviderExecutor interface {
	// Identifier 返回此执行器处理的提供商标识键。
	Identifier() string
	// Execute 处理非流式执行并返回提供商响应数据。
	Execute(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error)
	// ExecuteStream 处理流式执行并返回包含上游响应头和提供商数据块通道的 StreamResult。
	ExecuteStream(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error)
	// Refresh 尝试刷新提供商凭证并返回更新后的认证状态。
	Refresh(ctx context.Context, auth *Auth) (*Auth, error)
	// CountTokens 返回给定请求的令牌数量。
	CountTokens(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error)
	// HttpRequest 向给定的 HTTP 请求注入提供商凭证并执行请求。调用者在响应非空时必须关闭响应体。
	HttpRequest(ctx context.Context, auth *Auth, req *http.Request) (*http.Response, error)
}

// RequestAuthPreparer lets an executor update missing auth metadata immediately
// before a request. Manager serializes and persists returned updates.
type RequestAuthPreparer interface {
	ShouldPrepareRequestAuth(auth *Auth) bool
	PrepareRequestAuth(ctx context.Context, auth *Auth) (*Auth, error)
}

// ExecutionSessionCloser allows executors to release per-session runtime resources.

type ExecutionSessionCloser interface {
	CloseExecutionSession(sessionID string)
}

const (
	homeAuthCountMetadataKey = "__cliproxy_home_auth_count"
	// CloseAllExecutionSessionsID asks an executor to release all active execution sessions.
	// Executors that do not support this marker may ignore it.

	CloseAllExecutionSessionsID = "__all_execution_sessions__"
)

// RefreshEvaluator 允许运行时状态覆盖刷新决策。
type RefreshEvaluator interface {
	ShouldRefresh(now time.Time, auth *Auth) bool
}

const (
	refreshCheckInterval                     = 10 * time.Minute // 无任何刷新信息时的最后兜底
	refreshMaxConcurrency                    = 16
	refreshPendingBackoff                    = time.Minute
	refreshFailureBackoff                    = 5 * time.Minute
	refreshIneffectiveBackoff                = 30 * time.Second
	healthProbeTimeout                       = 15 * time.Second
	healthProbeMaxGap                        = 2 * time.Minute
	healthProbeMaxWorkers                    = internalconfig.DefaultOAuthHealthProbeMaxWorkers
	quotaBackoffBase                         = time.Second
	quotaBackoffMax                          = 30 * time.Minute
	healthProbeMinimumRemainingWeeklyPercent = 90
	codexHealthProbeUserAgent                = "codex_cli_rs/0.76.0 (Debian 13.0.0; x86_64) WindowsTerminal"
	healthProbePersistTimeout                = 5 * time.Second
)

// Result 捕获执行结果，用于调整认证状态。
type Result struct {
	// AuthID 引用产生此结果的认证条目。
	AuthID string
	// Provider 为方便触发钩子而复制的提供商标识。
	Provider string
	// Model 是请求中使用的上游模型标识符。
	Model string
	// RouteModel is the requested logical route model before alias resolution.
	RouteModel string
	// Success marks whether the execution succeeded.
	Success bool
	// RetryAfter 携带提供商提供的重试提示（如 429 retryDelay）。
	RetryAfter *time.Duration
	// CredentialScope indicates that the failure affects the whole credential across models (e.g. Anthropic 5h/7d unified limits).
	CredentialScope bool
	// Error describes the failure when Success is false.
	Error *Error
	// Options carries execution request options (headers, metadata, etc.) for result tracking.
	Options cliproxyexecutor.Options
	// SkipQuotaObservation reports that this result must not replace the last
	// observed watermark. Count-tokens requests reuse the credential but are not
	// generation traffic; their response headers are not a generation snapshot.
	SkipQuotaObservation bool
}

// Selector 为执行选择一个认证候选者。
type Selector interface {
	Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error)
}

// Hook 捕获生命周期回调，用于观察认证状态变更。
type PluginScheduler interface {
	PickAuth(context.Context, pluginapi.SchedulerPickRequest) (pluginapi.SchedulerPickResponse, bool, error)
}

// PluginSchedulerAcrossPriorities is an optional interface implemented by schedulers
// that opt into receiving candidates across all priority tiers.
type PluginSchedulerAcrossPriorities interface {
	SchedulerWantsAcrossPriorities() bool
}

type pluginSchedulerState interface {
	HasScheduler() bool
}

// StoppableSelector is an optional interface for selectors that hold resources.
// Selectors that implement this interface will have Stop called during shutdown.
type StoppableSelector interface {
	Selector
	Stop()
}

// Hook captures lifecycle callbacks for observing auth changes.
type Hook interface {
	// OnAuthRegistered 在新认证注册时触发。
	OnAuthRegistered(ctx context.Context, auth *Auth)
	// OnAuthUpdated 在已有认证状态变更时触发。
	OnAuthUpdated(ctx context.Context, auth *Auth)
	// OnResult 在记录执行结果时触发。
	OnResult(ctx context.Context, result Result)
}

// NoopHook 提供可选的钩子默认实现。
type NoopHook struct{}

// OnAuthRegistered 实现 Hook 接口。
func (NoopHook) OnAuthRegistered(context.Context, *Auth) {}

// OnAuthUpdated 实现 Hook 接口。
func (NoopHook) OnAuthUpdated(context.Context, *Auth) {}

// OnResult 实现 Hook 接口。
func (NoopHook) OnResult(context.Context, Result) {}

// ResultPolicy allows inspecting and mutating an execution result before in-memory quota mutations,
// cooldown persistence, and scheduler/registry publishing.
// Implementations of ResultPolicy must be safe for concurrent use by multiple goroutines.
type ResultPolicy interface {
	ApplyResultPolicy(ctx context.Context, result Result) Result
}

// ResultPolicyFunc enables using a plain function as a ResultPolicy.
type ResultPolicyFunc func(ctx context.Context, result Result) Result

// ApplyResultPolicy calls f(ctx, result).
func (f ResultPolicyFunc) ApplyResultPolicy(ctx context.Context, result Result) Result {
	return f(ctx, result)
}

type resultPolicyHolder struct {
	policy ResultPolicy
}

// Manager orchestrates auth lifecycle, selection, execution, and persistence.
type Manager struct {
	store                     Store
	cooldownStore             CooldownStateStore
	pendingCooldownStateStore CooldownStateStore
	executors                 map[string]ProviderExecutor
	selector                  Selector
	hook                      Hook
	resultPolicy              atomic.Pointer[resultPolicyHolder]
	mu                        sync.RWMutex
	selectorMu                sync.Mutex
	configCooldownMu          sync.Mutex
	auths                     map[string]*Auth
	// inactiveAuths keeps non-routable auth snapshots so their state remains queryable.
	inactiveAuths map[string]*Auth
	authEpochs    map[string]uint64
	scheduler     *authScheduler
	// pluginScheduler runs outside m.mu before falling back to native selection.
	pluginScheduler PluginScheduler
	// homeRuntimeAuths caches auths returned by Home so websocket sessions can
	// reuse an established upstream credential without dispatching every turn.
	homeRuntimeAuths map[string]map[string]*Auth
	// homeRuntimeAuthOwners prevents a stale selection from clearing a replacement auth.
	homeRuntimeAuthOwners map[string]map[string]*HomeDispatchSelection
	// homeSessionSelections owns retained Home selections for websocket sessions.
	homeSessionSelections map[string]map[homeSessionSelectionKey]*HomeDispatchSelection
	homeSessionLocks      sync.Map
	homeSessionAliases    homeSessionAliasCache
	// providerOffsets tracks per-model provider rotation state for multi-provider routing.

	providerOffsets             map[string]int
	homeDispatchBundle          atomic.Pointer[HomeDispatchBundle]
	homeInFlightPublisherConfig atomic.Pointer[HomeInFlightPublisherConfig]

	// Retry 控制请求重试行为。
	requestRetry        atomic.Int32
	maxRetryCredentials atomic.Int32
	maxRetryInterval    atomic.Int64

	// oauthModelAlias 存储全局 OAuth 模型别名映射（别名 -> 上游名称），按键值通道索引。
	oauthModelAlias atomic.Value

	// apiKeyModelAlias 缓存 API 密钥认证已解析的模型别名映射。
	// 以 auth.ID 为键，值为 alias(小写) -> 上游模型（包含后缀）。
	apiKeyModelAlias atomic.Value

	// apiKeyModelRouting atomically publishes per-auth aliases and configured capabilities.
	apiKeyModelRouting atomic.Value

	// modelPoolOffsets 跟踪每个认证的别名池轮转状态。
	modelPoolOffsets map[string]int

	// runtimeConfig 存储最新的应用配置，用于请求时决策。
	// 在 NewManager 中初始化；首次 Store() 之前不可调用 Load()。
	runtimeConfig atomic.Value

	// 由宿主注入的可选 HTTP RoundTripper 提供器。
	rtProvider RoundTripperProvider

	// Auto refresh state
	refreshCancel   context.CancelFunc
	refreshLoop     *authAutoRefreshLoop
	healthSemaphore atomic.Value
	healthProbeAt   sync.Map
	healthProbeBusy sync.Map

	requestPrepareLocks sync.Map
	// refreshLocks serializes credential refresh per auth ID so concurrent
	// 401 recoveries and auto-refresh workers do not race the same refresh_token.
	refreshLocks sync.Map
	// persistLocks serializes disk persistence per auth ID and guards against out-of-order writes.
	persistLocks sync.Map
}

// NewManager 使用可选的自定义选择器和钩子构造管理器。
func NewManager(store Store, selector Selector, hook Hook) *Manager {
	if selector == nil {
		selector = &RoundRobinSelector{}
	}
	if hook == nil {
		hook = NoopHook{}
	}
	manager := &Manager{
		store:                 store,
		executors:             make(map[string]ProviderExecutor),
		selector:              selector,
		hook:                  hook,
		auths:                 make(map[string]*Auth),
		inactiveAuths:         make(map[string]*Auth),
		authEpochs:            make(map[string]uint64),
		homeRuntimeAuths:      make(map[string]map[string]*Auth),
		homeRuntimeAuthOwners: make(map[string]map[string]*HomeDispatchSelection),
		homeSessionSelections: make(map[string]map[homeSessionSelectionKey]*HomeDispatchSelection),
		providerOffsets:       make(map[string]int),
		modelPoolOffsets:      make(map[string]int),
		healthSemaphore: func() atomic.Value {
			v := atomic.Value{}
			v.Store(make(chan struct{}, internalconfig.DefaultOAuthHealthProbeMaxWorkers))
			return v
		}(),
	}
	// atomic.Value 要求初始值非 nil。
	manager.runtimeConfig.Store(&internalconfig.Config{})
	manager.apiKeyModelAlias.Store(apiKeyModelAliasTable(nil))
	manager.apiKeyModelRouting.Store(&apiKeyModelRoutingSnapshot{config: &internalconfig.Config{}})
	defaultInFlightConfig, errInFlightConfig := HomeInFlightPublisherConfigFromConfig(internalconfig.DefaultCredentialInFlightConfig())
	if errInFlightConfig == nil {
		manager.ApplyHomeInFlightPublisherConfig(defaultInFlightConfig)
	}
	manager.scheduler = newAuthScheduler(selector)
	return manager
}

func (m *Manager) setHealthProbeWorkers(workers int) {
	if m == nil {
		return
	}
	if workers <= 0 {
		workers = internalconfig.DefaultOAuthHealthProbeMaxWorkers
	}
	m.healthSemaphore.Store(make(chan struct{}, workers))
}

func (m *Manager) oauthHealthProbeMinRemainingWeeklyPercent() int {
	if m == nil {
		return internalconfig.DefaultOAuthHealthProbeMinRemainingWeeklyPercent
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil {
		return internalconfig.DefaultOAuthHealthProbeMinRemainingWeeklyPercent
	}
	return cfg.OAuthHealthProbeMinRemainingWeeklyPercent()
}

// HomeEnabled reports whether the home control plane integration is enabled in the runtime config.
func (m *Manager) HomeEnabled() bool {
	if m == nil {
		return false
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	return cfg != nil && cfg.Home.Enabled
}

// RoundTripperProvider 定义了每个认证的 HTTP 传输层的最小提供器接口。
type RoundTripperProvider interface {
	RoundTripperFor(auth *Auth) http.RoundTripper
}

// SetResultPolicy sets an execution result policy invoked before in-memory quota mutations and persistence.
func (m *Manager) SetResultPolicy(policy ResultPolicy) {
	if m == nil {
		return
	}
	if policy == nil {
		m.resultPolicy.Store(nil)
		return
	}
	m.resultPolicy.Store(&resultPolicyHolder{policy: policy})
}

// ResultPolicy returns the current execution result policy, or nil if none is configured.
func (m *Manager) ResultPolicy() ResultPolicy {
	if m == nil {
		return nil
	}
	holder := m.resultPolicy.Load()
	if holder == nil {
		return nil
	}
	return holder.policy
}
