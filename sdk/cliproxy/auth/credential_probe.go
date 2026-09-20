package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/registry"
	log "github.com/sirupsen/logrus"
)

// The periodic credential probe re-examines parked credentials (status 3) and either returns
// them to routing or escalates them to status 2:
//
//   - Every provider is re-checked by refreshing its credential, which is the one liveness
//     signal all executors implement.
//   - Providers that publish a usage endpoint additionally report a weekly quota window; a
//     credential whose window is still exhausted (or missing) stays parked.
//   - A failed probe never disables a credential on its own (status 2 requires an explicit
//     upstream verdict), so a network hiccup cannot take an account out permanently.

// credentialProbeState tracks the probe schedule for a single credential.
type credentialProbeState struct {
	lastAttempt time.Time
	inFlight    bool
	// consecutiveFailures drives the backoff for credentials whose probe keeps failing, so a
	// permanently broken account is not re-probed every interval forever.
	consecutiveFailures int
	nextAttempt         time.Time
}

// probeBackoff returns how long to wait before re-probing after consecutiveFailed probes.
func probeBackoff(interval time.Duration, consecutiveFailed int) time.Duration {
	if consecutiveFailed <= 0 {
		return 0
	}
	if interval <= 0 {
		interval = refreshCheckInterval
	}
	backoff := interval
	for i := 1; i < consecutiveFailed && backoff < 4*time.Hour; i++ {
		backoff *= 2
	}
	if maxBackoff := 4 * time.Hour; backoff > maxBackoff {
		backoff = maxBackoff
	}
	return backoff
}

// authHealthProbeSpec describes the optional usage request a provider publishes for a credential.
type authHealthProbeSpec struct {
	Method  string
	URL     string
	Headers http.Header
}

// providerUsageProbeSpec returns the usage request for providers whose usage endpoint the
// backend knows. Providers without an entry are re-checked through their credential refresh only.
func providerUsageProbeSpec(auth *Auth) (*authHealthProbeSpec, bool) {
	if auth == nil {
		return nil, false
	}
	switch strings.ToLower(strings.TrimSpace(auth.Provider)) {
	case "codex":
		return codexUsageProbeSpec(auth)
	default:
		return nil, false
	}
}

// codexUsageProbeSpec builds the ChatGPT usage request, which reports the weekly quota window.
func codexUsageProbeSpec(auth *Auth) (*authHealthProbeSpec, bool) {
	baseURL := ""
	if auth.Attributes != nil {
		baseURL = strings.TrimSpace(auth.Attributes["base_url"])
	}
	if baseURL == "" {
		baseURL = "https://chatgpt.com/backend-api/codex"
	}
	baseURL = strings.TrimRight(baseURL, "/")
	if strings.HasSuffix(strings.ToLower(baseURL), "/codex") {
		baseURL = baseURL[:len(baseURL)-len("/codex")]
	}
	if baseURL == "" {
		return nil, false
	}
	headers := http.Header{
		"Accept":     {"application/json"},
		"User-Agent": {codexHealthProbeUserAgent},
	}
	if accountID := codexAccountID(auth); accountID != "" {
		headers.Set("Chatgpt-Account-Id", accountID)
	}
	return &authHealthProbeSpec{
		Method:  http.MethodGet,
		URL:     baseURL + "/wham/usage",
		Headers: headers,
	}, true
}

func codexAccountID(auth *Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		if accountID, ok := auth.Metadata["account_id"].(string); ok {
			if trimmed := strings.TrimSpace(accountID); trimmed != "" {
				return trimmed
			}
		}
	}
	if auth.Attributes != nil {
		return strings.TrimSpace(auth.Attributes["account_id"])
	}
	return ""
}

// probeableCredential reports whether the periodic probe covers this credential: parked OAuth
// credentials only. API-key credentials have no refresh lifecycle, and healthy credentials are
// left alone — they leave status 1 through execution results, not through probing.
func probeableCredential(auth *Auth) bool {
	if auth == nil || isAPIKeyAuth(auth) {
		return false
	}
	return DBStatusForAuth(auth) == DBStatusQuotaLimited
}

// checkAuthHealthProbesLocal re-checks every parked credential once per interval. It is driven by
// the auto-refresh ticker.
func (m *Manager) checkAuthHealthProbesLocal(ctx context.Context) {
	if m == nil {
		return
	}
	pending := make([]*Auth, 0)
	now := time.Now()
	for _, auth := range m.snapshotKnownAuths() {
		if !probeableCredential(auth) {
			continue
		}
		if !m.credentialProbeDue(auth.ID, now) {
			continue
		}
		pending = append(pending, auth)
	}
	if len(pending) == 0 {
		return
	}
	log.Infof("credential probe started for %d parked credential(s)", len(pending))
	for _, auth := range pending {
		go m.runCredentialProbeWithLimitLocal(ctx, auth.ID)
	}
}

// credentialProbeDue reports whether the credential may be probed now: not already in flight, past
// the repeat gap and past its backoff window.
func (m *Manager) credentialProbeDue(authID string, now time.Time) bool {
	state := m.credentialProbeStateFor(authID)
	if state == nil {
		return false
	}
	m.probeMu.Lock()
	defer m.probeMu.Unlock()
	if state.inFlight {
		return false
	}
	if !state.nextAttempt.IsZero() && now.Before(state.nextAttempt) {
		return false
	}
	return now.Sub(state.lastAttempt) >= healthProbeMaxGap
}

// credentialProbeStateFor returns (creating if needed) the probe state for an auth ID.
func (m *Manager) credentialProbeStateFor(authID string) *credentialProbeState {
	authID = strings.TrimSpace(authID)
	if m == nil || authID == "" {
		return nil
	}
	m.probeMu.Lock()
	defer m.probeMu.Unlock()
	if m.probeStates == nil {
		m.probeStates = make(map[string]*credentialProbeState)
	}
	state, ok := m.probeStates[authID]
	if !ok || state == nil {
		state = &credentialProbeState{}
		m.probeStates[authID] = state
	}
	return state
}

// forgetCredentialProbe drops the probe bookkeeping for an auth that is gone or healthy again.
func (m *Manager) forgetCredentialProbe(authID string) {
	authID = strings.TrimSpace(authID)
	if m == nil || authID == "" {
		return
	}
	m.probeMu.Lock()
	delete(m.probeStates, authID)
	m.probeMu.Unlock()
}

// runCredentialProbeWithLimitLocal probes one credential under the shared concurrency limit.
func (m *Manager) runCredentialProbeWithLimitLocal(ctx context.Context, authID string) {
	authID = strings.TrimSpace(authID)
	if m == nil || authID == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !m.beginCredentialProbe(authID, time.Now()) {
		return
	}
	defer m.finishCredentialProbe(authID)

	semaphore, _ := m.healthSemaphore.Load().(chan struct{})
	if semaphore == nil {
		m.runCredentialProbeLocal(ctx, authID)
		return
	}
	select {
	case semaphore <- struct{}{}:
		defer func(ch chan struct{}) { <-ch }(semaphore)
	case <-ctx.Done():
		return
	}
	m.runCredentialProbeLocal(ctx, authID)
}

// beginCredentialProbe marks a probe as in flight and reports whether it may run.
func (m *Manager) beginCredentialProbe(authID string, now time.Time) bool {
	state := m.credentialProbeStateFor(authID)
	if state == nil {
		return false
	}
	m.probeMu.Lock()
	if state.inFlight {
		m.probeMu.Unlock()
		return false
	}
	auth, ok := m.GetByID(authID)
	if !ok || !probeableCredential(auth) {
		m.probeMu.Unlock()
		return false
	}
	state.inFlight = true
	m.probeMu.Unlock()
	return true
}

// finishCredentialProbe clears the in-flight marker and records the attempt outcome.
func (m *Manager) finishCredentialProbe(authID string) {
	state := m.credentialProbeStateFor(authID)
	if state == nil {
		return
	}
	m.probeMu.Lock()
	state.inFlight = false
	state.lastAttempt = time.Now()
	m.probeMu.Unlock()
}

// recordCredentialProbeFailure schedules the next attempt with a backoff.
func (m *Manager) recordCredentialProbeFailure(authID string, interval time.Duration) {
	state := m.credentialProbeStateFor(authID)
	if state == nil {
		return
	}
	m.probeMu.Lock()
	state.consecutiveFailures++
	state.nextAttempt = time.Now().Add(probeBackoff(interval, state.consecutiveFailures))
	m.probeMu.Unlock()
}

// recordCredentialProbeSuccess clears the backoff.
func (m *Manager) recordCredentialProbeSuccess(authID string) {
	state := m.credentialProbeStateFor(authID)
	if state == nil {
		return
	}
	m.probeMu.Lock()
	state.consecutiveFailures = 0
	state.nextAttempt = time.Time{}
	m.probeMu.Unlock()
}

// runCredentialProbeLocal re-checks one credential: refresh it, then read whatever quota window
// the provider publishes, and apply the resulting verdict.
func (m *Manager) runCredentialProbeLocal(parent context.Context, authID string) {
	if m == nil {
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	auth, ok := m.GetByID(authID)
	if !ok || !probeableCredential(auth) {
		m.forgetCredentialProbe(authID)
		return
	}
	interval := m.oauthHealthProbeInterval()

	refreshCtx, cancelRefresh := context.WithTimeout(context.Background(), credentialProbeRefreshTimeout)
	refreshed, refreshedOK := m.refreshAuthForHealthProbe(refreshCtx, authID)
	cancelRefresh()
	if !refreshedOK || refreshed == nil {
		// The credential could not be refreshed; keep it parked and back off. A refresh failure
		// is not an explicit upstream verdict, so it never disables the credential.
		m.recordCredentialProbeFailure(authID, interval)
		log.Debugf("credential probe: refresh failed for %s (%s), staying parked", auth.Provider, authID)
		return
	}
	auth = refreshed

	probeCtx, cancelProbe := context.WithTimeout(parent, healthProbeTimeout)
	defer cancelProbe()
	signal, observed := m.observeCredentialUsage(probeCtx, auth)
	if probeCtx.Err() != nil && errors.Is(probeCtx.Err(), context.Canceled) {
		// A cancelled probe (config reload restarting the loop) says nothing about the credential.
		log.Debugf("credential probe cancelled for %s (%s)", auth.Provider, authID)
		return
	}

	if verdict, ok := verdictForSignal(signal); ok {
		// The probe itself worked, so it is not a probe failure whether the credential stays
		// parked (still limited) or comes back.
		m.recordCredentialProbeSuccess(authID)
		m.applyProbeVerdict(probeCtx, auth, verdict)
		return
	}

	// No explicit verdict: the credential refreshed successfully, so it is usable again.
	// A usage endpoint that failed to answer does not keep a working credential out of routing.
	if observed {
		log.Debugf("credential probe: usage observation carried no verdict for %s (%s), recovering", auth.Provider, authID)
	} else {
		log.Debugf("credential probe: no usage endpoint for %s (%s), recovering on refresh", auth.Provider, authID)
	}
	m.applyProbeVerdict(probeCtx, auth, healthyCredentialVerdict())
	m.recordCredentialProbeSuccess(authID)
}

// applyProbeVerdict writes the verdict and publishes the change: models are unregistered when the
// credential leaves routing, and re-registered (through the hook) when it returns.
func (m *Manager) applyProbeVerdict(ctx context.Context, auth *Auth, verdict CredentialVerdict) {
	if auth == nil {
		return
	}
	previous := DBStatusForAuth(auth)
	snapshot := m.applyCredentialVerdict(ctx, auth.ID, verdict)
	if snapshot == nil {
		return
	}
	if state := NormalizeDBStatus(verdict.State); state != DBStatusActive {
		registry.GetGlobalRegistry().UnregisterClient(auth.ID)
	}
	if m.scheduler != nil {
		m.scheduler.upsertAuth(snapshot)
	}
	if DBStatusForAuth(snapshot) != previous {
		log.Infof("credential probe: %s (%s) moved from status %d to %d (%s)",
			snapshot.Provider, snapshot.ID, previous, DBStatusForAuth(snapshot), strings.TrimSpace(verdict.Reason))
	}
	m.hook.OnAuthUpdated(ctx, snapshot)
}

// observeCredentialUsage performs the provider's usage request when it has one, classifying the
// response into a credential signal. observed reports whether a provider usage endpoint answered
// at all; when it is false the caller falls back to the refresh outcome.
func (m *Manager) observeCredentialUsage(ctx context.Context, auth *Auth) (CredentialSignal, bool) {
	spec, ok := providerUsageProbeSpec(auth)
	if !ok || spec == nil {
		return CredentialSignal{Kind: CredentialSignalNone, WeeklyRemainingPercent: -1}, false
	}
	statusCode, body, errProbe := m.executeAuthHealthProbeLocal(ctx, auth, spec)
	if errProbe != nil {
		log.Debugf("credential probe: usage request failed for %s (%s): %v", auth.Provider, auth.ID, errProbe)
		return CredentialSignal{Kind: CredentialSignalNone, WeeklyRemainingPercent: -1}, false
	}
	return classifyCredentialResponse(statusCode, body, m.oauthHealthProbeMinRemainingWeeklyPercent()), true
}

// executeAuthHealthProbeLocal runs one usage request through the credential's own transport.
func (m *Manager) executeAuthHealthProbeLocal(ctx context.Context, auth *Auth, spec *authHealthProbeSpec) (int, string, error) {
	if m == nil || auth == nil || spec == nil {
		return 0, "", &Error{Code: "auth_not_found", Message: "auth is nil"}
	}
	method := strings.TrimSpace(spec.Method)
	if method == "" {
		method = http.MethodGet
	}
	req, errReq := http.NewRequestWithContext(ctx, method, spec.URL, nil)
	if errReq != nil {
		return 0, "", errReq
	}
	if spec.Headers != nil {
		req.Header = spec.Headers.Clone()
	}
	if strings.TrimSpace(req.Header.Get("Accept")) == "" {
		req.Header.Set("Accept", "application/json")
	}
	resp, errDo := m.HttpRequest(ctx, auth, req)
	if errDo != nil {
		return 0, "", errDo
	}
	if resp == nil {
		return 0, "", &Error{Code: "probe_failed", Message: "usage probe returned nil response"}
	}
	defer func() {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()
	body, errRead := io.ReadAll(resp.Body)
	if errRead != nil {
		return 0, "", errRead
	}
	return resp.StatusCode, strings.TrimSpace(string(body)), nil
}

// oauthHealthProbeInterval returns the configured probe interval.
func (m *Manager) oauthHealthProbeInterval() time.Duration {
	if m == nil {
		return defaultCredentialProbeInterval
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	if cfg == nil {
		return defaultCredentialProbeInterval
	}
	return cfg.OAuthHealthProbeInterval()
}

const (
	// credentialProbeRefreshTimeout bounds credential acquisition during a probe. The probe
	// performs no other request at a fixed deadline.
	credentialProbeRefreshTimeout = 10 * time.Second
	// defaultCredentialProbeInterval is used when the runtime config is unavailable.
	defaultCredentialProbeInterval = 15 * time.Minute
)

// detachedPersistContext detaches persistence from the caller's context so a cancelled probe or a
// finished request can still flush the credential state.
func detachedPersistContext(ctx context.Context) (context.Context, context.CancelFunc) {
	persistCtx, cancel := context.WithTimeout(context.Background(), healthProbePersistTimeout)
	if shouldSkipPersist(ctx) {
		persistCtx = WithSkipPersist(persistCtx)
	}
	return persistCtx, cancel
}
