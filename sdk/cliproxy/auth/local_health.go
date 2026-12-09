package auth

import (
	"context"
	"net/http"
	"time"

	log "github.com/sirupsen/logrus"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// RoundTripperProvider defines a minimal provider of per-auth HTTP transports.
type RoundTripperProvider interface {
	RoundTripperFor(auth *Auth) http.RoundTripper
}

const (
	healthProbeTimeout        = 15 * time.Second
	healthProbeMaxGap         = 2 * time.Minute
	healthProbePersistTimeout = 5 * time.Second
	codexHealthProbeUserAgent = "codex_cli_rs/0.76.0 (Debian 13.0.0; x86_64) WindowsTerminal"
)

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

func (m *Manager) authByIDLocked(id string) (*Auth, bool) {
	if m == nil || id == "" {
		return nil, false
	}
	auth, ok := m.auths[id]
	if !ok || auth == nil {
		return nil, false
	}
	return auth, true
}

func (m *Manager) storeAuthLocked(auth *Auth) {
	if m == nil || auth == nil || auth.ID == "" {
		return
	}
	if m.auths == nil {
		m.auths = make(map[string]*Auth)
	}
	m.auths[auth.ID] = auth
}

func (m *Manager) snapshotKnownAuths() []*Auth {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Auth, 0, len(m.auths))
	for _, auth := range m.auths {
		if auth == nil {
			continue
		}
		out = append(out, auth.Clone())
	}
	return out
}

// ListAll returns every registered credential, including disabled ones.
func (m *Manager) ListAll() []*Auth {
	return m.List()
}

// SetHook replaces the primary lifecycle hook and returns the previous hook.
func (m *Manager) SetHook(hook Hook) Hook {
	if m == nil {
		return nil
	}
	if hook == nil {
		hook = NoopHook{}
	}
	if m.hook == nil {
		m.hook = &hookChain{primary: hook}
		return NoopHook{}
	}
	m.hook.mu.Lock()
	previous := m.hook.primary
	m.hook.primary = hook
	m.hook.mu.Unlock()
	if previous == nil {
		return NoopHook{}
	}
	return previous
}

// Hook returns the active lifecycle hook chain.
func (m *Manager) Hook() Hook {
	if m == nil || m.hook == nil {
		return NoopHook{}
	}
	return m.hook
}

// StartAutoRefreshLocal starts the standard refresh loop plus the periodic OAuth
// health probe used by the local database-backed deployment.
func (m *Manager) StartAutoRefreshLocal(parent context.Context, interval time.Duration) {
	if m == nil {
		return
	}
	if parent == nil {
		parent = context.Background()
	}
	m.StartAutoRefresh(parent, interval)
	if interval <= 0 {
		interval = refreshCheckInterval
	}

	probeCtx, cancelProbe := context.WithCancel(parent)
	m.mu.Lock()
	if m.healthProbeCancel != nil {
		m.healthProbeCancel()
	}
	m.healthProbeCancel = cancelProbe
	m.mu.Unlock()

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		m.checkAuthHealthProbesLocal(probeCtx)
		for {
			select {
			case <-probeCtx.Done():
				return
			case <-ticker.C:
				m.checkAuthHealthProbesLocal(probeCtx)
			}
		}
	}()
}

func (m *Manager) refreshAuthForHealthProbe(ctx context.Context, id string) (*Auth, bool) {
	m.mu.RLock()
	auth, ok := m.authByIDLocked(id)
	var exec ProviderExecutor
	if ok && auth != nil {
		exec = m.executors[executorKeyFromAuth(auth)]
	}
	m.mu.RUnlock()

	if auth == nil || exec == nil {
		return nil, false
	}

	cloned := auth.Clone()
	updated, err := exec.Refresh(ctx, cloned)
	if err != nil {
		log.Debugf("health probe refresh failed for %s %s: %v", auth.Provider, auth.ID, err)
		return auth.Clone(), false
	}
	if updated == nil {
		updated = cloned
	}
	if updated.Runtime == nil {
		updated.Runtime = auth.Runtime
	}
	now := time.Now()
	updated.LastRefreshedAt = now
	updated.NextRefreshAfter = time.Time{}
	updated.LastError = nil
	updated.UpdatedAt = now
	if _, errUpdate := m.Update(ctx, updated); errUpdate != nil {
		log.Debugf("health probe update failed for %s %s: %v", auth.Provider, auth.ID, errUpdate)
	}
	fresh, ok := m.GetByID(id)
	return fresh, ok
}
