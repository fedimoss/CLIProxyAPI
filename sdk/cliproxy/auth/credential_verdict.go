package auth

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// CredentialVerdict is a state decision for one credential.
//
// Verdicts are produced from a CredentialSignal (upstream response) or from a probe outcome,
// and are applied through applyCredentialVerdict, which is the only place that mutates
// Auth.DBStatus outside the management toggle helpers in status.go.
type CredentialVerdict struct {
	// State is one of DBStatusActive, DBStatusDisabled or DBStatusQuotaLimited.
	State int
	// Reason is persisted as the credential's error_reason; keep the raw upstream text when
	// there is one so an operator can diagnose the decision without reproducing it.
	Reason string
	// HTTPStatus is the upstream status behind the decision, when known.
	HTTPStatus int
}

// verdictForSignal converts a credential signal into a state decision.
//
// ok is false when the response carries no credential-level verdict: the caller then keeps its
// normal handling (per-model cooldown, retry, failover) instead of parking the credential.
func verdictForSignal(signal CredentialSignal) (CredentialVerdict, bool) {
	switch signal.Kind {
	case CredentialSignalTerminal:
		return CredentialVerdict{
			State:      DBStatusDisabled,
			Reason:     strings.TrimSpace(signal.Reason),
			HTTPStatus: signal.HTTPStatus,
		}, true
	case CredentialSignalLimited:
		return CredentialVerdict{
			State:      DBStatusQuotaLimited,
			Reason:     strings.TrimSpace(signal.Reason),
			HTTPStatus: normalizeQuotaHTTPStatus(signal.HTTPStatus),
		}, true
	default:
		return CredentialVerdict{}, false
	}
}

// healthyCredentialVerdict is the decision for a credential that answered a live probe.
func healthyCredentialVerdict() CredentialVerdict {
	return CredentialVerdict{State: DBStatusActive, HTTPStatus: http.StatusOK}
}

// normalizeQuotaHTTPStatus keeps quota decisions from being persisted with a meaningless
// 0/200 status.
func normalizeQuotaHTTPStatus(status int) int {
	if status <= 0 || status == http.StatusOK {
		return http.StatusTooManyRequests
	}
	return status
}

// CredentialVerdictForBody classifies an upstream response the management API fetched on behalf
// of the panel and returns the verdict to apply. ok is false when the body carries no
// credential-level decision.
func (m *Manager) CredentialVerdictForBody(httpStatus int, body string) (CredentialVerdict, bool) {
	if m == nil {
		return CredentialVerdict{}, false
	}
	signal := classifyCredentialResponse(httpStatus, body, m.oauthHealthProbeMinRemainingWeeklyPercent())
	return verdictForSignal(signal)
}

// ApplyCredentialVerdictTo copies a verdict's state onto auth. Callers that persist through
// Manager.Update use this instead of applyCredentialVerdict, which writes on its own.
func ApplyCredentialVerdictTo(auth *Auth, verdict CredentialVerdict) {
	applyCredentialVerdictLocked(auth, verdict, time.Now())
}

// applyCredentialVerdict mutates the credential to match verdict, stores and persists it.
//
// It returns the stored snapshot, or nil when the auth is unknown. Publishing the change
// (registry model registration, scheduler, hooks) stays with the caller because the execution
// path and the probe path publish differently.
func (m *Manager) applyCredentialVerdict(ctx context.Context, authID string, verdict CredentialVerdict) *Auth {
	authID = strings.TrimSpace(authID)
	if m == nil || authID == "" {
		return nil
	}
	now := time.Now()
	var snapshot *Auth

	m.mu.Lock()
	auth, ok := m.authByIDLocked(authID)
	if ok && auth != nil {
		applyCredentialVerdictLocked(auth, verdict, now)
		m.storeAuthLocked(auth)
		snapshot = auth.Clone()
	}
	m.mu.Unlock()
	if snapshot != nil {
		persistCtx, cancelPersist := detachedPersistContext(ctx)
		_ = m.persist(persistCtx, snapshot)
		cancelPersist()
	}
	return snapshot
}

// applyCredentialVerdictLocked applies the field-level transition. Callers must hold m.mu.
func applyCredentialVerdictLocked(auth *Auth, verdict CredentialVerdict, now time.Time) {
	if auth == nil {
		return
	}
	reason := strings.TrimSpace(verdict.Reason)
	auth.DBStatus = NormalizeDBStatus(verdict.State)
	auth.UpdatedAt = now
	switch auth.DBStatus {
	case DBStatusActive:
		// Recovery: the credential answered, so clear every marker that kept it out of routing.
		auth.Disabled = false
		auth.Unavailable = false
		auth.Status = StatusActive
		auth.StatusMessage = ""
		auth.LastError = nil
		auth.Quota = QuotaState{}
		auth.NextRetryAfter = time.Time{}
	case DBStatusQuotaLimited:
		auth.Disabled = false
		auth.Status = StatusError
		auth.Unavailable = true
		auth.StatusMessage = reason
		auth.LastError = &Error{
			Code:       "quota_limited",
			Message:    reason,
			HTTPStatus: normalizeQuotaHTTPStatus(verdict.HTTPStatus),
		}
		// Keep the observed window/signals: they are the evidence for this decision and feed the
		// panel's quota display, so a parked credential stays diagnosable.
		auth.Quota = QuotaState{
			Exceeded:   true,
			Reason:     "credential_quota",
			ObservedAt: auth.Quota.ObservedAt,
			Signals:    auth.Quota.Signals,
		}
		auth.NextRetryAfter = time.Time{}
	case DBStatusDisabled:
		auth.Disabled = true
		auth.Unavailable = false
		auth.Status = StatusDisabled
		auth.StatusMessage = FormatAutoDisabledStatusMessage(reason, now)
		auth.LastError = &Error{
			Code:       "account_deactivated",
			Message:    auth.StatusMessage,
			HTTPStatus: verdict.HTTPStatus,
		}
		auth.Quota = QuotaState{}
		auth.NextRetryAfter = time.Time{}
	}
}

// clearCredentialModelState drops a model's cooldown when the credential itself is parked or
// recovered: the credential verdict supersedes per-model bookkeeping.
func clearCredentialModelState(auth *Auth, model string, verdict CredentialVerdict, now time.Time) {
	if auth == nil || strings.TrimSpace(model) == "" {
		return
	}
	state := ensureModelState(auth, model)
	state.UpdatedAt = now
	switch NormalizeDBStatus(verdict.State) {
	case DBStatusActive:
		resetModelState(state, now)
	case DBStatusQuotaLimited:
		state.Status = StatusError
		state.StatusMessage = strings.TrimSpace(verdict.Reason)
		state.Unavailable = true
		state.NextRetryAfter = time.Time{}
		state.LastError = &Error{
			Code:       "quota_limited",
			Message:    state.StatusMessage,
			HTTPStatus: normalizeQuotaHTTPStatus(verdict.HTTPStatus),
		}
	case DBStatusDisabled:
		state.Status = StatusDisabled
		state.StatusMessage = strings.TrimSpace(verdict.Reason)
		state.Unavailable = false
		state.Quota = QuotaState{}
		state.NextRetryAfter = time.Time{}
		state.LastError = &Error{
			Code:       "account_deactivated",
			Message:    state.StatusMessage,
			HTTPStatus: verdict.HTTPStatus,
		}
	}
}
