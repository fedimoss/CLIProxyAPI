package auth

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// ModelQuotaObservation is one model's live remaining quota as reported by a provider usage fetch.
//
// It is the model-scoped counterpart of the credential-level quota threshold: providers such as
// Antigravity meter each model separately, so "this credential is out of quota" is not a
// statement these providers can make.
type ModelQuotaObservation struct {
	ModelID string
	// RemainingFraction is the fraction of the model's quota still available (0..1).
	RemainingFraction float64
	// ResetAt is when the quota window resets. A zero value means the provider reported none.
	ResetAt time.Time
}

// ApplyModelQuotaObservations parks every model whose reported quota sits below the configured
// floor and releases the ones whose quota came back. The credential itself is left untouched: one
// exhausted model must not take a whole credential out of rotation while its siblings still serve.
//
// Models without a reported reset time are deliberately not parked. The selector refuses to block
// on an unavailable marker that carries no deadline, because a stale marker would keep a usable
// model out of rotation with no way back — the periodic fetch is the only thing that would clear
// it, and a wrong reading must not survive to the next one.
//
// Returns the number of models currently parked by an observation.
func (m *Manager) ApplyModelQuotaObservations(_ context.Context, authID string, observations []ModelQuotaObservation) int {
	if m == nil || len(observations) == 0 {
		return 0
	}
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return 0
	}
	minRemaining := m.oauthHealthProbeMinRemainingWeeklyPercent()
	if minRemaining <= 0 {
		return 0
	}

	now := time.Now()
	touched := make([]string, 0, len(observations))
	parked := 0
	var snapshot *Auth

	m.mu.Lock()
	auth, ok := m.authByIDLocked(authID)
	if ok && auth != nil {
		for _, observation := range observations {
			modelKey := canonicalModelKey(observation.ModelID)
			if modelKey == "" {
				continue
			}
			remainingPercent := clampPercent(observation.RemainingFraction * 100)
			state := auth.ModelStates[modelKey]
			if remainingPercent >= float64(minRemaining) {
				if releaseModelQuotaObservationLocked(state, now) {
					touched = append(touched, modelKey)
				}
				continue
			}
			if observation.ResetAt.IsZero() || !observation.ResetAt.After(now) {
				continue
			}
			state = ensureModelState(auth, modelKey)
			state.Unavailable = true
			state.StatusMessage = "quota remaining " + formatPercent(remainingPercent) +
				"% is below " + strconv.Itoa(minRemaining) + "%"
			state.UpdatedAt = now
			applyCooldownFields(&state.Quota, QuotaState{
				Exceeded:      true,
				Reason:        "quota",
				NextRecoverAt: observation.ResetAt,
			})
			touched = append(touched, modelKey)
			parked++
		}
		if len(touched) > 0 {
			snapshot = auth.Clone()
		}
	}
	m.mu.Unlock()

	// The scheduler keeps its own auth snapshot, so a state change only takes effect once it is
	// told about it.
	if snapshot != nil && m.scheduler != nil {
		m.scheduler.upsertAuthResult(snapshot, touched, false)
	}
	return parked
}

// clearModelStateOnSuccess clears a model's failure bookkeeping after a successful request, but
// keeps a quota observation that is still inside its window.
//
// A successful request is not evidence that the quota came back: providers such as Antigravity
// keep serving below the configured floor, so a request succeeding there says nothing about the
// window the operator asked to stay out of. Only a newer observation or the reset time itself may
// release it.
func clearModelStateOnSuccess(state *ModelState, now time.Time) {
	if state == nil {
		return
	}
	if state.Quota.Exceeded && state.Quota.Reason == "quota" && state.Quota.NextRecoverAt.After(now) &&
		state.NextRetryAfter.IsZero() && state.LastError == nil {
		state.Unavailable = true
		state.UpdatedAt = now
		return
	}
	resetModelState(state, now)
}

// releaseModelQuotaObservationLocked clears a state that a quota observation parked. Failed
// requests always leave their own last error behind, so only the observation-shaped state — quota
// exceeded with no error and no retry deadline of its own — is released here.
func releaseModelQuotaObservationLocked(state *ModelState, now time.Time) bool {
	if state == nil || state.LastError != nil || !state.NextRetryAfter.IsZero() {
		return false
	}
	if !state.Quota.Exceeded || state.Quota.Reason != "quota" {
		return false
	}
	resetModelState(state, now)
	return true
}
