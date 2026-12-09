package auth

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestApplyModelQuotaObservations_ParksOnlyTheExhaustedModels(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "antigravity-quota-auth",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	resetAt := time.Now().Add(6 * time.Hour)
	parked := manager.ApplyModelQuotaObservations(context.Background(), auth.ID, []ModelQuotaObservation{
		{ModelID: "gemini-3.7-flash-high", RemainingFraction: 0.05, ResetAt: resetAt}, // below the 90% floor
		{ModelID: "claude-sonnet-4-6", RemainingFraction: 0.95, ResetAt: resetAt},     // above the floor
	})
	if parked != 1 {
		t.Fatalf("parked = %d, want 1", parked)
	}

	updated, ok := manager.GetByID(auth.ID)
	if !ok || updated == nil {
		t.Fatal("auth not found")
	}
	exhausted := updated.ModelStates[canonicalModelKey("gemini-3.7-flash-high")]
	if exhausted == nil || !exhausted.Unavailable || !exhausted.Quota.Exceeded {
		t.Fatalf("exhausted model state = %#v, want parked", exhausted)
	}
	if !exhausted.Quota.NextRecoverAt.Equal(resetAt) {
		t.Fatalf("next recover at = %v, want %v", exhausted.Quota.NextRecoverAt, resetAt)
	}
	if healthy := updated.ModelStates[canonicalModelKey("claude-sonnet-4-6")]; healthy != nil {
		t.Fatalf("healthy model must stay untouched, got %#v", healthy)
	}

	// The credential itself must keep serving: Antigravity meters models separately and has no
	// account-wide window to park it for.
	if DBStatusForAuth(updated) != DBStatusActive || !IsAuthActiveForRouting(updated) {
		t.Fatalf("credential state changed: status=%d active=%t", DBStatusForAuth(updated), IsAuthActiveForRouting(updated))
	}

	// The parked model is blocked for selection, the healthy sibling is not.
	blocked, _, _ := isAuthBlockedForModel(updated, "gemini-3.7-flash-high", time.Now())
	if !blocked {
		t.Fatal("exhausted model must be blocked for selection")
	}
	blocked, _, _ = isAuthBlockedForModel(updated, "claude-sonnet-4-6", time.Now())
	if blocked {
		t.Fatal("healthy model must stay selectable")
	}
}

func TestApplyModelQuotaObservations_RequiresAResetTime(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "antigravity-no-reset-auth",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	parked := manager.ApplyModelQuotaObservations(context.Background(), auth.ID, []ModelQuotaObservation{
		{ModelID: "gemini-3.6-flash-high", RemainingFraction: 0.01}, // no reset time
	})
	if parked != 0 {
		t.Fatalf("parked = %d, want 0 without a reset deadline", parked)
	}
	updated, _ := manager.GetByID(auth.ID)
	if state := updated.ModelStates[canonicalModelKey("gemini-3.6-flash-high")]; state != nil {
		t.Fatalf("a model without a known recovery time must not be parked: %#v", state)
	}
	blocked, _, _ := isAuthBlockedForModel(updated, "gemini-3.6-flash-high", time.Now())
	if blocked {
		t.Fatal("model without a deadline must stay selectable")
	}
}

func TestApplyModelQuotaObservations_ReleasesOnRecovery(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "antigravity-recovery-auth",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	resetAt := time.Now().Add(3 * time.Hour)
	manager.ApplyModelQuotaObservations(context.Background(), auth.ID, []ModelQuotaObservation{
		{ModelID: "gemini-3.8-flash-high", RemainingFraction: 0.02, ResetAt: resetAt},
	})

	// A later fetch reports the window came back: the parked state must be released instead of
	// waiting out the previously reported reset time.
	manager.ApplyModelQuotaObservations(context.Background(), auth.ID, []ModelQuotaObservation{
		{ModelID: "gemini-3.8-flash-high", RemainingFraction: 0.95, ResetAt: resetAt},
	})

	updated, _ := manager.GetByID(auth.ID)
	state := updated.ModelStates[canonicalModelKey("gemini-3.8-flash-high")]
	if state != nil && (state.Unavailable || state.Quota.Exceeded) {
		t.Fatalf("recovered model still parked: %#v", state)
	}
	blocked, _, _ := isAuthBlockedForModel(updated, "gemini-3.8-flash-high", time.Now())
	if blocked {
		t.Fatal("recovered model must be selectable again")
	}
}

func TestApplyModelQuotaObservations_DoesNotReleaseRequestFailures(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "antigravity-request-failure-auth",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	// A rate-limited request parks the model with its own error and retry deadline.
	retryAfter := time.Minute
	manager.MarkResult(context.Background(), Result{
		AuthID:     auth.ID,
		Provider:   "antigravity",
		Model:      "claude-opus-4-6-thinking",
		Success:    false,
		RetryAfter: &retryAfter,
		Error:      &Error{HTTPStatus: http.StatusTooManyRequests, Message: `{"error":{"status":"RESOURCE_EXHAUSTED"}}`},
	})

	// A healthy quota observation must not clear a request-driven cooldown.
	now := time.Now()
	manager.ApplyModelQuotaObservations(context.Background(), auth.ID, []ModelQuotaObservation{
		{ModelID: "claude-opus-4-6-thinking", RemainingFraction: 0.99, ResetAt: now.Add(time.Hour)},
	})

	updated, _ := manager.GetByID(auth.ID)
	state := updated.ModelStates[canonicalModelKey("claude-opus-4-6-thinking")]
	if state == nil || !state.Unavailable || state.LastError == nil {
		t.Fatalf("request-driven cooldown was released by a quota observation: %#v", state)
	}
}

// TestMarkResult_SuccessKeepsAnActiveQuotaObservation pins the rule that a request which happens
// to succeed does not raise a quota the operator asked to stay below: providers like Antigravity
// keep serving under the configured floor, so the threshold — not the request outcome — decides.
func TestMarkResult_SuccessKeepsAnActiveQuotaObservation(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "quota-observation-success-auth",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	resetAt := time.Now().Add(4 * time.Hour)
	manager.ApplyModelQuotaObservations(context.Background(), auth.ID, []ModelQuotaObservation{
		{ModelID: "gemini-3-flash", RemainingFraction: 0.05, ResetAt: resetAt},
	})

	// A request for that model completes (it can still be served by another credential, or was
	// already in flight when the observation landed).
	manager.MarkResult(context.Background(), Result{
		AuthID:   auth.ID,
		Provider: "antigravity",
		Model:    "gemini-3-flash",
		Success:  true,
	})

	updated, _ := manager.GetByID(auth.ID)
	state := updated.ModelStates[canonicalModelKey("gemini-3-flash")]
	if state == nil || !state.Quota.Exceeded {
		t.Fatalf("an active quota observation was cleared by a success: %#v", state)
	}
	blocked, _, _ := isAuthBlockedForModel(updated, "gemini-3-flash", time.Now())
	if !blocked {
		t.Fatal("the model must stay parked until its window resets")
	}

	// The window resetting does release it, with no further observation needed.
	blocked, _, _ = isAuthBlockedForModel(updated, "gemini-3-flash", resetAt.Add(time.Minute))
	if blocked {
		t.Fatal("the model must be selectable once its window resets")
	}
}
