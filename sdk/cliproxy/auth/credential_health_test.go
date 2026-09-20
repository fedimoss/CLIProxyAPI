package auth

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestAuthHealthScore_DecaysAndRecovers(t *testing.T) {
	t.Parallel()

	now := time.Now()
	auth := &Auth{ID: "health-auth", Provider: "antigravity"}

	if tier := auth.authHealthTier(); tier != authHealthTierHealthy {
		t.Fatalf("fresh credential tier = %q, want healthy", tier)
	}

	// A single rate-limit penalty is not enough to leave the healthy tier.
	auth.recordAuthHealthFailure(authHealthFailureRateLimited, now)
	if tier := auth.authHealthTier(); tier != authHealthTierWarm {
		t.Fatalf("one 429 → tier = %q, want warm (score=%v)", tier, auth.authHealthScore(now).Score)
	}

	// The penalty decays back out once its window passes, with no background work.
	later := auth.authHealthScore(now.Add(2 * authHealthRateLimitWindow))
	if later.Tier != authHealthTierHealthy {
		t.Fatalf("tier after decay = %q, want healthy (score=%v)", later.Tier, later.Score)
	}
}

func TestAuthHealthScore_StreakDrivesDegradation(t *testing.T) {
	t.Parallel()

	now := time.Now()
	auth := &Auth{ID: "health-streak-auth", Provider: "antigravity"}
	for i := 0; i < authHealthFailureStreakCap+3; i++ {
		auth.recordAuthHealthFailure(authHealthFailureOther, now)
	}
	breakdown := auth.authHealthScore(now)
	// The streak penalty is capped on purpose: an unclassified failure streak alone can demote a
	// credential to warm but never to the bottom tier, which requires a real failure too.
	if breakdown.Tier != authHealthTierWarm {
		t.Fatalf("tier after a bare failure streak = %q (score=%v), want warm", breakdown.Tier, breakdown.Score)
	}
	if breakdown.FailureStreak != float64(authHealthFailureStreakCap)*authHealthFailureStreakPenalty {
		t.Fatalf("failure streak penalty = %v, want the capped value", breakdown.FailureStreak)
	}

	// A rejected credential (401) on top of the streak reaches the bottom tier.
	auth.recordAuthHealthFailure(authHealthFailureUnauthorized, now)
	if tier := auth.authHealthScore(now).Tier; tier != authHealthTierRisky {
		t.Fatalf("tier with a rejected credential = %q, want risky", tier)
	}
	breakdown = auth.authHealthScore(now)

	// A success resets the streak and credits the credential.
	auth.recordAuthHealthSuccess(now)
	if auth.health.failureStreak != 0 || auth.health.successStreak != 1 {
		t.Fatalf("success did not reset the streak: %+v", auth.health)
	}
	if score := auth.authHealthScore(now).Score; score <= breakdown.Score {
		t.Fatalf("score did not improve after success: %v <= %v", score, breakdown.Score)
	}
}

func TestAuthHealthFailureKindForError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  *Error
		want string
	}{
		{name: "unauthorized", err: &Error{HTTPStatus: http.StatusUnauthorized}, want: authHealthFailureUnauthorized},
		{name: "forbidden", err: &Error{HTTPStatus: http.StatusForbidden}, want: authHealthFailureUnauthorized},
		{name: "rate limited", err: &Error{HTTPStatus: http.StatusTooManyRequests}, want: authHealthFailureRateLimited},
		{name: "request timeout", err: &Error{HTTPStatus: http.StatusRequestTimeout}, want: authHealthFailureTimeout},
		{name: "server error", err: &Error{HTTPStatus: http.StatusBadGateway}, want: authHealthFailureServer},
		{name: "transport timeout", err: &Error{Message: "context deadline exceeded"}, want: authHealthFailureTimeout},
		{name: "anything else", err: &Error{HTTPStatus: http.StatusBadRequest}, want: authHealthFailureOther},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if got := authHealthFailureKindForError(testCase.err); got != testCase.want {
				t.Fatalf("kind = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestMarkResult_RecordsHealth(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "health-mark-result-auth",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	retryAfter := time.Minute
	manager.MarkResult(context.Background(), Result{
		AuthID:     auth.ID,
		Provider:   "antigravity",
		Model:      "gemini-3.7-flash-high",
		Success:    false,
		RetryAfter: &retryAfter,
		Error:      &Error{HTTPStatus: http.StatusTooManyRequests, Message: "rate limited"},
	})
	updated, _ := manager.GetByID(auth.ID)
	if updated.health.failureStreak != 1 || updated.health.lastRateLimitedAt.IsZero() {
		t.Fatalf("failure was not recorded: %+v", updated.health)
	}

	manager.MarkResult(context.Background(), Result{
		AuthID:   auth.ID,
		Provider: "antigravity",
		Model:    "gemini-3.7-flash-high",
		Success:  true,
	})
	updated, _ = manager.GetByID(auth.ID)
	if updated.health.failureStreak != 0 || updated.health.successStreak != 1 {
		t.Fatalf("success was not recorded: %+v", updated.health)
	}
}

// TestMarkResult_CapacityShortageIsNotPenalizing pins the rule that a shared upstream capacity
// shortage must not demote the credential: rotating credentials cannot help, so blaming this one
// would leave the whole pool degraded for the duration of the outage.
func TestMarkResult_CapacityShortageIsNotPenalizing(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "capacity-shortage-auth",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	body := `{"error":{"code":503,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED","metadata":{"model":"gemini-3.7-flash-high"}}]}}`
	manager.MarkResult(context.Background(), Result{
		AuthID:   auth.ID,
		Provider: "antigravity",
		Model:    "gemini-3.7-flash-high",
		Success:  false,
		Error:    &Error{HTTPStatus: http.StatusServiceUnavailable, Message: body},
	})

	updated, _ := manager.GetByID(auth.ID)
	if updated.health.failureStreak != 0 || !updated.health.lastServerErrorAt.IsZero() {
		t.Fatalf("capacity shortage was charged to the credential: %+v", updated.health)
	}
	if tier := updated.health.tier; tier != "" && tier != authHealthTierHealthy {
		t.Fatalf("tier = %q, want healthy after a capacity-only failure", tier)
	}
	// The signal itself is still recognized so callers can react (cooldown / retry in place).
	signal := classifyCredentialResponse(http.StatusServiceUnavailable, body, 90)
	if !signal.NonPenalizing {
		t.Fatalf("capacity signal not marked non-penalizing: %+v", signal)
	}
}

func TestCandidatesWithoutDegradedHealth(t *testing.T) {
	t.Parallel()

	healthy := &Auth{ID: "healthy-auth"}
	warm := &Auth{ID: "warm-auth"}
	warm.health.tier = authHealthTierWarm
	risky := &Auth{ID: "risky-auth"}
	risky.health.tier = authHealthTierRisky

	if got := candidatesWithoutDegradedHealth([]*Auth{healthy, warm, risky}); len(got) != 2 {
		t.Fatalf("filtered = %d candidates, want 2 (risky dropped)", len(got))
	}
	// Nothing to drop: the caller keeps the original slice.
	if got := candidatesWithoutDegradedHealth([]*Auth{healthy, warm}); got != nil {
		t.Fatalf("filtered = %#v, want nil when every candidate is still usable", got)
	}
	// A degraded credential still beats no credential: never filter the list empty.
	if got := candidatesWithoutDegradedHealth([]*Auth{risky}); len(got) != 0 || got == nil {
		t.Fatalf("filtered = %#v, want an empty (non-nil) slice", got)
	}
}
