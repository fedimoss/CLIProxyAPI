package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"

	internallogging "github.com/router-for-me/CLIProxyAPI/v7/internal/logging"
)

func TestWeeklyRemainingPercentFromSignals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		provider string
		signals  map[string]string
		want     float64
		wantOK   bool
	}{
		{
			name:     "codex used percent becomes remaining percent",
			provider: "codex",
			signals:  map[string]string{"X-Codex-Primary-Used-Percent": "51"},
			want:     49,
			wantOK:   true,
		},
		{
			name:     "claude utilization fraction becomes remaining percent",
			provider: "claude",
			signals:  map[string]string{"Anthropic-Ratelimit-Unified-7d-Utilization": "0.53"},
			want:     47,
			wantOK:   true,
		},
		{
			name:     "devin reports remaining percent directly",
			provider: "devin",
			signals:  map[string]string{"weekly_quota_remaining_percent": "42%"},
			want:     42,
			wantOK:   true,
		},
		{
			name:     "providers without a window produce nothing",
			provider: "kimi",
			signals:  map[string]string{"X-Codex-Primary-Used-Percent": "10"},
			wantOK:   false,
		},
		{
			name:     "unparsable values are ignored",
			provider: "codex",
			signals:  map[string]string{"X-Codex-Primary-Used-Percent": "unknown"},
			wantOK:   false,
		},
		{
			name:     "no signals at all",
			provider: "codex",
			signals:  nil,
			wantOK:   false,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			got, ok := weeklyRemainingPercentFromSignals(testCase.provider, testCase.signals)
			if ok != testCase.wantOK {
				t.Fatalf("ok = %t, want %t (value=%v)", ok, testCase.wantOK, got)
			}
			if ok && got != testCase.want {
				t.Fatalf("remaining = %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestPassiveQuotaVerdict(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)

	tests := []struct {
		name    string
		auth    *Auth
		wantOK  bool
		wantPct string
	}{
		{
			name:    "codex below the default floor is parked",
			auth:    &Auth{ID: "a", Provider: "codex", Quota: QuotaState{Signals: map[string]string{"X-Codex-Primary-Used-Percent": "25"}}},
			wantOK:  true,
			wantPct: "75",
		},
		{
			name:   "codex above the floor keeps serving",
			auth:   &Auth{ID: "b", Provider: "codex", Quota: QuotaState{Signals: map[string]string{"X-Codex-Primary-Used-Percent": "5"}}},
			wantOK: false,
		},
		{
			name:   "provider without a window is left alone",
			auth:   &Auth{ID: "c", Provider: "kimi", Quota: QuotaState{Signals: map[string]string{"X-Codex-Primary-Used-Percent": "99"}}},
			wantOK: false,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			verdict, ok := manager.passiveQuotaVerdict(testCase.auth)
			if ok != testCase.wantOK {
				t.Fatalf("ok = %t, want %t", ok, testCase.wantOK)
			}
			if !ok {
				return
			}
			if verdict.State != DBStatusQuotaLimited {
				t.Fatalf("state = %d, want %d", verdict.State, DBStatusQuotaLimited)
			}
			if testCase.wantPct != "" && !strings.Contains(verdict.Reason, testCase.wantPct+"%") {
				t.Fatalf("reason = %q, want it to mention %s%%", verdict.Reason, testCase.wantPct)
			}
		})
	}
}

// TestMarkResult_PassiveWeeklyThresholdParksCredential pins the replacement for the removed full
// sweep: a healthy credential whose own response reports the weekly window below the floor is
// parked without any extra upstream request.
func TestMarkResult_PassiveWeeklyThresholdParksCredential(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(context.Background(), &Auth{
		ID:       "passive-threshold-auth",
		Provider: "codex",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	ctx := internallogging.WithResponseHeadersHolder(context.Background())
	internallogging.SetResponseHeaders(ctx, http.Header{
		// 95% of the weekly window is gone, which is below the default 90% floor for what is left.
		"X-Codex-Primary-Used-Percent": []string{"95"},
	})
	manager.MarkResult(ctx, Result{
		AuthID:   auth.ID,
		Provider: "codex",
		Model:    "gpt-5.4",
		Success:  true,
	})

	updated, ok := manager.GetByID(auth.ID)
	if !ok || updated == nil {
		t.Fatal("auth not found after MarkResult")
	}
	if DBStatusForAuth(updated) != DBStatusQuotaLimited {
		t.Fatalf("db status = %d, want %d (reason=%q)", DBStatusForAuth(updated), DBStatusQuotaLimited, updated.StatusMessage)
	}
	if updated.Quota.Signals["X-Codex-Primary-Used-Percent"] != "95" {
		t.Fatalf("the observed window must be retained as evidence: %#v", updated.Quota.Signals)
	}
	if IsAuthActiveForRouting(updated) {
		t.Fatal("a credential below the weekly floor must leave routing")
	}
}

// TestMarkResult_PassiveWeeklyThresholdIgnoresHealthyWindow is the counterpart guard: an ordinary
// healthy response must not park the credential.
func TestMarkResult_PassiveWeeklyThresholdIgnoresHealthyWindow(t *testing.T) {
	t.Parallel()

	manager := NewManager(nil, nil, nil)
	auth, errRegister := manager.Register(context.Background(), &Auth{
		ID:       "passive-threshold-healthy-auth",
		Provider: "codex",
		Status:   StatusActive,
	})
	if errRegister != nil || auth == nil {
		t.Fatalf("Register() auth=%#v err=%v", auth, errRegister)
	}

	ctx := internallogging.WithResponseHeadersHolder(context.Background())
	internallogging.SetResponseHeaders(ctx, http.Header{
		"X-Codex-Primary-Used-Percent": []string{"5"},
	})
	manager.MarkResult(ctx, Result{
		AuthID:   auth.ID,
		Provider: "codex",
		Model:    "gpt-5.4",
		Success:  true,
	})

	updated, ok := manager.GetByID(auth.ID)
	if !ok || updated == nil {
		t.Fatal("auth not found after MarkResult")
	}
	if DBStatusForAuth(updated) != DBStatusActive {
		t.Fatalf("db status = %d, want the credential to stay active", DBStatusForAuth(updated))
	}
	if !IsAuthActiveForRouting(updated) {
		t.Fatal("a credential above the weekly floor must keep serving")
	}
	if updated.UpdatedAt.IsZero() {
		t.Fatal("expected the credential to be touched by the result")
	}
}
