package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestVerdictForSignal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		signal     CredentialSignal
		wantOK     bool
		wantState  int
		wantReason string
	}{
		{
			name:      "no signal keeps the caller's normal handling",
			signal:    CredentialSignal{Kind: CredentialSignalNone, HTTPStatus: http.StatusTooManyRequests},
			wantOK:    false,
			wantState: 0,
		},
		{
			name:      "terminal signal disables the credential",
			signal:    CredentialSignal{Kind: CredentialSignalTerminal, Reason: "account deactivated", HTTPStatus: http.StatusUnauthorized},
			wantOK:    true,
			wantState: DBStatusDisabled,
		},
		{
			name:      "limited signal parks the credential",
			signal:    CredentialSignal{Kind: CredentialSignalLimited, Reason: "quota exhausted", HTTPStatus: http.StatusTooManyRequests},
			wantOK:    true,
			wantState: DBStatusQuotaLimited,
		},
		{
			name:      "quota verdict without a transport status still records 429",
			signal:    CredentialSignal{Kind: CredentialSignalLimited, Reason: "quota exhausted"},
			wantOK:    true,
			wantState: DBStatusQuotaLimited,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			verdict, ok := verdictForSignal(testCase.signal)
			if ok != testCase.wantOK {
				t.Fatalf("ok = %t, want %t", ok, testCase.wantOK)
			}
			if !ok {
				return
			}
			if verdict.State != testCase.wantState {
				t.Fatalf("state = %d, want %d", verdict.State, testCase.wantState)
			}
			if testCase.wantState == DBStatusQuotaLimited && verdict.HTTPStatus != http.StatusTooManyRequests {
				t.Fatalf("http status = %d, want 429", verdict.HTTPStatus)
			}
		})
	}
}

func TestApplyCredentialVerdict_Transitions(t *testing.T) {
	t.Parallel()

	t.Run("parks a healthy credential", func(t *testing.T) {
		m, authID := newVerdictTestManager(t)
		snapshot := m.applyCredentialVerdict(context.Background(), authID, CredentialVerdict{
			State:      DBStatusQuotaLimited,
			Reason:     "usage limit reached",
			HTTPStatus: http.StatusTooManyRequests,
		})
		if snapshot == nil {
			t.Fatal("expected a snapshot")
		}
		if DBStatusForAuth(snapshot) != DBStatusQuotaLimited {
			t.Fatalf("db status = %d, want %d", DBStatusForAuth(snapshot), DBStatusQuotaLimited)
		}
		if snapshot.Disabled {
			t.Fatal("a quota-limited credential must not be marked disabled")
		}
		if !snapshot.Unavailable {
			t.Fatal("a parked credential must be unavailable")
		}
		if snapshot.StatusMessage != "usage limit reached" {
			t.Fatalf("status message = %q", snapshot.StatusMessage)
		}
		if snapshot.LastError == nil || snapshot.LastError.Code != "quota_limited" {
			t.Fatalf("last error = %#v, want quota_limited", snapshot.LastError)
		}
		if !snapshot.Quota.Exceeded {
			t.Fatal("quota must be marked exceeded")
		}
		if !IsAuthQuotaLimited(snapshot) {
			t.Fatal("IsAuthQuotaLimited must report true")
		}
		if IsAuthActiveForRouting(snapshot) {
			t.Fatal("a parked credential must not be routable")
		}
	})

	t.Run("recovers a parked credential", func(t *testing.T) {
		m, authID := newVerdictTestManager(t)
		m.applyCredentialVerdict(context.Background(), authID, CredentialVerdict{State: DBStatusQuotaLimited, Reason: "usage limit reached"})

		snapshot := m.applyCredentialVerdict(context.Background(), authID, healthyCredentialVerdict())
		if snapshot == nil {
			t.Fatal("expected a snapshot")
		}
		if DBStatusForAuth(snapshot) != DBStatusActive {
			t.Fatalf("db status = %d, want %d", DBStatusForAuth(snapshot), DBStatusActive)
		}
		if snapshot.Unavailable || snapshot.Disabled || snapshot.LastError != nil || snapshot.Quota.Exceeded {
			t.Fatalf("recovery left stale state: %+v", snapshot)
		}
		if !IsAuthActiveForRouting(snapshot) {
			t.Fatal("a recovered credential must be routable again")
		}
	})

	t.Run("disables on a terminal verdict", func(t *testing.T) {
		m, authID := newVerdictTestManager(t)
		snapshot := m.applyCredentialVerdict(context.Background(), authID, CredentialVerdict{
			State:      DBStatusDisabled,
			Reason:     "account deactivated",
			HTTPStatus: http.StatusUnauthorized,
		})
		if snapshot == nil {
			t.Fatal("expected a snapshot")
		}
		if DBStatusForAuth(snapshot) != DBStatusDisabled {
			t.Fatalf("db status = %d, want %d", DBStatusForAuth(snapshot), DBStatusDisabled)
		}
		if !snapshot.Disabled || snapshot.Status != StatusDisabled {
			t.Fatalf("terminal verdict must disable the credential: %+v", snapshot)
		}
		if snapshot.StatusMessage != "account deactivated" {
			t.Fatalf("status message = %q, want the upstream reason", snapshot.StatusMessage)
		}
		if IsAuthActiveForRouting(snapshot) {
			t.Fatal("a disabled credential must not be routable")
		}
	})
}

func TestClearCredentialModelState(t *testing.T) {
	t.Parallel()

	auth := &Auth{ID: "model-state-auth", Provider: "codex"}
	state := ensureModelState(auth, "gpt-5.4")
	state.Unavailable = true
	state.Status = StatusError

	clearCredentialModelState(auth, "gpt-5.4", CredentialVerdict{State: DBStatusQuotaLimited, Reason: "usage limit reached"}, time.Now())
	if !state.Unavailable || state.Status != StatusError || state.StatusMessage != "usage limit reached" {
		t.Fatalf("model state not parked: %+v", state)
	}
	if state.LastError == nil || state.LastError.Code != "quota_limited" {
		t.Fatalf("model last error = %#v, want quota_limited", state.LastError)
	}

	clearCredentialModelState(auth, "gpt-5.4", healthyCredentialVerdict(), time.Now())
	if state.Unavailable || state.LastError != nil || !state.NextRetryAfter.IsZero() {
		t.Fatalf("model state not cleared on recovery: %+v", state)
	}
}

func TestProbeableCredential_Scope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		auth *Auth
		want bool
	}{
		{name: "nil auth", auth: nil, want: false},
		{name: "active oauth credential is not probed", auth: &Auth{ID: "a", Provider: "codex"}, want: false},
		{name: "parked oauth credential is probed", auth: &Auth{ID: "b", Provider: "codex", DBStatus: DBStatusQuotaLimited}, want: true},
		{name: "terminally disabled credential is not probed", auth: &Auth{ID: "c", Provider: "codex", DBStatus: DBStatusDisabled}, want: false},
		{
			name: "api key credentials are never probed",
			auth: &Auth{ID: "d", Provider: "codex", DBStatus: DBStatusQuotaLimited, Attributes: map[string]string{"auth_kind": "apikey"}},
			want: false,
		},
		{
			name: "parked non-codex provider is probed",
			auth: &Auth{ID: "e", Provider: "kimi", DBStatus: DBStatusQuotaLimited},
			want: true,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if got := probeableCredential(testCase.auth); got != testCase.want {
				t.Fatalf("probeableCredential = %t, want %t", got, testCase.want)
			}
		})
	}
}

func TestProbeBackoff(t *testing.T) {
	t.Parallel()

	const interval = 15 * time.Minute
	if got := probeBackoff(interval, 0); got != 0 {
		t.Fatalf("no failures must not back off, got %v", got)
	}
	if got := probeBackoff(interval, 1); got != interval {
		t.Fatalf("first failure backoff = %v, want %v", got, interval)
	}
	if got := probeBackoff(interval, 2); got != 2*interval {
		t.Fatalf("second failure backoff = %v, want %v", got, 2*interval)
	}
	if got := probeBackoff(interval, 20); got > 4*time.Hour {
		t.Fatalf("backoff must be capped, got %v", got)
	}
}

func TestCredentialProbeSchedule_BackoffHonoured(t *testing.T) {
	t.Parallel()

	m, authID := newVerdictTestManager(t)
	m.applyCredentialVerdict(context.Background(), authID, CredentialVerdict{State: DBStatusQuotaLimited, Reason: "parked"})

	now := time.Now()
	if !m.credentialProbeDue(authID, now) {
		t.Fatal("a freshly parked credential must be due for its first probe")
	}
	m.recordCredentialProbeFailure(authID, 15*time.Minute)
	if m.credentialProbeDue(authID, now.Add(time.Minute)) {
		t.Fatal("a failed probe must defer the next attempt")
	}
	m.recordCredentialProbeSuccess(authID)
	if !m.credentialProbeDue(authID, now.Add(time.Hour)) {
		t.Fatal("a successful probe must clear the backoff")
	}
}

// TestRunCredentialProbeLocal_RefreshFailureKeepsCredentialParked pins the rule that a probe
// failure is recoverable: only an explicit upstream verdict may disable a credential.
func TestRunCredentialProbeLocal_RefreshFailureKeepsCredentialParked(t *testing.T) {
	t.Parallel()

	m, authID := newVerdictTestManager(t)
	m.applyCredentialVerdict(context.Background(), authID, CredentialVerdict{State: DBStatusQuotaLimited, Reason: "parked"})

	failing := &failingRefreshExecutor{id: "codex", err: errors.New("dial tcp: connection refused")}
	m.RegisterExecutor(failing)

	m.runCredentialProbeLocal(context.Background(), authID)

	snapshot, ok := m.GetByID(authID)
	if !ok || snapshot == nil {
		t.Fatal("expected the credential to stay registered")
	}
	if DBStatusForAuth(snapshot) != DBStatusQuotaLimited {
		t.Fatalf("db status = %d, want the credential to stay parked at %d", DBStatusForAuth(snapshot), DBStatusQuotaLimited)
	}
	if snapshot.Disabled {
		t.Fatal("a refresh failure must never disable a credential")
	}
}

// TestRunCredentialProbeLocal_RefreshSuccessRecovers pins the recovery path for providers without
// a usage endpoint: a credential that refreshes successfully returns to routing.
func TestRunCredentialProbeLocal_RefreshSuccessRecovers(t *testing.T) {
	t.Parallel()

	m, authID := newVerdictTestManagerForProvider(t, "kimi")
	m.applyCredentialVerdict(context.Background(), authID, CredentialVerdict{State: DBStatusQuotaLimited, Reason: "parked"})
	m.RegisterExecutor(&refreshOnlyExecutor{id: "kimi"})

	m.runCredentialProbeLocal(context.Background(), authID)

	snapshot, ok := m.GetByID(authID)
	if !ok || snapshot == nil {
		t.Fatal("expected the credential to stay registered")
	}
	if DBStatusForAuth(snapshot) != DBStatusActive {
		t.Fatalf("db status = %d, want the credential to recover to %d", DBStatusForAuth(snapshot), DBStatusActive)
	}
}

// newVerdictTestManager registers one Codex OAuth credential and returns its ID.
func newVerdictTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	return newVerdictTestManagerForProvider(t, "codex")
}

// newVerdictTestManagerForProvider registers one OAuth credential for the given provider.
func newVerdictTestManagerForProvider(t *testing.T, provider string) (*Manager, string) {
	t.Helper()
	m := NewManager(nil, nil, nil)
	authID := "verdict-auth"
	auth := &Auth{
		ID:       authID,
		Provider: provider,
		Status:   StatusActive,
		Attributes: map[string]string{
			AttributePath: "/tmp/" + authID + ".json",
		},
	}
	if _, errRegister := m.Register(WithSkipPersist(context.Background()), auth); errRegister != nil {
		t.Fatalf("register auth: %v", errRegister)
	}
	return m, authID
}

// failingRefreshExecutor fails every refresh, standing in for an unreachable provider.
type failingRefreshExecutor struct {
	id  string
	err error
}

func (e *failingRefreshExecutor) Identifier() string { return e.id }

func (e *failingRefreshExecutor) Refresh(context.Context, *Auth) (*Auth, error) { return nil, e.err }

func (e *failingRefreshExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, e.err
}

func (e *failingRefreshExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, e.err
}

func (e *failingRefreshExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, e.err
}

func (e *failingRefreshExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, e.err
}

// refreshOnlyExecutor stands in for a provider whose credential refreshes cleanly and that has no
// usage endpoint to consult.
type refreshOnlyExecutor struct {
	id string
}

func (e *refreshOnlyExecutor) Identifier() string { return e.id }

func (e *refreshOnlyExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}

func (e *refreshOnlyExecutor) Execute(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{Payload: []byte(auth.ID)}, nil
}

func (e *refreshOnlyExecutor) ExecuteStream(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	ch := make(chan cliproxyexecutor.StreamChunk, 1)
	ch <- cliproxyexecutor.StreamChunk{Payload: []byte(auth.ID)}
	close(ch)
	return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
}

func (e *refreshOnlyExecutor) CountTokens(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{Payload: []byte(auth.ID)}, nil
}

func (e *refreshOnlyExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}
