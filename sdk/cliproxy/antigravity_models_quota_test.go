package cliproxy

import (
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestParseAntigravityModelCapabilityHints_ReadsPerModelQuota pins the second thing this response
// carries: the backend used to keep only webSearchModelIds and throw the quota windows away.
func TestParseAntigravityModelCapabilityHints_ReadsPerModelQuota(t *testing.T) {
	t.Parallel()

	body := []byte(`{
		"webSearchModelIds": ["gemini-3.7-flash-high"],
		"models": {
			"gemini-3.7-flash-high": {
				"quotaInfo": {"remainingFraction": 0.12, "resetTime": "2026-09-21T08:00:00Z"},
				"displayName": "Gemini 3.7 Flash"
			},
			"claude-sonnet-4-6": {
				"quotaInfo": {"remainingFraction": 1.5},
				"displayName": "Claude Sonnet 4.6"
			},
			"gpt-oss-120b-medium": {
				"displayName": "GPT-OSS 120B"
			}
		}
	}`)

	hints, ok := parseAntigravityModelCapabilityHints(body)
	if !ok {
		t.Fatal("parseAntigravityModelCapabilityHints returned false")
	}
	if len(hints.WebSearchModelIDs) != 1 {
		t.Fatalf("web search models = %v, want the one entry", hints.WebSearchModelIDs)
	}

	flash, ok := hints.ModelQuota["gemini-3.7-flash-high"]
	if !ok {
		t.Fatalf("missing quota for gemini-3.7-flash-high: %v", hints.ModelQuota)
	}
	if flash.RemainingFraction != 0.12 {
		t.Fatalf("remaining fraction = %v, want 0.12", flash.RemainingFraction)
	}
	reset, errParse := time.Parse(time.RFC3339, "2026-09-21T08:00:00Z")
	if errParse != nil {
		t.Fatalf("fixture reset time: %v", errParse)
	}
	if !flash.ResetAt.Equal(reset) {
		t.Fatalf("reset at = %v, want %v", flash.ResetAt, reset)
	}

	// Out-of-range fractions are clamped rather than rejected.
	if got := hints.ModelQuota["claude-sonnet-4-6"].RemainingFraction; got != 1 {
		t.Fatalf("clamped fraction = %v, want 1", got)
	}
	// A missing reset time is carried as the zero time: the caller then refuses to park the model.
	if resetAt := hints.ModelQuota["claude-sonnet-4-6"].ResetAt; !resetAt.IsZero() {
		t.Fatalf("reset at = %v, want zero when the provider reported none", resetAt)
	}
	// Models without quota info are simply absent.
	if _, ok := hints.ModelQuota["gpt-oss-120b-medium"]; ok {
		t.Fatal("a model without quotaInfo must not produce an observation")
	}

	// The clone must carry the quota map too, otherwise the cached hints lose it.
	cloned := hints.clone()
	if cloned.ModelQuota["gemini-3.7-flash-high"].RemainingFraction != 0.12 {
		t.Fatalf("clone dropped the quota map: %#v", cloned.ModelQuota)
	}
}

func TestParseAntigravityResetTime(t *testing.T) {
	t.Parallel()

	if got := parseAntigravityResetTime("  "); !got.IsZero() {
		t.Fatalf("blank reset time = %v, want zero", got)
	}
	if got := parseAntigravityResetTime("not-a-timestamp"); !got.IsZero() {
		t.Fatalf("unparsable reset time = %v, want zero", got)
	}
	want, errParse := time.Parse(time.RFC3339, "2026-09-21T08:00:00Z")
	if errParse != nil {
		t.Fatalf("fixture: %v", errParse)
	}
	// Providers disagree about the encoding of this field, and a value we fail to parse means the
	// model is never parked — so the shapes they actually emit are all accepted.
	for name, raw := range map[string]string{
		"rfc3339":               "2026-09-21T08:00:00Z",
		"offset form":           "2026-09-21T16:00:00+08:00",
		"fractional seconds":    "2026-09-21T08:00:00.25Z",
		"over-precise fraction": "2026-09-21T08:00:00.123456789123Z",
		"naive local":           "2026-09-21T08:00:00",
		"space separated":       "2026-09-21 08:00:00",
		"unix seconds":          "1787695200",
		"unix milliseconds":     "1787695200000",
	} {
		got := parseAntigravityResetTime(raw)
		if got.IsZero() {
			t.Fatalf("%s (%q) did not parse", name, raw)
		}
	}
	if got := parseAntigravityResetTime("2026-09-21T08:00:00Z"); !got.Equal(want) {
		t.Fatalf("reset time = %v, want %v", got, want)
	}
	if got := parseAntigravityResetTime("1787695200"); got.Unix() != 1787695200 {
		t.Fatalf("unix seconds = %v, want epoch 1787695200", got.Unix())
	}
}

// TestFetchAntigravityModelHints_SendsProjectScope pins the request shape the quota windows need:
// the same project the management panel resolves, with an empty-body retry when the project is
// rejected. Without the project the upstream answers with capability hints but no quotaInfo, so
// every model looks un-metered and nothing is ever parked.
func TestFetchAntigravityModelHints_SendsProjectScope(t *testing.T) {
	t.Parallel()

	t.Run("sends the project when the credential has one", func(t *testing.T) {
		t.Parallel()
		var gotBody atomic.Value
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			gotBody.Store(string(body))
			_, _ = w.Write([]byte(`{"webSearchModelIds":[],"models":{"gemini-3-flash":{"quotaInfo":{"remainingFraction":0.26,"resetTime":"2026-09-21T08:00:00Z"}}}}`))
		}))
		defer server.Close()

		svc := &Service{}
		hints, status := svc.fetchAntigravityModelHintsFromURL(t.Context(), server.Client(), server.URL, "token", "proj-123")
		if status != antigravityProbeStatusSuccess {
			t.Fatalf("status = %v, want success", status)
		}
		if body, _ := gotBody.Load().(string); !strings.Contains(body, `"project":"proj-123"`) {
			t.Fatalf("request body = %q, want it to carry the project", body)
		}
		if quota := hints.ModelQuota["gemini-3-flash"]; quota.RemainingFraction != 0.26 {
			t.Fatalf("quota = %#v, want it read from the project-scoped response", quota)
		}
	})

	t.Run("retries without the project when it is rejected", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		var lastBody atomic.Value
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			lastBody.Store(string(body))
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"webSearchModelIds":["gemini-3-flash"]}`))
		}))
		defer server.Close()

		svc := &Service{}
		hints, status := svc.fetchAntigravityModelHintsFromURL(t.Context(), server.Client(), server.URL, "token", "proj-123")
		if status != antigravityProbeStatusSuccess {
			t.Fatalf("status = %v, want success after the fallback", status)
		}
		if calls.Load() != 2 {
			t.Fatalf("calls = %d, want the request retried once", calls.Load())
		}
		if body, _ := lastBody.Load().(string); strings.TrimSpace(body) != "{}" {
			t.Fatalf("fallback body = %q, want {}", body)
		}
		if len(hints.WebSearchModelIDs) != 1 {
			t.Fatalf("hints = %#v, want the fallback response to be used", hints)
		}
	})

	t.Run("omits the project when the credential has none", func(t *testing.T) {
		t.Parallel()
		if got := antigravityModelFetchBody("  "); got != "{}" {
			t.Fatalf("body = %q, want {}", got)
		}
	})

	t.Run("reads the project from metadata then attributes", func(t *testing.T) {
		t.Parallel()
		if got := antigravityModelProjectID(&coreauth.Auth{Metadata: map[string]any{"project_id": " meta-proj "}}); got != "meta-proj" {
			t.Fatalf("project = %q, want meta-proj", got)
		}
		if got := antigravityModelProjectID(&coreauth.Auth{Attributes: map[string]string{"project_id": "attr-proj"}}); got != "attr-proj" {
			t.Fatalf("project = %q, want attr-proj", got)
		}
		if got := antigravityModelProjectID(nil); got != "" {
			t.Fatalf("project = %q, want empty", got)
		}
	})
}
