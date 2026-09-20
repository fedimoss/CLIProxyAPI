package cliproxy

import (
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
