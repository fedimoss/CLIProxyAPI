package executor

import (
	"net/http"
	"testing"
	"time"
)

// TestAntigravityInPlaceRetryDelay pins the two cases upstream classified but never acted on: a
// rate limit short enough to outlast, and a provider-wide capacity shortage.
func TestAntigravityInPlaceRetryDelay(t *testing.T) {
	t.Parallel()

	shortLimit := `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","metadata":{"quotaResetDelay":"2s"}}]}}`
	capacity := `{"error":{"code":503,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"MODEL_CAPACITY_EXHAUSTED","metadata":{"model":"gemini-3.7-flash-high"}}]}}`
	longLimit := `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","metadata":{"quotaResetDelay":"30m"}}]}}`
	quotaExhausted := `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"}]}}`

	t.Run("short rate limit is waited out in place", func(t *testing.T) {
		t.Parallel()
		wait, retry := antigravityInPlaceRetryDelay(http.StatusTooManyRequests, []byte(shortLimit), 0)
		if !retry {
			t.Fatal("expected an in-place retry for a short rate limit")
		}
		if wait < time.Second {
			t.Fatalf("wait = %v, want at least a second", wait)
		}
		// The budget is small on purpose: a rate limit that keeps firing belongs to a credential
		// switch, not to a client-visible stall.
		if _, retry := antigravityInPlaceRetryDelay(http.StatusTooManyRequests, []byte(shortLimit), antigravityInPlaceRetryAttempts); retry {
			t.Fatalf("in-place retry must stop after %d attempts", antigravityInPlaceRetryAttempts)
		}
	})

	t.Run("capacity shortage is retried in place more generously", func(t *testing.T) {
		t.Parallel()
		wait, retry := antigravityInPlaceRetryDelay(http.StatusTooManyRequests, []byte(capacity), 0)
		if !retry || wait != antigravityCapacityRetryWait {
			t.Fatalf("capacity retry = (%v, %t), want (%v, true)", wait, retry, antigravityCapacityRetryWait)
		}
		if _, retry := antigravityInPlaceRetryDelay(http.StatusTooManyRequests, []byte(capacity), antigravityCapacityRetryAttempts); retry {
			t.Fatalf("capacity retry must stop after %d attempts", antigravityCapacityRetryAttempts)
		}
	})

	t.Run("long rate limits and exhausted quotas switch credentials", func(t *testing.T) {
		t.Parallel()
		for name, body := range map[string]string{"long limit": longLimit, "quota exhausted": quotaExhausted} {
			if _, retry := antigravityInPlaceRetryDelay(http.StatusTooManyRequests, []byte(body), 0); retry {
				t.Fatalf("%s must fall through to a credential switch", name)
			}
		}
	})

	t.Run("non-429 responses never retry in place", func(t *testing.T) {
		t.Parallel()
		if _, retry := antigravityInPlaceRetryDelay(http.StatusServiceUnavailable, []byte(capacity), 0); retry {
			t.Fatal("only 429 responses are retried in place")
		}
	})
}
