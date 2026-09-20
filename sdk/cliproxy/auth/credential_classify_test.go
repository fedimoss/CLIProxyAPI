package auth

import (
	"net/http"
	"testing"
)

func TestClassifyCredentialResponse(t *testing.T) {
	t.Parallel()

	const threshold = 90
	tests := []struct {
		name           string
		status         int
		body           string
		wantKind       CredentialSignalKind
		wantReason     string
		wantRemaining  float64
		wantHTTPStatus int
	}{
		{
			name:   "codex deactivated account envelope",
			status: http.StatusUnauthorized,
			body:   `{"error":{"message":"Your OpenAI account has been deactivated, please check your email for more information.","type":"invalid_request_error","code":"account_deactivated"},"status":401}`,
			// The raw upstream text is what lands in the DB error_reason column.
			wantKind:       CredentialSignalTerminal,
			wantReason:     `{"error":{"message":"Your OpenAI account has been deactivated, please check your email for more information.","type":"invalid_request_error","code":"account_deactivated"},"status":401}`,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusUnauthorized,
		},
		{
			name:           "codex invalidated token envelope",
			status:         http.StatusUnauthorized,
			body:           `{"error":{"message":"Your authentication token has been invalidated. Please try signing in again.","type":"invalid_request_error","code":"token_invalidated"},"status":401}`,
			wantKind:       CredentialSignalTerminal,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusUnauthorized,
		},
		{
			name:           "unauthorized detail envelope",
			status:         http.StatusUnauthorized,
			body:           `{"detail":"Unauthorized"}`,
			wantKind:       CredentialSignalTerminal,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusUnauthorized,
		},
		{
			name:           "usage limit reached with long reset parks the credential",
			status:         http.StatusTooManyRequests,
			body:           `{"error":{"type":"usage_limit_reached","message":"The usage limit has been reached","plan_type":"plus","resets_at":1776326990,"resets_in_seconds":86400}}`,
			wantKind:       CredentialSignalLimited,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusTooManyRequests,
		},
		{
			name:           "usage limit reached with short reset stays a plain cooldown",
			status:         http.StatusTooManyRequests,
			body:           `{"error":{"type":"usage_limit_reached","message":"The usage limit has been reached","resets_in_seconds":1200}}`,
			wantKind:       CredentialSignalNone,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusTooManyRequests,
		},
		{
			name:           "usage limit reached right at the boundary parks the credential",
			status:         http.StatusTooManyRequests,
			body:           `{"error":{"type":"usage_limit_reached","message":"limited","resets_in_seconds":1801}}`,
			wantKind:       CredentialSignalLimited,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusTooManyRequests,
		},
		{
			name:           "insufficient quota keyword",
			status:         http.StatusForbidden,
			body:           `{"error":{"type":"insufficient_quota","message":"You exceeded your current quota"}}`,
			wantKind:       CredentialSignalLimited,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusForbidden,
		},
		{
			name:           "invalid api key keyword",
			status:         http.StatusUnauthorized,
			body:           `{"error":{"type":"invalid_api_key","message":"Incorrect API key provided"}}`,
			wantKind:       CredentialSignalTerminal,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusUnauthorized,
		},
		{
			name:           "codex weekly window exhausted",
			status:         http.StatusOK,
			body:           `{"rate_limit":{"allowed":false,"limit_reached":true,"primary_window":{"used_percent":100,"window_minutes":10080}}}`,
			wantKind:       CredentialSignalLimited,
			wantReason:     "weekly quota exhausted (allowed=false, limit_reached=true)",
			wantRemaining:  0,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "codex weekly window below the configured threshold",
			status:         http.StatusOK,
			body:           `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":25}}}`,
			wantKind:       CredentialSignalLimited,
			wantReason:     "weekly quota remaining 75% is below 90%",
			wantRemaining:  75,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "codex weekly window above the configured threshold stays healthy",
			status:         http.StatusOK,
			body:           `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"remaining_percent":95}}}`,
			wantKind:       CredentialSignalNone,
			wantRemaining:  95,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "codex weekly window exactly at the threshold stays healthy",
			status:         http.StatusOK,
			body:           `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"remaining_percent":90}}}`,
			wantKind:       CredentialSignalNone,
			wantRemaining:  90,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "codex code review window exhausted",
			status:         http.StatusOK,
			body:           `{"code_review_rate_limit":{"allowed":false,"limit_reached":false}}`,
			wantKind:       CredentialSignalLimited,
			wantReason:     "code review weekly quota exhausted (allowed=false, limit_reached=false)",
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "codex additional rate limit exhausted",
			status:         http.StatusOK,
			body:           `{"additional_rate_limits":[{"allowed":false,"limit_reached":false}]}`,
			wantKind:       CredentialSignalLimited,
			wantReason:     "additional rate limit exhausted",
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "usage array boolean form with long reset",
			status:         http.StatusOK,
			body:           `[{"type":"codex","usage_limit_reached":false,"usage":[{"type":"code_search","usage_limit_reached":true,"resets_in_seconds":86400}]}]`,
			wantKind:       CredentialSignalLimited,
			wantReason:     "usage limit reached (code_search)",
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "usage array boolean false is not a signal",
			status:         http.StatusOK,
			body:           `[{"type":"codex","usage_limit_reached":false,"usage":[{"type":"code_search","usage_limit_reached":false,"resets_in_seconds":86400}]}]`,
			wantKind:       CredentialSignalNone,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "generic forbidden outage body is not a credential verdict",
			status:         http.StatusForbidden,
			body:           `{"status":403,"detail":"Forbidden","message":"HTTP 403"}`,
			wantKind:       CredentialSignalNone,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusForbidden,
		},
		{
			name:           "plain rate limit without quota window is not a credential verdict",
			status:         http.StatusTooManyRequests,
			body:           `{"error":{"message":"Rate limit exceeded","type":"requests","code":"rate_limit_exceeded"}}`,
			wantKind:       CredentialSignalNone,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusTooManyRequests,
		},
		{
			name:           "healthy usage payload",
			status:         http.StatusOK,
			body:           `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":10,"window_minutes":10080}},"plan_type":"plus"}`,
			wantKind:       CredentialSignalNone,
			wantRemaining:  90,
			wantHTTPStatus: http.StatusOK,
		},
		{
			name:           "body status_code overrides a 200 transport status",
			status:         http.StatusOK,
			body:           `{"status_code":429,"error":{"type":"usage_limit_reached","resets_in_seconds":7200}}`,
			wantKind:       CredentialSignalLimited,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusTooManyRequests,
		},
		{
			name:           "empty body carries no verdict",
			status:         http.StatusBadGateway,
			body:           "",
			wantKind:       CredentialSignalNone,
			wantRemaining:  -1,
			wantHTTPStatus: http.StatusBadGateway,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			got := classifyCredentialResponse(testCase.status, testCase.body, threshold)
			if got.Kind != testCase.wantKind {
				t.Fatalf("kind = %v, want %v (reason=%q)", got.Kind, testCase.wantKind, got.Reason)
			}
			if testCase.wantReason != "" && got.Reason != testCase.wantReason {
				t.Fatalf("reason = %q, want %q", got.Reason, testCase.wantReason)
			}
			if testCase.wantKind != CredentialSignalNone && got.Reason == "" {
				t.Fatalf("verdict without a reason: %+v", got)
			}
			if got.WeeklyRemainingPercent != testCase.wantRemaining {
				t.Fatalf("weekly remaining = %v, want %v", got.WeeklyRemainingPercent, testCase.wantRemaining)
			}
			if got.HTTPStatus != testCase.wantHTTPStatus {
				t.Fatalf("http status = %d, want %d", got.HTTPStatus, testCase.wantHTTPStatus)
			}
		})
	}
}

func TestClassifyCredentialResponse_ThresholdDisabled(t *testing.T) {
	t.Parallel()

	body := `{"rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":99}}}`
	got := classifyCredentialResponse(http.StatusOK, body, 0)
	if got.Kind != CredentialSignalNone {
		t.Fatalf("kind = %v, want none when the threshold is disabled", got.Kind)
	}
	if !got.HasWeeklyRemaining() || got.WeeklyRemainingPercent != 1 {
		t.Fatalf("weekly remaining = %v (has=%t), want 1", got.WeeklyRemainingPercent, got.HasWeeklyRemaining())
	}
}

func TestClassifyCredentialResponse_CredentialFailureIsNotARequestFault(t *testing.T) {
	t.Parallel()

	// A 401 credential verdict must be recognised regardless of the generic invalid_request_error
	// type the upstream pairs it with, otherwise the request would be reported to the caller
	// instead of failing over to a sibling credential.
	body := `{"error":{"message":"deactivated","type":"invalid_request_error","code":"account_deactivated"},"status":401}`
	got := classifyCredentialResponse(http.StatusUnauthorized, body, 90)
	if got.Kind != CredentialSignalTerminal {
		t.Fatalf("kind = %v, want terminal", got.Kind)
	}
}
