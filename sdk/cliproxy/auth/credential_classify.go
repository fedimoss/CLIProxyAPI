package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// CredentialSignalKind describes the credential-level meaning of one upstream response.
type CredentialSignalKind int

const (
	// CredentialSignalNone means the response carries no credential-level verdict, so the
	// caller keeps whatever handling it would apply anyway (per-model cooldown, retry, ...).
	CredentialSignalNone CredentialSignalKind = iota
	// CredentialSignalLimited means the upstream reports the credential's quota as exhausted.
	CredentialSignalLimited
	// CredentialSignalTerminal means the upstream reports the credential itself as unusable
	// (deactivated account, revoked key, unsupported region).
	CredentialSignalTerminal
)

// CredentialSignal is the credential-level verdict extracted from a single upstream response.
//
// It is the only place where provider response shapes are interpreted: the periodic probe, the
// execution result path (MarkResult) and the management API-call path all feed their raw
// (status, body) pair through classifyCredentialResponse and then hand the result to
// ApplyCredentialVerdict.
type CredentialSignal struct {
	Kind       CredentialSignalKind
	Reason     string
	HTTPStatus int
	// WeeklyRemainingPercent is 0..100, or negative when the response carries no weekly window.
	WeeklyRemainingPercent float64
	// NonPenalizing marks a failure that says nothing about this credential (a shared upstream
	// capacity shortage). It may still cool the model down, but it must not count against the
	// credential's health.
	NonPenalizing bool
}

// HasWeeklyRemaining reports whether the response exposed a weekly quota window.
func (s CredentialSignal) HasWeeklyRemaining() bool {
	return s.WeeklyRemainingPercent >= 0
}

// shortUsageLimitResetSeconds separates a transient rate limit from a quota exhaustion worth
// parking the credential for: a usage-limit response with a shorter reset is handled as an
// ordinary cooldown so the account keeps serving until the window actually reopens.
const shortUsageLimitResetSeconds = 1800

// quotaKeywords park the credential (status 3). Terminal keywords disable it (status 2).
// Order matters: the first keyword found wins, and quota keywords are listed first.
var (
	credentialQuotaKeywords    = []string{"usage_limit_reached", "insufficient_quota"}
	credentialTerminalKeywords = []string{
		"account_deactivated",
		"invalid_api_key",
		"unsupported_region",
	}
)

// classifyCredentialResponse interprets one upstream response body.
//
// minRemainingWeeklyPercent is the configured floor for the weekly window; pass 0 to skip the
// threshold comparison. The returned signal never leaves Kind at CredentialSignalNone unless the
// response really carries no credential-level verdict — a missing verdict must not be turned into
// a disabled credential.
func classifyCredentialResponse(httpStatus int, body string, minRemainingWeeklyPercent int) CredentialSignal {
	signal := CredentialSignal{
		Kind:                   CredentialSignalNone,
		Reason:                 strings.TrimSpace(body),
		HTTPStatus:             normalizeCredentialHTTPStatus(httpStatus, body),
		WeeklyRemainingPercent: -1,
	}
	decoded := decodePossibleJSONPayload(body)

	// 1. Explicit keywords anywhere in the body (type fields, messages, nested error objects).
	if keyword, ok := firstCredentialKeyword(decoded); ok {
		switch {
		case isQuotaKeyword(keyword):
			// usage_limit_reached only parks the credential when the reported window is long
			// enough to be a quota exhaustion rather than a momentary rate limit.
			if keyword == "usage_limit_reached" {
				resets, hasResets := usageLimitResetsInSeconds(decoded)
				if !hasResets || resets <= shortUsageLimitResetSeconds {
					return signal
				}
			}
			signal.Kind = CredentialSignalLimited
			if signal.Reason == "" {
				signal.Reason = formatCredentialKeywordReason(keyword)
			}
			return signal
		default:
			signal.Kind = CredentialSignalTerminal
			if signal.Reason == "" {
				signal.Reason = formatCredentialKeywordReason(keyword)
			}
			return signal
		}
	}

	root, isObject := decoded.(map[string]any)
	if !isObject {
		// 2. Usage arrays (Codex usage payload) are the only non-object shape we understand.
		usageSignal, usageVerdict := signalFromUsageEntries(decoded, signal)
		if usageVerdict {
			return usageSignal
		}
		return signal
	}

	// 3. A shared upstream capacity shortage. Antigravity reports it as a Google rpc ErrorInfo
	// reason; the credential is fine and must not be charged for it. It deliberately produces no
	// credential verdict: rotating credentials cannot help while the provider is out of capacity,
	// so the ordinary model cooldown is the right response, not parking the credential.
	if credentialCapacityExhausted(decoded) {
		signal.NonPenalizing = true
		return signal
	}

	// 4. A 401 envelope that mirrors the HTTP status is how ChatGPT/Codex report a credential
	// that must be signed in again.
	if envelopeStatus, ok := intValueFromAny(root["status"]); ok &&
		envelopeStatus == http.StatusUnauthorized && signal.HTTPStatus == http.StatusUnauthorized {
		signal.Kind = CredentialSignalTerminal
		return signal
	}
	if detail, ok := stringValueFromAny(root["detail"]); ok && strings.EqualFold(strings.TrimSpace(detail), "Unauthorized") {
		signal.Kind = CredentialSignalTerminal
		return signal
	}

	// 5. Rate-limit windows (Codex /wham/usage, websocket quota events). The weekly window
	// occupancy is reported even when it does not trigger a verdict.
	windowSignal, windowVerdict := signalFromRateLimitWindows(root, minRemainingWeeklyPercent, signal)
	signal = windowSignal
	if windowVerdict {
		return signal
	}

	// 6. Boolean usage limits nested in the response.
	usageSignal, usageVerdict := signalFromUsageEntries(root, signal)
	signal = usageSignal
	if usageVerdict {
		return signal
	}

	// 7. Nested payloads wrap the same shapes one level deeper.
	for _, key := range []string{"data", "body", "response", "text", "content", "status_message"} {
		nested, ok := root[key]
		if !ok {
			continue
		}
		if nestedSignal := classifyCredentialResponse(signal.HTTPStatus, encodeCredentialBody(nested), minRemainingWeeklyPercent); nestedSignal.Kind != CredentialSignalNone {
			return nestedSignal
		}
	}
	return signal
}

// classifyCredentialError classifies an execution error, preferring the structured body an
// *Error carries over its formatted message.
func classifyCredentialError(err error, minRemainingWeeklyPercent int) CredentialSignal {
	none := CredentialSignal{Kind: CredentialSignalNone, WeeklyRemainingPercent: -1}
	if err == nil {
		return none
	}
	var authErr *Error
	if errors.As(err, &authErr) && authErr != nil {
		signal := classifyCredentialResponse(authErr.HTTPStatus, authErr.Message, minRemainingWeeklyPercent)
		return signal
	}
	return classifyCredentialResponse(statusCodeFromError(err), err.Error(), minRemainingWeeklyPercent)
}

// credentialCapacityExhausted reports a MODEL_CAPACITY_EXHAUSTED style upstream signal: the
// provider is out of capacity for the model, and rotating credentials cannot help.
func credentialCapacityExhausted(value any) bool {
	root, ok := decodePossibleJSONPayload(value).(map[string]any)
	if !ok {
		return false
	}
	// The reason sits on the root for a bare ErrorInfo and under error.details for a Google rpc
	// status envelope, which is how Antigravity reports it.
	nested, _ := decodePossibleJSONPayload(root["error"]).(map[string]any)
	for _, candidate := range []map[string]any{root, nested} {
		if candidate == nil {
			continue
		}
		if reason, okReason := stringValueFromAny(candidate["reason"]); okReason &&
			strings.EqualFold(strings.TrimSpace(reason), "MODEL_CAPACITY_EXHAUSTED") {
			return true
		}
		details, okDetails := decodePossibleJSONPayload(candidate["details"]).([]any)
		if !okDetails {
			continue
		}
		for _, detail := range details {
			entry, okEntry := detail.(map[string]any)
			if !okEntry {
				continue
			}
			if reason, okReason := stringValueFromAny(entry["reason"]); okReason &&
				strings.EqualFold(strings.TrimSpace(reason), "MODEL_CAPACITY_EXHAUSTED") {
				return true
			}
		}
	}
	return false
}

// normalizeCredentialHTTPStatus prefers an explicit status_code carried by the body, which some
// providers return inside a 200 response.
func normalizeCredentialHTTPStatus(httpStatus int, body string) int {
	if data, ok := decodePossibleJSONPayload(body).(map[string]any); ok {
		if statusCode, okStatus := intValueFromAny(data["status_code"]); okStatus && statusCode > 0 {
			return statusCode
		}
	}
	if httpStatus > 0 {
		return httpStatus
	}
	return http.StatusOK
}

// signalFromRateLimitWindows inspects the Codex-style rate-limit windows:
//
//	{"rate_limit": {"allowed": false, "primary_window": {"used_percent": 91, ...}},
//	 "code_review_rate_limit": {...}, "additional_rate_limits": [...]}
func signalFromRateLimitWindows(root map[string]any, minRemainingWeeklyPercent int, signal CredentialSignal) (CredentialSignal, bool) {
	for _, key := range []string{"rate_limit", "code_review_rate_limit"} {
		window, ok := decodePossibleJSONPayload(root[key]).(map[string]any)
		if !ok {
			continue
		}
		remaining, hasRemaining := remainingPercentFromWindow(window["primary_window"])
		if hasRemaining {
			signal.WeeklyRemainingPercent = remaining
		}
		allowed, hasAllowed := boolValueFromAny(window["allowed"])
		limitReached, hasLimitReached := boolValueFromAny(window["limit_reached"])
		if (hasAllowed && !allowed) || (hasLimitReached && limitReached) {
			signal.Kind = CredentialSignalLimited
			signal.Reason = rateLimitExhaustedReason(key, hasAllowed, allowed, hasLimitReached, limitReached)
			return signal, true
		}
		if key == "rate_limit" && hasRemaining && minRemainingWeeklyPercent > 0 && remaining < float64(minRemainingWeeklyPercent) {
			signal.Kind = CredentialSignalLimited
			signal.Reason = "weekly quota remaining " + formatPercent(remaining) + "% is below " + strconv.Itoa(minRemainingWeeklyPercent) + "%"
			return signal, true
		}
	}

	for _, entry := range flattenRateLimitEntries(root["additional_rate_limits"]) {
		window, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		allowed, hasAllowed := boolValueFromAny(window["allowed"])
		limitReached, hasLimitReached := boolValueFromAny(window["limit_reached"])
		if (hasAllowed && !allowed) || (hasLimitReached && limitReached) {
			signal.Kind = CredentialSignalLimited
			signal.Reason = "additional rate limit exhausted"
			return signal, true
		}
	}
	return signal, false
}

func flattenRateLimitEntries(value any) []any {
	switch typed := decodePossibleJSONPayload(value).(type) {
	case []any:
		return typed
	case map[string]any:
		entries := make([]any, 0, len(typed))
		for _, entry := range typed {
			entries = append(entries, entry)
		}
		return entries
	default:
		return nil
	}
}

func rateLimitExhaustedReason(key string, hasAllowed, allowed, hasLimitReached, limitReached bool) string {
	label := key + " exhausted"
	switch key {
	case "rate_limit":
		label = "weekly quota exhausted"
	case "code_review_rate_limit":
		label = "code review weekly quota exhausted"
	}
	reason := label + " (allowed="
	if hasAllowed {
		reason += strconv.FormatBool(allowed)
	} else {
		reason += "unknown"
	}
	reason += ", limit_reached="
	if hasLimitReached {
		reason += strconv.FormatBool(limitReached)
	} else {
		reason += "unknown"
	}
	reason += ")"
	return reason
}

// signalFromUsageEntries understands the boolean usage-limit shape shared by the Codex usage
// payload and its nested usage arrays:
//
//	[{"type":"codex","usage_limit_reached":false,"usage":[{"type":"code_search","usage_limit_reached":true,"resets_in_seconds":86400}]}]
func signalFromUsageEntries(value any, signal CredentialSignal) (CredentialSignal, bool) {
	for _, entry := range usageEntries(value) {
		limitReached, hasLimitReached := boolValueFromAny(entry["usage_limit_reached"])
		if !hasLimitReached || !limitReached {
			continue
		}
		if resets, hasResets := intValueFromAny(entry["resets_in_seconds"]); hasResets && resets <= shortUsageLimitResetSeconds {
			continue
		}
		signal.Kind = CredentialSignalLimited
		reason := "usage limit reached"
		if entryType, ok := stringValueFromAny(entry["type"]); ok && strings.TrimSpace(entryType) != "" {
			reason = "usage limit reached (" + strings.TrimSpace(entryType) + ")"
		}
		signal.Reason = reason
		return signal, true
	}
	return signal, false
}

// usageEntries flattens a usage payload plus every nested "usage" array into candidate entries.
func usageEntries(value any) []map[string]any {
	var entries []map[string]any
	var walk func(any)
	walk = func(current any) {
		switch typed := decodePossibleJSONPayload(current).(type) {
		case map[string]any:
			entries = append(entries, typed)
			walk(typed["usage"])
		case []any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	walk(value)
	return entries
}

// usageLimitResetsInSeconds reports the reset window carried by a usage-limit body. The value may
// sit on the root object, inside an "error" object, or on a usage entry.
func usageLimitResetsInSeconds(value any) (int, bool) {
	if root, ok := decodePossibleJSONPayload(value).(map[string]any); ok {
		if resets, hasResets := intValueFromAny(root["resets_in_seconds"]); hasResets {
			return resets, true
		}
		if errorValue, okError := decodePossibleJSONPayload(root["error"]).(map[string]any); okError {
			if resets, hasResets := intValueFromAny(errorValue["resets_in_seconds"]); hasResets {
				return resets, true
			}
		}
	}
	for _, entry := range usageEntries(value) {
		if resets, hasResets := intValueFromAny(entry["resets_in_seconds"]); hasResets {
			return resets, true
		}
	}
	return 0, false
}

// remainingPercentFromWindow reads the weekly window occupancy as a remaining percentage.
func remainingPercentFromWindow(value any) (float64, bool) {
	data, ok := decodePossibleJSONPayload(value).(map[string]any)
	if !ok {
		return 0, false
	}
	if remainingPercent, okRemaining := floatValueFromAny(data["remaining_percent"]); okRemaining {
		return clampPercent(remainingPercent), true
	}
	if usedPercent, okUsed := floatValueFromAny(data["used_percent"]); okUsed {
		return clampPercent(100 - usedPercent), true
	}
	return 0, false
}

// firstCredentialKeyword returns the first known credential keyword found in the body's string
// values. Object keys are deliberately not scanned: a usage payload carries `usage_limit_reached`
// as a field name whose boolean value may well be false.
func firstCredentialKeyword(value any) (string, bool) {
	switch typed := decodePossibleJSONPayload(value).(type) {
	case string:
		return keywordInText(typed)
	case map[string]any:
		// Structured fields first so a nested message cannot shadow an explicit type or code.
		for _, key := range []string{"type", "code", "error_type", "error", "message", "detail", "description"} {
			child, ok := typed[key]
			if !ok {
				continue
			}
			if keyword, found := firstCredentialKeyword(child); found {
				return keyword, true
			}
		}
		for _, child := range typed {
			text, ok := child.(string)
			if !ok {
				continue
			}
			if keyword, found := keywordInText(text); found {
				return keyword, true
			}
		}
	case []any:
		for _, item := range typed {
			if keyword, found := firstCredentialKeyword(item); found {
				return keyword, true
			}
		}
	}
	return "", false
}

func keywordInText(text string) (string, bool) {
	lowered := strings.ToLower(text)
	for _, keyword := range credentialQuotaKeywords {
		if strings.Contains(lowered, keyword) {
			return keyword, true
		}
	}
	for _, keyword := range credentialTerminalKeywords {
		if strings.Contains(lowered, keyword) {
			return keyword, true
		}
	}
	return "", false
}

func isQuotaKeyword(keyword string) bool {
	for _, quotaKeyword := range credentialQuotaKeywords {
		if keyword == quotaKeyword {
			return true
		}
	}
	return false
}

// formatCredentialKeywordReason renders a keyword-only body into a stable human-readable reason.
func formatCredentialKeywordReason(keyword string) string {
	switch keyword {
	case "usage_limit_reached":
		return "quota exhausted (usage_limit_reached)"
	case "account_deactivated":
		return "account deactivated (account_deactivated)"
	case "insufficient_quota":
		return "insufficient quota (insufficient_quota)"
	case "invalid_api_key":
		return "invalid API key (invalid_api_key)"
	case "unsupported_region":
		return "unsupported region (unsupported_region)"
	default:
		return "error type: " + keyword
	}
}

func encodeCredentialBody(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	encoded, errMarshal := json.Marshal(value)
	if errMarshal != nil {
		return ""
	}
	return string(encoded)
}

// decodePossibleJSONPayload decodes JSON payloads and passes other values through unchanged.
func decodePossibleJSONPayload(payload any) any {
	switch typed := payload.(type) {
	case nil:
		return nil
	case string:
		trimmed := strings.TrimSpace(typed)
		if trimmed == "" {
			return ""
		}
		var decoded any
		if json.Valid([]byte(trimmed)) && json.Unmarshal([]byte(trimmed), &decoded) == nil {
			return decoded
		}
		return trimmed
	case []byte:
		return decodePossibleJSONPayload(string(typed))
	case json.RawMessage:
		return decodePossibleJSONPayload(string(typed))
	default:
		return payload
	}
}

func stringValueFromAny(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	}
	return "", false
}

func boolValueFromAny(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(typed))
		if err == nil {
			return parsed, true
		}
	case json.Number:
		parsed, err := typed.Int64()
		if err == nil {
			return parsed != 0, true
		}
	case float64:
		return typed != 0, true
	}
	return false, false
}

func floatValueFromAny(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case float32:
		return float64(typed), true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case json.Number:
		parsed, err := typed.Float64()
		if err == nil {
			return parsed, true
		}
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(typed), 64)
		if err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func intValueFromAny(value any) (int, bool) {
	switch typed := value.(type) {
	case int:
		return typed, true
	case int32:
		return int(typed), true
	case int64:
		return int(typed), true
	case float64:
		return int(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		if err == nil {
			return int(parsed), true
		}
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(typed))
		if err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func clampPercent(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

func formatPercent(value float64) string {
	rounded := strconv.FormatFloat(value, 'f', 2, 64)
	rounded = strings.TrimRight(strings.TrimRight(rounded, "0"), ".")
	if rounded == "" {
		return "0"
	}
	return rounded
}
