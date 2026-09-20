package auth

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The passive weekly check parks a credential whose own traffic reports a weekly quota window
// below the configured floor. It costs no extra upstream request: the numbers come from the quota
// signals the credential already returned (Quota.Signals).
//
// Providers that publish no weekly window stay untouched — their credentials leave routing
// through an explicit upstream verdict instead. That is a deliberate limit rather than an
// oversight: inventing a window for a provider that does not report one would park accounts on
// guesswork.

// weeklyRemainingPercentFromSignals normalises a credential's own quota signals into "percent of
// the weekly window still available".
func weeklyRemainingPercentFromSignals(provider string, signals map[string]string) (float64, bool) {
	if len(signals) == 0 {
		return 0, false
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "codex":
		// The primary window is the plan's quota window (X-Codex-Primary-Window-Minutes is
		// 10080 for weekly plans); the header reports consumption as a percentage.
		if usedPercent, ok := percentSignal(signals, "X-Codex-Primary-Used-Percent"); ok {
			return clampPercent(100 - usedPercent), true
		}
	case "claude":
		// Anthropic reports the 7d window as a used fraction (0.53 means 53% consumed).
		if usedFraction, ok := percentSignal(signals, "Anthropic-Ratelimit-Unified-7d-Utilization"); ok {
			return clampPercent((1 - usedFraction) * 100), true
		}
	case "devin":
		// Devin's credential refresh already reports what is left, as "42%".
		if remaining, ok := percentSignal(signals, "weekly_quota_remaining_percent"); ok {
			return clampPercent(remaining), true
		}
	}
	return 0, false
}

// percentSignal reads a numeric signal, tolerating a trailing percent sign and a fraction-shaped
// value (Claude's utilization) by returning it as-is: callers know their own unit.
func percentSignal(signals map[string]string, key string) (float64, bool) {
	raw, ok := signals[key]
	if !ok {
		return 0, false
	}
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	if trimmed == "" {
		return 0, false
	}
	value, errParse := strconv.ParseFloat(trimmed, 64)
	if errParse != nil {
		return 0, false
	}
	return value, true
}

// passiveQuotaVerdict returns a quota verdict when the credential's own traffic shows the weekly
// window below the configured floor.
func (m *Manager) passiveQuotaVerdict(auth *Auth) (CredentialVerdict, bool) {
	if m == nil || auth == nil {
		return CredentialVerdict{}, false
	}
	minRemaining := m.oauthHealthProbeMinRemainingWeeklyPercent()
	if minRemaining <= 0 {
		return CredentialVerdict{}, false
	}
	remaining, ok := weeklyRemainingPercentFromSignals(auth.Provider, auth.Quota.Signals)
	if !ok || remaining >= float64(minRemaining) {
		return CredentialVerdict{}, false
	}
	return CredentialVerdict{
		State:      DBStatusQuotaLimited,
		Reason:     "weekly quota remaining " + formatPercent(remaining) + "% is below " + strconv.Itoa(minRemaining) + "%",
		HTTPStatus: http.StatusTooManyRequests,
	}, true
}

// hasCredentialQuotaCooldown reports whether the credential already carries a live credential-wide
// quota cooldown. Such a credential is out of routing already, so the passive weekly check has
// nothing to add and must not overwrite the reason it is parked for.
func hasCredentialQuotaCooldown(auth *Auth, now time.Time) bool {
	if auth == nil {
		return false
	}
	return auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" && auth.Quota.NextRecoverAt.After(now)
}
