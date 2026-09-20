package auth

import (
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

// Credential health is an in-memory, decaying record of recent failures used to bias selection
// away from credentials that keep failing. It is deliberately not persisted: a restart starts
// every credential out healthy again, and the cooldown state that actually gates routing is
// persisted separately.
//
// The shape follows codex2api's scheduler score: streaks plus timestamped penalties that decay
// linearly, so a credential recovers by staying quiet rather than by an explicit reset.

const (
	authHealthTierHealthy = "healthy"
	authHealthTierWarm    = "warm"
	authHealthTierRisky   = "risky"

	// authHealthHealthyScore and authHealthWarmScore are the tier boundaries.
	authHealthHealthyScore = 85.0
	authHealthWarmScore    = 60.0
)

const (
	authHealthUnauthorizedPenalty = 50.0
	authHealthRateLimitPenalty    = 22.0
	authHealthTimeoutPenalty      = 18.0
	authHealthServerPenalty       = 12.0

	authHealthUnauthorizedWindow = 24 * time.Hour
	authHealthRateLimitWindow    = time.Hour
	authHealthTransientWindow    = 15 * time.Minute

	// authHealthFailureStreakPenalty is charged per consecutive failure, capped so that a single
	// bad streak cannot push a credential to the bottom on its own.
	authHealthFailureStreakPenalty = 6.0
	authHealthFailureStreakCap     = 4
	// authHealthSuccessStreakBonus rewards a credential that answers reliably.
	authHealthSuccessStreakBonus = 2.0
	authHealthSuccessStreakCap   = 6
)

// Failure kinds tracked separately because they decay on different windows.
const (
	authHealthFailureUnauthorized = "unauthorized"
	authHealthFailureRateLimited  = "rate_limited"
	authHealthFailureTimeout      = "timeout"
	authHealthFailureServer       = "server"
	authHealthFailureOther        = "other"
)

// authHealth is the failure history of one credential. Every field is a plain value, so
// Auth.Clone's struct copy carries the whole record without extra code.
type authHealth struct {
	failureStreak int
	successStreak int

	lastUnauthorizedAt time.Time
	lastRateLimitedAt  time.Time
	lastTimeoutAt      time.Time
	lastServerErrorAt  time.Time

	// tier is recomputed on every event so selection can read it without doing arithmetic.
	tier string
}

// authHealthBreakdown explains a score, so a log line can say why a credential was demoted.
type authHealthBreakdown struct {
	Unauthorized  float64
	RateLimited   float64
	Timeout       float64
	Server        float64
	FailureStreak float64
	SuccessStreak float64
	Score         float64
	Tier          string
}

// authHealthScore returns the credential's current score and its breakdown.
//
// The score is computed on demand rather than stored: it is a pure function of the recorded
// timestamps, so a credential that stops failing climbs back without any background work.
func (a *Auth) authHealthScore(now time.Time) authHealthBreakdown {
	breakdown := authHealthBreakdown{Score: 100}
	if a == nil {
		return breakdown
	}
	breakdown.Unauthorized = linearDecay(authHealthUnauthorizedPenalty, now.Sub(a.health.lastUnauthorizedAt), authHealthUnauthorizedWindow)
	breakdown.RateLimited = linearDecay(authHealthRateLimitPenalty, now.Sub(a.health.lastRateLimitedAt), authHealthRateLimitWindow)
	breakdown.Timeout = linearDecay(authHealthTimeoutPenalty, now.Sub(a.health.lastTimeoutAt), authHealthTransientWindow)
	breakdown.Server = linearDecay(authHealthServerPenalty, now.Sub(a.health.lastServerErrorAt), authHealthTransientWindow)
	breakdown.FailureStreak = float64(minInt(a.health.failureStreak, authHealthFailureStreakCap)) * authHealthFailureStreakPenalty
	breakdown.SuccessStreak = float64(minInt(a.health.successStreak, authHealthSuccessStreakCap)) * authHealthSuccessStreakBonus

	breakdown.Score = 100 - breakdown.Unauthorized - breakdown.RateLimited - breakdown.Timeout -
		breakdown.Server - breakdown.FailureStreak + breakdown.SuccessStreak
	if breakdown.Score < 0 {
		breakdown.Score = 0
	}
	switch {
	case breakdown.Score < authHealthWarmScore:
		breakdown.Tier = authHealthTierRisky
	case breakdown.Score < authHealthHealthyScore:
		breakdown.Tier = authHealthTierWarm
	default:
		breakdown.Tier = authHealthTierHealthy
	}
	return breakdown
}

// authHealthTier reports the tier recorded by the last event. An unknown tier means no failure has
// ever been recorded, which is healthy.
func (a *Auth) authHealthTier() string {
	if a == nil || a.health.tier == "" {
		return authHealthTierHealthy
	}
	return a.health.tier
}

// recordAuthHealthFailure charges one failure of the given kind and refreshes the tier.
func (a *Auth) recordAuthHealthFailure(kind string, now time.Time) {
	if a == nil {
		return
	}
	previous := a.authHealthTier()
	switch strings.TrimSpace(kind) {
	case authHealthFailureUnauthorized:
		a.health.lastUnauthorizedAt = now
	case authHealthFailureRateLimited:
		a.health.lastRateLimitedAt = now
	case authHealthFailureTimeout:
		a.health.lastTimeoutAt = now
	case authHealthFailureServer:
		a.health.lastServerErrorAt = now
	default:
		// An unclassified failure still counts towards the streak.
	}
	a.health.failureStreak++
	a.health.successStreak = 0
	next := a.authHealthScore(now)
	a.health.tier = next.Tier
	if next.Tier != previous {
		logHealthTierChange(a, previous, next)
	}
}

// recordAuthHealthSuccess credits one successful request and refreshes the tier.
func (a *Auth) recordAuthHealthSuccess(now time.Time) {
	if a == nil {
		return
	}
	previous := a.authHealthTier()
	a.health.failureStreak = 0
	a.health.successStreak++
	next := a.authHealthScore(now)
	a.health.tier = next.Tier
	if next.Tier != previous {
		logHealthTierChange(a, previous, next)
	}
}

// authHealthFailureKindForError classifies an execution error into the decay window it charges.
func authHealthFailureKindForError(err *Error) string {
	if err == nil {
		return authHealthFailureOther
	}
	switch statusCodeFromResult(err) {
	case 401, 403:
		return authHealthFailureUnauthorized
	case 429:
		return authHealthFailureRateLimited
	case 408:
		return authHealthFailureTimeout
	}
	if status := statusCodeFromResult(err); status >= 500 && status < 600 {
		return authHealthFailureServer
	}
	if isCloudflareChallengeResultError(err) {
		return authHealthFailureServer
	}
	if isAuthHealthTimeoutError(err) {
		return authHealthFailureTimeout
	}
	return authHealthFailureOther
}

// isAuthHealthTimeoutError reports a transport-level timeout that carries no HTTP status.
func isAuthHealthTimeoutError(err *Error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Message)
	return strings.Contains(message, "timeout") || strings.Contains(message, "deadline exceeded")
}

// isNonPenalizingResultError reports failures that say nothing about this credential: a shared
// upstream capacity shortage is the provider's problem, and charging it would demote every
// credential that happens to be routed there while the outage lasts.
func isNonPenalizingResultError(err *Error) bool {
	if err == nil {
		return false
	}
	return classifyCredentialError(err, 0).NonPenalizing
}

// linearDecay is the penalty curve: full at the moment of the event, zero once the window passes.
func linearDecay(base float64, elapsed, window time.Duration) float64 {
	if window <= 0 || elapsed >= window {
		return 0
	}
	if elapsed <= 0 {
		return base
	}
	return base * (1.0 - float64(elapsed)/float64(window))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// logHealthTierChange makes a demotion explainable after the fact: the breakdown names the
// penalty that caused it.
func logHealthTierChange(auth *Auth, previous string, next authHealthBreakdown) {
	if auth == nil {
		return
	}
	authID, provider := auth.ID, auth.Provider
	entry := log.WithFields(log.Fields{
		"auth_id":  authID,
		"provider": provider,
		"from":     previous,
		"to":       next.Tier,
		"score":    next.Score,
		"penalty": log.Fields{
			"unauthorized": next.Unauthorized,
			"rate_limited": next.RateLimited,
			"timeout":      next.Timeout,
			"server":       next.Server,
			"streak":       next.FailureStreak,
			"success":      next.SuccessStreak,
		},
	})
	if next.Tier == authHealthTierHealthy {
		entry.Debug("credential health recovered")
		return
	}
	entry.Debug("credential health degraded")
}
