package config

import "time"

const (
	DefaultPanelGitHubRepository = "https://github.com/router-for-me/Cli-Proxy-API-Management-Center"
	DefaultPprofAddr             = "127.0.0.1:8316"
	DefaultAuthDir               = "~/.cli-proxy-api"
	DefaultDiscoveryServiceType  = "_ai-gateway._tcp"
	DefaultKVStorePath           = "kv.db"
	DefaultThoughtSignatureTTL   = 7 * 24 * time.Hour
	DefaultKVStoreSyncMode       = KVStoreSyncModeSync
	DefaultKVStoreSyncInterval   = 5 * time.Second
	MinKVStoreSyncInterval       = 100 * time.Millisecond

	DefaultOAuthHealthProbeIntervalMinutes           = 15
	DefaultOAuthHealthProbeMinRemainingWeeklyPercent = 10

	// DefaultCLIUserID is used when an OAuth record is written in database mode
	// without an explicit cli_user_id.
	DefaultCLIUserID = "u_10001"
)

// DefaultOAuthHealthProbeMaxWorkers bounds parallel OAuth health probes when the
// configured value is missing or non-positive.
const DefaultOAuthHealthProbeMaxWorkers = 16
