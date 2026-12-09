package cliproxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// antigravityFetchAvailableModelsResponse carries the per-model quota windows
// returned alongside the capability hints.
type antigravityFetchAvailableModelsResponse struct {
	WebSearchModelIDs []string `json:"webSearchModelIds"`
	Models            map[string]struct {
		QuotaInfo *struct {
			RemainingFraction *float64 `json:"remainingFraction"`
			ResetTime         string   `json:"resetTime"`
		} `json:"quotaInfo"`
	} `json:"models"`
}

// antigravityModelQuota is one model's quota as reported by fetchAvailableModels.
type antigravityModelQuota struct {
	RemainingFraction float64
	ResetAt           time.Time
}

func parseAntigravityModelQuotaMap(body []byte) (map[string]antigravityModelQuota, bool) {
	var parsed antigravityFetchAvailableModelsResponse
	if errUnmarshal := json.Unmarshal(body, &parsed); errUnmarshal != nil {
		return nil, false
	}
	quotas := make(map[string]antigravityModelQuota)
	for modelID, model := range parsed.Models {
		if model.QuotaInfo == nil || model.QuotaInfo.RemainingFraction == nil {
			continue
		}
		normalized := normalizeAntigravityFetchedModelID(modelID)
		if normalized == "" {
			continue
		}
		quotas[normalized] = antigravityModelQuota{
			RemainingFraction: clampAntigravityFraction(*model.QuotaInfo.RemainingFraction),
			ResetAt:           parseAntigravityResetTime(model.QuotaInfo.ResetTime),
		}
	}
	if len(quotas) == 0 {
		return nil, false
	}
	return quotas, true
}

func clampAntigravityFraction(fraction float64) float64 {
	if fraction < 0 {
		return 0
	}
	if fraction > 1 {
		return 1
	}
	return fraction
}

func parseAntigravityResetTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	} {
		if parsed, errParse := time.Parse(layout, normalizeAntigravityFractionalSeconds(raw)); errParse == nil {
			return parsed
		}
	}
	if numeric, errParse := strconv.ParseInt(raw, 10, 64); errParse == nil && numeric > 0 {
		if numeric < 1e11 {
			return time.Unix(numeric, 0).UTC()
		}
		return time.UnixMilli(numeric).UTC()
	}
	if numeric, errParse := strconv.ParseFloat(raw, 64); errParse == nil && numeric > 0 {
		return time.UnixMilli(int64(numeric * 1000)).UTC()
	}
	log.Debugf("antigravity model fetch: unrecognized reset time %q, the model will not be parked", raw)
	return time.Time{}
}

func normalizeAntigravityFractionalSeconds(value string) string {
	dot := strings.IndexByte(value, '.')
	if dot < 0 {
		return value
	}
	end := dot + 1
	for end < len(value) && value[end] >= '0' && value[end] <= '9' {
		end++
	}
	if end-dot-1 <= 9 {
		return value
	}
	return value[:dot+1+9] + value[end:]
}

func antigravityModelProjectID(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		if pid, ok := auth.Metadata["project_id"].(string); ok && strings.TrimSpace(pid) != "" {
			return strings.TrimSpace(pid)
		}
	}
	if auth.Attributes != nil {
		return strings.TrimSpace(auth.Attributes["project_id"])
	}
	return ""
}

func antigravityModelFetchBody(projectID string) string {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return `{}`
	}
	payload, errMarshal := json.Marshal(map[string]string{"project": projectID})
	if errMarshal != nil {
		return `{}`
	}
	return string(payload)
}

// fetchAntigravityModelHintsFromURL fetches capabilities and quota windows for
// one endpoint. The project-scoped body is used first because quotaInfo is only
// returned for a project the token can see.
func (s *Service) fetchAntigravityModelHintsFromURL(ctx context.Context, client *http.Client, baseURL string, accessToken string, projectID string) (antigravityModelCapabilityHints, antigravityProbeStatus) {
	body, status := s.fetchAntigravityModelHintsWithBody(ctx, client, baseURL, accessToken, antigravityModelFetchBody(projectID))
	if status == antigravityProbeStatusAuthError && strings.TrimSpace(projectID) != "" {
		body, status = s.fetchAntigravityModelHintsWithBody(ctx, client, baseURL, accessToken, `{}`)
	}
	if status != antigravityProbeStatusSuccess {
		return antigravityModelCapabilityHints{}, status
	}
	hints, ok := parseAntigravityModelCapabilityHints(body)
	if !ok {
		return antigravityModelCapabilityHints{}, antigravityProbeStatusTransientError
	}
	return hints, antigravityProbeStatusSuccess
}

func (s *Service) fetchAntigravityModelHintsWithBody(ctx context.Context, client *http.Client, baseURL string, accessToken string, requestBody string) ([]byte, antigravityProbeStatus) {
	req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+antigravityModelsPath, strings.NewReader(requestBody))
	if errReq != nil {
		return nil, antigravityProbeStatusTransientError
	}
	req.Close = true
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("User-Agent", antigravityModelUserAgent())

	resp, errDo := client.Do(req)
	if errDo != nil {
		return nil, antigravityProbeStatusTransientError
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("antigravity model probe: close response body error: %v", errClose)
		}
	}()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, antigravityProbeStatusAuthError
	}
	body, errRead := io.ReadAll(resp.Body)
	if errRead != nil {
		return nil, antigravityProbeStatusTransientError
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, antigravityProbeStatusTransientError
	}
	return body, antigravityProbeStatusSuccess
}

func (s *Service) applyAntigravityModelQuota(ctx context.Context, auth *coreauth.Auth, aliasMap map[string]string, quotas map[string]antigravityModelQuota) {
	if s == nil || s.coreManager == nil || auth == nil || len(quotas) == 0 {
		return
	}
	models := GlobalModelRegistry().GetModelsForClient(auth.ID)
	if len(models) == 0 {
		return
	}
	observations := make([]coreauth.ModelQuotaObservation, 0, len(models))
	for _, model := range models {
		if model == nil || strings.TrimSpace(model.ID) == "" {
			continue
		}
		upstreamID := resolveAntigravityUpstreamModelID(model.ID, auth.Prefix, aliasMap)
		quota, ok := quotas[normalizeAntigravityFetchedModelID(upstreamID)]
		if !ok {
			continue
		}
		observations = append(observations, coreauth.ModelQuotaObservation{
			ModelID:           model.ID,
			RemainingFraction: quota.RemainingFraction,
			ResetAt:           quota.ResetAt,
		})
	}
	if len(observations) == 0 {
		return
	}
	parked := s.coreManager.ApplyModelQuotaObservations(ctx, auth.ID, observations)
	if parked > 0 {
		log.Debugf("antigravity model quota: %s parked %d exhausted model(s)", auth.ID, parked)
	}
}
