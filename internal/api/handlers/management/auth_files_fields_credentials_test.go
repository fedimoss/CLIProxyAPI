package management

import (
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/pluginhost"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestAuthRecordJSONPreservesPluginStorageTokens(t *testing.T) {
	// 验证数据库保存路径不会丢失插件 StorageJSON 中的 OAuth token。
	host := pluginhost.New()
	auth := host.AuthDataToCoreAuth(pluginapi.AuthData{
		Provider: "zai",
		ID:       "zai-user@example.com",
		FileName: "zai-user@example.com.json",
		Label:    "Z.ai user@example.com",
		StorageJSON: []byte(`{
			"version":1,
			"type":"zai",
			"oauth_access_token":"oauth-token",
			"biz_access_token":"biz-token",
			"zcode_jwt":"jwt-token",
			"api_key":"api-key",
			"project_id":"project-old"
		}`),
		Metadata: map[string]any{
			"type":            "zai",
			"organization_id": "org-1",
			"project_id":      "project-new",
		},
	}, "", "")
	if auth == nil {
		t.Fatal("AuthDataToCoreAuth() = nil, want auth")
	}

	raw, err := authRecordJSON(auth)
	if err != nil {
		t.Fatalf("authRecordJSON() error = %v", err)
	}
	var decoded map[string]any
	if errUnmarshal := json.Unmarshal(raw, &decoded); errUnmarshal != nil {
		t.Fatalf("decode authRecordJSON() result: %v", errUnmarshal)
	}
	want := map[string]any{
		"type":               "zai",
		"oauth_access_token": "oauth-token",
		"biz_access_token":   "biz-token",
		"zcode_jwt":          "jwt-token",
		"api_key":            "api-key",
		"organization_id":    "org-1",
		"project_id":         "project-new",
	}
	for key, wantValue := range want {
		if decoded[key] != wantValue {
			t.Fatalf("authRecordJSON()[%q] = %#v, want %#v (full=%s)", key, decoded[key], wantValue, raw)
		}
	}
}
