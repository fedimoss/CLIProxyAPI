package management

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestUploadAuthFile_PreservesPriorityAttributes(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)

	content := `{"type":"codex","email":"midai0530@gmail.com","priority":98}`

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "codex-midai0530@gmail.com-plus.json")
	if err != nil {
		t.Fatalf("failed to create multipart file: %v", err)
	}
	if _, err = part.Write([]byte(content)); err != nil {
		t.Fatalf("failed to write multipart content: %v", err)
	}
	if err = writer.Close(); err != nil {
		t.Fatalf("failed to close multipart writer: %v", err)
	}

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v0/management/auth-files", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	ctx.Request = req

	h.UploadAuthFile(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected upload status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}

	var payload map[string]any
	if err = json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if status, _ := payload["status"].(string); status != "ok" {
		t.Fatalf("expected status ok, got %#v", payload["status"])
	}

	auth, ok := manager.GetByID("codex-midai0530@gmail.com-plus.json")
	if !ok || auth == nil {
		t.Fatalf("expected uploaded auth record to exist")
	}
	if got := auth.Attributes["priority"]; got != "98" {
		t.Fatalf("priority attribute = %q, want %q", got, "98")
	}
	if got := auth.Metadata["priority"]; got != float64(98) {
		t.Fatalf("priority metadata = %#v, want 98", got)
	}
}

func TestUploadAuthFile_InvokesPostAuthPersistHook(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)

	var hookedAuth *coreauth.Auth
	h.SetPostAuthPersistHook(func(_ context.Context, auth *coreauth.Auth) error {
		if auth != nil {
			hookedAuth = auth.Clone()
		}
		return nil
	})

	content := `{"type":"codex","email":"user@example.com","access_token":"token-123"}`

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "codex-user@example.com.json")
	if err != nil {
		t.Fatalf("failed to create multipart file: %v", err)
	}
	if _, err = part.Write([]byte(content)); err != nil {
		t.Fatalf("failed to write multipart content: %v", err)
	}
	if err = writer.Close(); err != nil {
		t.Fatalf("failed to close multipart writer: %v", err)
	}

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v0/management/auth-files", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	ctx.Request = req

	h.UploadAuthFile(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected upload status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	if hookedAuth == nil {
		t.Fatal("expected postAuthPersistHook to be invoked on auth file upload")
	}
	if hookedAuth.ID != "codex-user@example.com.json" {
		t.Fatalf("hooked auth ID = %q, want codex-user@example.com.json", hookedAuth.ID)
	}
}

type skipFileUploadTestStore struct {
	*memoryAuthStore
}

func (s *skipFileUploadTestStore) SkipFileAuth() bool { return true }

func (s *skipFileUploadTestStore) Save(_ context.Context, auth *coreauth.Auth) (string, error) {
	if auth == nil {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items == nil {
		s.items = make(map[string]*coreauth.Auth)
	}
	id := auth.ID
	if id == "" {
		id = fmt.Sprintf("saved-%d", len(s.items)+1)
	}
	s.items[id] = auth
	return "", nil
}

type uploadTestFile struct {
	name    string
	content string
}

func performDBModeUploadRequest(t *testing.T, h *Handler, files []uploadTestFile) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, file := range files {
		part, err := writer.CreateFormFile("file", file.name)
		if err != nil {
			t.Fatalf("failed to create multipart file: %v", err)
		}
		if _, err = part.Write([]byte(file.content)); err != nil {
			t.Fatalf("failed to write multipart content: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("failed to close multipart writer: %v", err)
	}

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v8/management/credentials", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	ctx.Request = req
	h.UploadAuthFileV8(ctx)
	return rec
}

func TestUploadAuthFileV8_MultipleFilesReceipt(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	store := &skipFileUploadTestStore{memoryAuthStore: &memoryAuthStore{}}
	h.tokenStore = store

	rec := performDBModeUploadRequest(t, h, []uploadTestFile{
		{name: "alpha.json", content: `{"type":"codex","email":"alpha@example.com"}`},
		{name: "beta.json", content: `{"type":"codex","email":"beta@example.com"}`},
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("expected upload status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload["status"] != "ok" {
		t.Fatalf("expected status ok, got %#v", payload["status"])
	}
	if got, _ := payload["uploaded"].(float64); int(got) != 2 {
		t.Fatalf("expected uploaded=2, got %#v", payload["uploaded"])
	}
	files := payload["files"].([]any)
	if len(files) != 2 || files[0] != "alpha.json" || files[1] != "beta.json" {
		t.Fatalf("unexpected uploaded files: %#v", files)
	}
	if len(store.items) != 2 {
		t.Fatalf("expected 2 saved auths, got %d", len(store.items))
	}
}

func TestUploadAuthFileV8_MultipleFilesPartialReceipt(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	store := &skipFileUploadTestStore{memoryAuthStore: &memoryAuthStore{}}
	h.tokenStore = store

	rec := performDBModeUploadRequest(t, h, []uploadTestFile{
		{name: "alpha.json", content: `{"type":"codex","email":"alpha@example.com"}`},
		{name: "broken.json", content: `{not-json`},
	})

	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("expected upload status %d, got %d with body %s", http.StatusMultiStatus, rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload["status"] != "partial" {
		t.Fatalf("expected status partial, got %#v", payload["status"])
	}
	if got, _ := payload["uploaded"].(float64); int(got) != 1 {
		t.Fatalf("expected uploaded=1, got %#v", payload["uploaded"])
	}
	files := payload["files"].([]any)
	if len(files) != 1 || files[0] != "alpha.json" {
		t.Fatalf("unexpected uploaded files: %#v", files)
	}
	failed := payload["failed"].([]any)
	if len(failed) != 1 {
		t.Fatalf("expected 1 failed upload, got %#v", failed)
	}
	failure, _ := failed[0].(map[string]any)
	if failure["name"] != "broken.json" {
		t.Fatalf("expected failed name broken.json, got %#v", failure["name"])
	}
	if msg, _ := failure["error"].(string); msg == "" {
		t.Fatalf("expected non-empty error, got %#v", failure["error"])
	}
	if len(store.items) != 1 {
		t.Fatalf("expected 1 saved auth, got %d", len(store.items))
	}
}

func TestBuildAuthRecordFromJSON_DiscardsManagementState(t *testing.T) {
	record, err := buildAuthRecordFromJSON([]byte(`{"type":"kimi","access_token":"tok","disabled":true,"db_status":3}`))
	if err != nil {
		t.Fatalf("buildAuthRecordFromJSON() error = %v", err)
	}
	if record.Disabled {
		t.Fatal("expected uploaded credential to start enabled")
	}
	if _, ok := record.Metadata["disabled"]; ok {
		t.Fatal("expected disabled to be stripped from imported metadata")
	}
	if _, ok := record.Metadata["db_status"]; ok {
		t.Fatal("expected db_status to be stripped from imported metadata")
	}
	if got := coreauth.DBStatusForAuth(record); got != coreauth.DBStatusActive {
		t.Fatalf("DBStatusForAuth() = %d, want %d", got, coreauth.DBStatusActive)
	}
}

func TestStripAuthManagementState(t *testing.T) {
	raw := `{"type":"kimi","access_token":"tok","disabled":true,"db_status":3}`
	stripped := stripAuthManagementState(raw)

	var parsed map[string]any
	if err := json.Unmarshal([]byte(stripped), &parsed); err != nil {
		t.Fatalf("stripped export is not valid JSON: %v (%s)", err, stripped)
	}
	if _, ok := parsed["disabled"]; ok {
		t.Fatalf("exported JSON still contains disabled: %s", stripped)
	}
	if _, ok := parsed["db_status"]; ok {
		t.Fatalf("exported JSON still contains db_status: %s", stripped)
	}
	if parsed["type"] != "kimi" || parsed["access_token"] != "tok" {
		t.Fatalf("exported JSON lost credential fields: %s", stripped)
	}
}

func TestUploadAuthFileV8_ImportedCredentialStartsActive(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "")
	gin.SetMode(gin.TestMode)

	authDir := t.TempDir()
	manager := coreauth.NewManager(nil, nil, nil)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, manager)
	store := &skipFileUploadTestStore{memoryAuthStore: &memoryAuthStore{}}
	h.tokenStore = store

	rec := performDBModeUploadRequest(t, h, []uploadTestFile{
		{name: "kimi.json", content: `{"type":"kimi","access_token":"tok","disabled":true,"db_status":3}`},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected upload status %d, got %d with body %s", http.StatusOK, rec.Code, rec.Body.String())
	}
	if len(store.items) != 1 {
		t.Fatalf("expected 1 saved auth, got %d", len(store.items))
	}
	for _, saved := range store.items {
		if saved.Disabled {
			t.Fatal("expected imported credential to be enabled")
		}
		if _, ok := saved.Metadata["db_status"]; ok {
			t.Fatal("expected imported credential to drop db_status")
		}
		if got := coreauth.DBStatusForAuth(saved); got != coreauth.DBStatusActive {
			t.Fatalf("DBStatusForAuth() = %d, want %d", got, coreauth.DBStatusActive)
		}
	}
}
