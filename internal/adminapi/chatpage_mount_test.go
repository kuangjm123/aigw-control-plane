package adminapi_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go-voy/pkg/aigw"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/chatpage"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestAdminAPIChatPageMount(t *testing.T) {
	dp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" && r.Header.Get("Authorization") == "Bearer vk_mount01.secret999" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"deepseek-flash"}]}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer dp.Close()

	st := memory.New()
	keys, _ := crypto.NewEphemeralKeyRing()
	val := validator.New(st, validator.Policy{BaseURL: aigw.BaseURLPolicy{BlockPrivateIPs: false}, MaxFallbackAttempts: 5})
	srv := adminapi.NewServer(adminapi.Options{
		Store:       st,
		Validator:   val,
		Keys:        keys,
		JWT:         auth.NewJWTManager([]byte("test-jwt-secret-32-bytes-long!!!"), time.Hour),
		GitOps:      gitops.NewEngine(st, val),
		ChatHandler: chatpage.New(chatpage.Options{DataPlaneURL: dp.URL}),
		AdminToken:  "root-admin-token",
	})

	// 1. GET /chat -> 301 /deepseek-chat/
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/chat", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/deepseek-chat/" {
		t.Fatalf("expected /chat -> 301 /deepseek-chat/, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 2. GET /deepseek-chat/ serves without control-plane AdminToken
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /deepseek-chat/, got %d", rec.Code)
	}

	// 3. GET /deepseek-chat/models requires VirtualKey (not AdminToken)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without VK, got %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/deepseek-chat/models", nil)
	req.Header.Set("Authorization", "Bearer vk_mount01.secret999")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid VK, got %d body=%s", rec.Code, rec.Body.String())
	}
}
