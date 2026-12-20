package adminapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go-voy/pkg/aigw"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestProviderListDetectAutoFetchAndRBAC(t *testing.T) {
	var vendorModelsPhase atomic.Int32
	vendorModelsPhase.Store(1)

	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-live-vendor" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid api key"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/models":
			if vendorModelsPhase.Load() == 1 {
				_, _ = w.Write([]byte(`{
					"data": [
						{"id": "model-alpha"},
						{"id": "model-beta"},
						{"id": "text-embedding-v1"}
					]
				}`))
			} else {
				// Phase 2: model-beta discontinued!
				_, _ = w.Write([]byte(`{
					"data": [
						{"id": "model-alpha"},
						{"id": "model-gamma"}
					]
				}`))
			}
		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"hi"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer vendor.Close()

	st := memory.New()
	keys, _ := crypto.NewEphemeralKeyRing()
	val := validator.New(st, validator.Policy{
		BaseURL:             aigw.BaseURLPolicy{BlockPrivateIPs: false},
		MaxFallbackAttempts: 5,
	})
	jwtMgr := auth.NewJWTManager([]byte("test-jwt-secret-32-bytes-long!!!"), time.Hour)
	srv := adminapi.NewServer(adminapi.Options{
		Store:      st,
		Validator:  val,
		Keys:       keys,
		JWT:        jwtMgr,
		GitOps:     gitops.NewEngine(st, val),
		AdminToken: "root-admin-token",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	rootTok := "root-admin-token"
	ownerATok := registerAndGetToken(t, ts.URL, "owner_a", "oa@co.io", "pass12345")
	ownerBTok := registerAndGetToken(t, ts.URL, "owner_b", "ob@co.io", "pass12345")

	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a", map[string]any{"display_name": "Team A"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b", map[string]any{"display_name": "Team B"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a/members/owner_a", map[string]any{"user_id": "usr_owner_a", "role": "ROLE_OWNER", "status": "STATUS_ACTIVE"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b/members/owner_b", map[string]any{"user_id": "usr_owner_b", "role": "ROLE_OWNER", "status": "STATUS_ACTIVE"}, http.StatusOK)

	// 1. Flow 1: Side-effect-free manual list on unsaved draft.
	var listRes struct {
		Models    []struct{ ID string `json:"id"` } `json:"models"`
		Retrieval int                               `json:"retrieval"`
	}
	mustStatusOut(t, ts.URL, rootTok, http.MethodPost, "/api/v1/providers/list", map[string]any{
		"base_url":     vendor.URL,
		"api_key":      "sk-live-vendor",
		"insecure_tls": true,
	}, http.StatusOK, &listRes)
	if len(listRes.Models) != 2 || listRes.Retrieval != 1 {
		t.Fatalf("unexpected draft list result: %+v", listRes)
	}
	// Verify zero side effects: store must still have 0 pools.
	if pools, _ := st.ListProviderPools(t.Context()); len(pools) != 0 {
		t.Fatalf("expected draft list to have zero side effects, got %d pools", len(pools))
	}

	// 2. Flow 2: Side-effect-free manual detect (Mode A).
	var detectRes struct {
		Results []struct {
			Protocol string `json:"protocol"`
			OK       bool   `json:"ok"`
		} `json:"results"`
	}
	mustStatusOut(t, ts.URL, rootTok, http.MethodPost, "/api/v1/providers/detect", map[string]any{
		"base_url":     vendor.URL,
		"api_key":      "sk-live-vendor",
		"picked":       []string{"model-alpha"},
		"insecure_tls": true,
	}, http.StatusOK, &detectRes)
	chatOK := false
	for _, r := range detectRes.Results {
		if r.Protocol == "chat" && r.OK {
			chatOK = true
		}
	}
	if !chatOK {
		t.Fatalf("expected chat protocol to detect OK, got %+v", detectRes.Results)
	}

	// 3. Flow 3: Save provider with empty models -> post-save auto-fetch populates models & ai_routes!
	var saved map[string]any
	mustStatusOut(t, ts.URL, rootTok, http.MethodPost, "/api/v1/providers", map[string]any{
		"id":           "mockvendor",
		"base_url":     vendor.URL,
		"api_key":      "sk-live-vendor",
		"models":       []string{},
		"set_default":  true,
		"insecure_tls": true,
	}, http.StatusOK, &saved)
	rawModels, _ := json.Marshal(saved["models"])
	if string(rawModels) != `["model-alpha","model-beta"]` {
		t.Fatalf("expected post-save auto-fetch to populate models, got %s", string(rawModels))
	}

	// Add a manually-typed model alongside live models, then simulate vendor discontinuing model-beta.
	mustStatus(t, ts.URL, rootTok, http.MethodPost, "/api/v1/providers", map[string]any{
		"id":           "mockvendor",
		"base_url":     vendor.URL,
		"models":       []string{"model-alpha", "model-beta", "manual-only-model"},
		"insecure_tls": true,
	}, http.StatusOK)

	vendorModelsPhase.Store(2)
	var refreshRes struct {
		DroppedModels []string `json:"dropped_models"`
		ActiveModels  []string `json:"active_models"`
	}
	mustStatusOut(t, ts.URL, rootTok, http.MethodPost, "/api/v1/providers/mockvendor/refresh", map[string]any{
		"insecure_tls": true,
	}, http.StatusOK, &refreshRes)
	if len(refreshRes.DroppedModels) != 1 || refreshRes.DroppedModels[0] != "model-beta" {
		t.Fatalf("expected model-beta dropped on refresh, got %+v", refreshRes)
	}
	// manual-only-model MUST be preserved!
	hasManual := false
	for _, m := range refreshRes.ActiveModels {
		if m == "manual-only-model" {
			hasManual = true
		}
	}
	if !hasManual {
		t.Fatalf("expected manual-only-model preserved after refresh, got %+v", refreshRes.ActiveModels)
	}

	// 4. RBAC isolation: Team A owner cannot probe using platform secret; can probe using own team secret.
	if code := doReq(t, ts.URL, ownerATok, http.MethodPost, "/api/v1/teams/team_a/providers/list", map[string]any{
		"base_url":             vendor.URL,
		"existing_secret_name": "sds/mockvendor-k1",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when team owner probes with platform secret, got %d", code)
	}
	// Team A saves its own BYOK provider, then probes reusing its own stored secret without re-entering api_key.
	mustStatus(t, ts.URL, ownerATok, http.MethodPost, "/api/v1/teams/team_a/providers", map[string]any{
		"id":           "teamvendor",
		"base_url":     vendor.URL,
		"api_key":      "sk-live-vendor",
		"models":       []string{"model-alpha"},
		"insecure_tls": true,
	}, http.StatusOK)
	mustStatus(t, ts.URL, ownerATok, http.MethodPost, "/api/v1/teams/team_a/providers/list", map[string]any{
		"id":           "teamvendor",
		"insecure_tls": true,
	}, http.StatusOK)
	// Team B owner cannot refresh or probe Team A's provider.
	if code := doReq(t, ts.URL, ownerBTok, http.MethodPost, "/api/v1/teams/team_a/providers/teamvendor/refresh", map[string]any{}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when team_b owner refreshes team_a provider, got %d", code)
	}
}
