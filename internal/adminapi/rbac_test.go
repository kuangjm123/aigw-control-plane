package adminapi_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestRegisterLoginAndMultiTeamRBAC(t *testing.T) {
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

	// 1. Self-register alice & bob (neither is platform admin).
	aliceTok := registerAndGetToken(t, ts.URL, "alice", "alice@co.io", "pass12345")
	bobTok := registerAndGetToken(t, ts.URL, "bob", "bob@co.io", "pass12345")

	// Unassigned user cannot view secrets, nodes, or global topology resources.
	if code := doReq(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/secrets", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unassigned user reading secrets, got %d", code)
	}
	if code := doReq(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/nodes", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unassigned user reading nodes, got %d", code)
	}
	for _, p := range []string{"/api/v1/clusters", "/api/v1/provider-pools", "/api/v1/routes", "/api/v1/fallback-policies", "/api/v1/rate-limit-policies", "/api/v1/quota-policies"} {
		if code := doReq(t, ts.URL, aliceTok, http.MethodGet, p, nil, nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-admin reading %s, got %d", p, code)
		}
	}

	// 2. Platform admin provisions HMAC secret, two teams, and team members.
	rootTok := "root-admin-token"
	mustStatus(t, ts.URL, rootTok, http.MethodPost, "/api/v1/secrets", map[string]any{
		"name": "sds/vk-hmac-v1", "kind": "GENERIC", "purpose": "VK_HMAC", "value": "hmac-secret-32-bytes-key!!!!!!!!",
	}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a", map[string]any{"display_name": "Team A"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b", map[string]any{"display_name": "Team B"}, http.StatusOK)

	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a/members/alice", map[string]any{
		"user_id": "usr_alice", "role": "ROLE_MEMBER", "status": "STATUS_ACTIVE",
	}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a/members/other", map[string]any{
		"user_id": "usr_other", "role": "ROLE_MEMBER", "status": "STATUS_ACTIVE",
	}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b/members/bob", map[string]any{
		"user_id": "usr_bob", "role": "ROLE_VIEWER", "status": "STATUS_ACTIVE",
	}, http.StatusOK)

	// 3. Alice (ROLE_MEMBER in team_a) sees only team_a, cannot touch team_b or other's key.
	var aliceTeams []map[string]any
	mustStatusOut(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/teams", nil, http.StatusOK, &aliceTeams)
	if len(aliceTeams) != 1 || aliceTeams[0]["team_id"] != "team_a" {
		t.Fatalf("expected alice to see only team_a, got %+v", aliceTeams)
	}
	if code := doReq(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/teams/team_b/virtual-keys", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 accessing team_b, got %d", code)
	}
	// Alice can create her own VK, but not for "other".
	mustStatus(t, ts.URL, aliceTok, http.MethodPost, "/api/v1/teams/team_a/virtual-keys", map[string]any{
		"member_id": "alice", "verifier_secret_name": "sds/vk-hmac-v1", "allowed_models": []string{"*"}, "allowed_routes": []string{"*"},
	}, http.StatusCreated)
	if code := doReq(t, ts.URL, aliceTok, http.MethodPost, "/api/v1/teams/team_a/virtual-keys", map[string]any{
		"member_id": "other", "verifier_secret_name": "sds/vk-hmac-v1", "allowed_models": []string{"*"}, "allowed_routes": []string{"*"},
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when ROLE_MEMBER creates VK for another member, got %d", code)
	}

	// 4. Bob (ROLE_VIEWER in team_b) can read team_b VKs & audit logs, but cannot create VKs.
	mustStatus(t, ts.URL, bobTok, http.MethodGet, "/api/v1/teams/team_b/virtual-keys", nil, http.StatusOK)
	mustStatus(t, ts.URL, bobTok, http.MethodGet, "/api/v1/audit-logs?team_id=team_b", nil, http.StatusOK)
	if code := doReq(t, ts.URL, bobTok, http.MethodPost, "/api/v1/teams/team_b/virtual-keys", map[string]any{
		"member_id": "bob", "verifier_secret_name": "sds/vk-hmac-v1", "allowed_models": []string{"*"}, "allowed_routes": []string{"*"},
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when ROLE_VIEWER creates VK, got %d", code)
	}
}

func TestDualTierSecretIsolation(t *testing.T) {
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
	adminATok := registerAndGetToken(t, ts.URL, "admin_a", "a@co.io", "pass12345")
	adminBTok := registerAndGetToken(t, ts.URL, "admin_b", "b@co.io", "pass12345")
	memberATok := registerAndGetToken(t, ts.URL, "member_a", "ma@co.io", "pass12345")

	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a", map[string]any{"display_name": "Team A"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b", map[string]any{"display_name": "Team B"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a/members/admin_a", map[string]any{"user_id": "usr_admin_a", "role": "ROLE_ADMIN", "status": "STATUS_ACTIVE"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a/members/member_a", map[string]any{"user_id": "usr_member_a", "role": "ROLE_MEMBER", "status": "STATUS_ACTIVE"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b/members/admin_b", map[string]any{"user_id": "usr_admin_b", "role": "ROLE_ADMIN", "status": "STATUS_ACTIVE"}, http.StatusOK)

	// 1. Super-admin creates a platform-wide secret (no plaintext returned; team admins cannot list /api/v1/secrets).
	var platResp map[string]any
	mustStatusOut(t, ts.URL, rootTok, http.MethodPost, "/api/v1/secrets", map[string]any{
		"name": "sds/platform-openai", "kind": "GENERIC", "purpose": "PROVIDER_CREDENTIAL", "value": "sk-platform-super-secret",
	}, http.StatusOK, &platResp)
	if _, hasVal := platResp["value"]; hasVal {
		t.Fatalf("plaintext secret value must never be returned")
	}
	if code := doReq(t, ts.URL, adminATok, http.MethodGet, "/api/v1/secrets", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for team admin reading platform secrets, got %d", code)
	}

	// 2. Team A admin creates a team_a secret; response contains no plaintext.
	mustStatus(t, ts.URL, adminATok, http.MethodPost, "/api/v1/teams/team_a/secrets", map[string]any{
		"name": "sds/team-a-openai", "value": "sk-team-a-secret",
	}, http.StatusOK)

	// Team A admin sees ONLY team_a's secret (not platform secret, not team_b).
	var listA []map[string]any
	mustStatusOut(t, ts.URL, adminATok, http.MethodGet, "/api/v1/teams/team_a/secrets", nil, http.StatusOK, &listA)
	if len(listA) != 1 || listA[0]["name"] != "sds/team-a-openai" {
		t.Fatalf("expected only team_a secret, got %+v", listA)
	}

	// 3. Team B admin cannot list, overwrite, or delete Team A's secret, nor overwrite platform secret.
	if code := doReq(t, ts.URL, adminBTok, http.MethodGet, "/api/v1/teams/team_a/secrets", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for team_b admin reading team_a secrets, got %d", code)
	}
	if code := doReq(t, ts.URL, adminBTok, http.MethodPost, "/api/v1/teams/team_b/secrets", map[string]any{
		"name": "sds/team-a-openai", "value": "hijack",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for team_b admin hijacking team_a secret name, got %d", code)
	}
	if code := doReq(t, ts.URL, adminBTok, http.MethodPost, "/api/v1/teams/team_b/secrets", map[string]any{
		"name": "sds/platform-openai", "value": "hijack",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for team_b admin hijacking platform secret name, got %d", code)
	}
	if code := doReq(t, ts.URL, adminBTok, http.MethodDelete, "/api/v1/teams/team_a/secrets/sds/team-a-openai", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for team_b admin deleting team_a secret, got %d", code)
	}

	// 4. ROLE_MEMBER cannot manage team secrets; team admin cannot set VK_HMAC purpose.
	if code := doReq(t, ts.URL, memberATok, http.MethodGet, "/api/v1/teams/team_a/secrets", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for ROLE_MEMBER listing team secrets, got %d", code)
	}
	if code := doReq(t, ts.URL, adminATok, http.MethodPost, "/api/v1/teams/team_a/secrets", map[string]any{
		"name": "sds/fake-hmac", "purpose": "VK_HMAC", "value": "x",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for team admin setting VK_HMAC purpose, got %d", code)
	}
}

func TestUnifiedProvidersAndAutoHMAC(t *testing.T) {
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
	adminATok := registerAndGetToken(t, ts.URL, "admin_a", "a@co.io", "pass12345")
	adminBTok := registerAndGetToken(t, ts.URL, "admin_b", "b@co.io", "pass12345")

	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a", map[string]any{"display_name": "Team A"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b", map[string]any{"display_name": "Team B"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a/members/admin_a", map[string]any{"user_id": "usr_admin_a", "role": "ROLE_OWNER", "status": "STATUS_ACTIVE"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_b/members/admin_b", map[string]any{"user_id": "usr_admin_b", "role": "ROLE_ADMIN", "status": "STATUS_ACTIVE"}, http.StatusOK)

	// 1. Platform admin adds DeepSeek & OpenAI providers; model_routes merge incrementally.
	mustStatus(t, ts.URL, rootTok, http.MethodPost, "/api/v1/providers", map[string]any{
		"id": "deepseek", "provider_type": "deepseek", "base_url": "https://api.deepseek.com",
		"api_key": "sk-ds-test", "models": []string{"deepseek-chat", "deepseek-reasoner"}, "set_default": true,
	}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPost, "/api/v1/providers", map[string]any{
		"id": "openai", "provider_type": "openai", "base_url": "https://api.openai.com",
		"api_key": "sk-oai-test", "models": []string{"gpt-4o"},
	}, http.StatusOK)

	rc, err := st.GetRouteConfig(t.Context(), "ai_routes")
	if err != nil || len(rc.VirtualHosts[0].Routes[0].AI.ModelRoutes) != 3 {
		t.Fatalf("expected 3 merged model_routes in ai_routes, got err=%v rc=%+v", err, rc)
	}

	// 2. Team A owner adds Team A BYOK provider, cannot bind platform secret.
	if code := doReq(t, ts.URL, adminATok, http.MethodPost, "/api/v1/teams/team_a/providers", map[string]any{
		"id": "hijack", "base_url": "https://api.deepseek.com", "existing_secret_name": "sds/deepseek-k1",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 binding platform secret from team provider, got %d", code)
	}
	mustStatus(t, ts.URL, adminATok, http.MethodPost, "/api/v1/teams/team_a/providers", map[string]any{
		"id": "my-ds", "provider_type": "deepseek", "base_url": "https://api.deepseek.com",
		"api_key": "sk-team-a-ds", "models": []string{"deepseek-chat"},
	}, http.StatusOK)

	// Verify Team A's BYOK provider did NOT leak into global /v1 "chat" route.
	rcAfter, err := st.GetRouteConfig(t.Context(), "ai_routes")
	if err != nil {
		t.Fatalf("GetRouteConfig after team provider: %v", err)
	}
	var foundTeamRoute, foundGlobalChat bool
	for _, rt := range rcAfter.VirtualHosts[0].Routes {
		if rt.Name == "chat" {
			foundGlobalChat = true
			if rt.AI.ProviderPool != "pool/deepseek" {
				t.Fatalf("global chat default pool was overwritten by team BYOK: %q", rt.AI.ProviderPool)
			}
			for _, mr := range rt.AI.ModelRoutes {
				if mr.Model == "deepseek-chat" && mr.ProviderPool != "pool/deepseek" {
					t.Fatalf("global chat deepseek-chat hijacked by team BYOK pool: %q", mr.ProviderPool)
				}
			}
		}
		if rt.Name == "team-team_a" {
			foundTeamRoute = true
			if rt.Match.Prefix != "/teams/team_a/v1" || rt.AI.ProviderPool != "pool/team-team_a-my-ds" {
				t.Fatalf("unexpected isolated team route: %+v", rt)
			}
		}
	}
	if !foundGlobalChat || !foundTeamRoute {
		t.Fatalf("expected both global chat and isolated team-team_a routes, got %+v", rcAfter.VirtualHosts[0].Routes)
	}

	// 3. Team B admin sees only platform providers (can_edit=false) and never Team A's provider.
	var listB []map[string]any
	mustStatusOut(t, ts.URL, adminBTok, http.MethodGet, "/api/v1/providers", nil, http.StatusOK, &listB)
	if len(listB) != 2 {
		t.Fatalf("expected team_b to see 2 platform providers only, got %d (%+v)", len(listB), listB)
	}
	for _, pv := range listB {
		if pv["scope"] != "PLATFORM" || pv["can_edit"] != false {
			t.Fatalf("expected PLATFORM read-only provider for team_b, got %+v", pv)
		}
	}
	if code := doReq(t, ts.URL, adminBTok, http.MethodDelete, "/api/v1/teams/team_a/providers/my-ds", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting team_a provider from team_b, got %d", code)
	}

	// 4. Issuing a VirtualKey with omitted verifier_secret_name auto-creates sds/vk-hmac-v1.
	var vkOut map[string]any
	mustStatusOut(t, ts.URL, adminATok, http.MethodPost, "/api/v1/teams/team_a/virtual-keys", map[string]any{
		"member_id": "admin_a",
	}, http.StatusCreated, &vkOut)
	if vkOut["verifier_secret_name"] != "sds/vk-hmac-v1" || vkOut["token"] == "" {
		t.Fatalf("unexpected auto-HMAC VirtualKey result: %+v", vkOut)
	}
}

func registerAndGetToken(t *testing.T, baseURL, user, email, pass string) string {
	t.Helper()
	var res struct {
		AccessToken string `json:"access_token"`
	}
	mustStatusOut(t, baseURL, "", http.MethodPost, "/api/v1/auth/register", map[string]any{
		"username": user, "email": email, "password": pass,
	}, http.StatusCreated, &res)
	if res.AccessToken == "" {
		t.Fatalf("expected access_token on register for %s", user)
	}
	return res.AccessToken
}

func mustStatus(t *testing.T, baseURL, tok, method, path string, body any, want int) {
	t.Helper()
	if got := doReq(t, baseURL, tok, method, path, body, nil); got != want {
		t.Fatalf("%s %s status = %d, want %d", method, path, got, want)
	}
}

func mustStatusOut(t *testing.T, baseURL, tok, method, path string, body any, want int, out any) {
	t.Helper()
	if got := doReq(t, baseURL, tok, method, path, body, out); got != want {
		t.Fatalf("%s %s status = %d, want %d", method, path, got, want)
	}
}

func doReq(t *testing.T, baseURL, tok, method, path string, body any, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, baseURL+path, &buf)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}
