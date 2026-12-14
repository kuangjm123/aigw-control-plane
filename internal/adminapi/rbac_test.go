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

	// Unassigned user cannot view secrets or nodes.
	if code := doReq(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/secrets", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unassigned user reading secrets, got %d", code)
	}
	if code := doReq(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/nodes", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unassigned user reading nodes, got %d", code)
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
