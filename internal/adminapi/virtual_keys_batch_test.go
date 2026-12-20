package adminapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestBatchIssueVirtualKeysAndMyVirtualKeysVault(t *testing.T) {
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
	ownerTok := registerAndGetToken(t, ts.URL, "alice_owner", "alice@co.io", "pass12345")
	bobTok := registerAndGetToken(t, ts.URL, "bob_dev", "bob@co.io", "pass12345")
	carolTok := registerAndGetToken(t, ts.URL, "carol_view", "carol@co.io", "pass12345")
	otherOwnerTok := registerAndGetToken(t, ts.URL, "other_owner", "other@co.io", "pass12345")

	// Create two teams & members (including one disabled member).
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_ai", map[string]any{"display_name": "AI R&D"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_other", map[string]any{"display_name": "Other Team"}, http.StatusOK)

	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_ai/members/alice_owner", map[string]any{"user_id": "usr_alice_owner", "role": "ROLE_OWNER", "status": "STATUS_ACTIVE"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_ai/members/bob_dev", map[string]any{"user_id": "usr_bob_dev", "role": "ROLE_MEMBER", "status": "STATUS_ACTIVE"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_ai/members/carol_view", map[string]any{"user_id": "usr_carol_view", "role": "ROLE_VIEWER", "status": "STATUS_ACTIVE"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_ai/members/dave_off", map[string]any{"user_id": "usr_dave_off", "role": "ROLE_MEMBER", "status": "STATUS_DISABLED"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_other/members/other_owner", map[string]any{"user_id": "usr_other_owner", "role": "ROLE_OWNER", "status": "STATUS_ACTIVE"}, http.StatusOK)

	// Configure a team-scoped BYOK provider (with encrypted real upstream API key) for team_ai and another for team_other.
	mustStatus(t, ts.URL, ownerTok, http.MethodPost, "/api/v1/teams/team_ai/providers", map[string]any{
		"id":       "deepseek",
		"base_url": "https://api.deepseek.com",
		"api_key":  "sk-team-ai-real-secret",
		"models":   []string{"deepseek-chat", "deepseek-reasoner"},
	}, http.StatusOK)
	mustStatus(t, ts.URL, otherOwnerTok, http.MethodPost, "/api/v1/teams/team_other/providers", map[string]any{
		"id":       "openai",
		"base_url": "https://api.openai.com",
		"api_key":  "sk-other-team-real-secret",
		"models":   []string{"gpt-4o"},
	}, http.StatusOK)

	// 1. RBAC: regular ROLE_MEMBER cannot batch-issue for the team.
	mustStatus(t, ts.URL, bobTok, http.MethodPost, "/api/v1/teams/team_ai/virtual-keys/batch-issue", map[string]any{
		"provider_pools": []string{"pool/team-team_ai-deepseek"},
	}, http.StatusForbidden)

	// 2. Cross-team secret isolation: team_ai owner cannot batch-issue using team_other's private real key!
	mustStatus(t, ts.URL, ownerTok, http.MethodPost, "/api/v1/teams/team_ai/virtual-keys/batch-issue", map[string]any{
		"provider_pools": []string{"pool/team-team_other-openai"},
	}, http.StatusForbidden)

	// 3. Team Owner one-click batch-issues personal VirtualKeys for all active team members.
	var batchRes struct {
		TeamID        string   `json:"team_id"`
		AllowedModels []string `json:"allowed_models"`
		AllowedRoutes []string `json:"allowed_routes"`
		BaseURLPath   string   `json:"base_url_path"`
		TotalMembers  int      `json:"total_members"`
		Issued        []struct {
			KeyID       string `json:"key_id"`
			MemberID    string `json:"member_id"`
			DisplayName string `json:"display_name"`
			Token       string `json:"token"`
		} `json:"issued"`
		Skipped []struct {
			MemberID string `json:"member_id"`
			Reason   string `json:"reason"`
		} `json:"skipped"`
	}
	mustStatusOut(t, ts.URL, ownerTok, http.MethodPost, "/api/v1/teams/team_ai/virtual-keys/batch-issue", map[string]any{
		"provider_pools": []string{"pool/team-team_ai-deepseek"},
	}, http.StatusCreated, &batchRes)

	if batchRes.TotalMembers != 3 || len(batchRes.Issued) != 3 || len(batchRes.Skipped) != 1 {
		t.Fatalf("unexpected batch result: total=%d issued=%d skipped=%d (%+v)", batchRes.TotalMembers, len(batchRes.Issued), len(batchRes.Skipped), batchRes)
	}
	if batchRes.BaseURLPath != "/teams/team_ai/v1" {
		t.Fatalf("expected team base_url_path /teams/team_ai/v1, got %q", batchRes.BaseURLPath)
	}
	if len(batchRes.AllowedRoutes) != 1 || batchRes.AllowedRoutes[0] != "team-team_ai" {
		t.Fatalf("expected allowed_routes=[team-team_ai], got %v", batchRes.AllowedRoutes)
	}

	// Verify every active member received a DISTINCT personal key & token.
	tokensByMember := make(map[string]string)
	keyIDByMember := make(map[string]string)
	seenTok := make(map[string]bool)
	for _, it := range batchRes.Issued {
		if !strings.HasPrefix(it.Token, it.KeyID+".") {
			t.Fatalf("malformed token for %s: key=%s tok=%s", it.MemberID, it.KeyID, it.Token)
		}
		if seenTok[it.Token] {
			t.Fatalf("duplicate token issued!")
		}
		seenTok[it.Token] = true
		tokensByMember[it.MemberID] = it.Token
		keyIDByMember[it.MemberID] = it.KeyID
	}

	// 4. Re-running batch-issue with default skip_existing=true skips all 3 existing members cleanly.
	var batchRes2 struct {
		Issued  []any `json:"issued"`
		Skipped []any `json:"skipped"`
	}
	mustStatusOut(t, ts.URL, ownerTok, http.MethodPost, "/api/v1/teams/team_ai/virtual-keys/batch-issue", map[string]any{
		"provider_pools": []string{"pool/team-team_ai-deepseek"},
	}, http.StatusCreated, &batchRes2)
	if len(batchRes2.Issued) != 0 || len(batchRes2.Skipped) != 4 {
		t.Fatalf("expected idempotent re-run to issue 0 and skip 4, got issued=%d skipped=%d", len(batchRes2.Issued), len(batchRes2.Skipped))
	}

	// 5. Dedicated "My Virtual Keys" page: Bob sees ONLY his own key (with effective models & masked token).
	var bobKeys []adminapi.MyVirtualKeyView
	mustStatusOut(t, ts.URL, bobTok, http.MethodGet, "/api/v1/me/virtual-keys", nil, http.StatusOK, &bobKeys)
	if len(bobKeys) != 1 || bobKeys[0].MemberID != "bob_dev" || bobKeys[0].KeyID != keyIDByMember["bob_dev"] {
		t.Fatalf("unexpected Bob /me/virtual-keys: %+v", bobKeys)
	}
	if !bobKeys[0].HasTokenVault || bobKeys[0].BaseURLPath != "/teams/team_ai/v1" || len(bobKeys[0].EffectiveModels) != 2 {
		t.Fatalf("unexpected Bob key metadata: %+v", bobKeys[0])
	}

	// 6. Owner self-reveal works for Bob and Carol (even ROLE_VIEWER can use their own key),
	//    while Bob CANNOT reveal Alice's key and Alice (even as team owner) CANNOT reveal Bob's personal key!
	var bobReveal struct {
		KeyID string `json:"key_id"`
		Token string `json:"token"`
	}
	mustStatusOut(t, ts.URL, bobTok, http.MethodPost, "/api/v1/me/virtual-keys/"+keyIDByMember["bob_dev"]+"/reveal", nil, http.StatusOK, &bobReveal)
	if bobReveal.Token != tokensByMember["bob_dev"] {
		t.Fatalf("revealed token mismatch for Bob: got %q want %q", bobReveal.Token, tokensByMember["bob_dev"])
	}

	var carolReveal struct {
		Token string `json:"token"`
	}
	mustStatusOut(t, ts.URL, carolTok, http.MethodPost, "/api/v1/me/virtual-keys/"+keyIDByMember["carol_view"]+"/reveal", nil, http.StatusOK, &carolReveal)
	if carolReveal.Token != tokensByMember["carol_view"] {
		t.Fatalf("revealed token mismatch for Carol")
	}

	mustStatus(t, ts.URL, bobTok, http.MethodPost, "/api/v1/me/virtual-keys/"+keyIDByMember["alice_owner"]+"/reveal", nil, http.StatusForbidden)
	mustStatus(t, ts.URL, ownerTok, http.MethodPost, "/api/v1/me/virtual-keys/"+keyIDByMember["bob_dev"]+"/reveal", nil, http.StatusForbidden)

	// 7. Rotating Bob's key updates the encrypted vault so reveal returns the NEW token.
	var rotated struct {
		Token string `json:"token"`
	}
	mustStatusOut(t, ts.URL, bobTok, http.MethodPost, "/api/v1/teams/team_ai/virtual-keys/"+keyIDByMember["bob_dev"]+"/rotate", nil, http.StatusOK, &rotated)
	if rotated.Token == "" || rotated.Token == tokensByMember["bob_dev"] {
		t.Fatalf("expected rotated token to differ from original")
	}
	mustStatusOut(t, ts.URL, bobTok, http.MethodPost, "/api/v1/me/virtual-keys/"+keyIDByMember["bob_dev"]+"/reveal", nil, http.StatusOK, &bobReveal)
	if bobReveal.Token != rotated.Token {
		t.Fatalf("expected reveal after rotate to return new token %q, got %q", rotated.Token, bobReveal.Token)
	}

	// 8. Disabling Bob's key blocks reveal with 409 Conflict.
	mustStatus(t, ts.URL, ownerTok, http.MethodPatch, "/api/v1/teams/team_ai/virtual-keys/"+keyIDByMember["bob_dev"], map[string]any{
		"status": "STATUS_DISABLED",
	}, http.StatusOK)
	mustStatus(t, ts.URL, bobTok, http.MethodPost, "/api/v1/me/virtual-keys/"+keyIDByMember["bob_dev"]+"/reveal", nil, http.StatusConflict)
}
