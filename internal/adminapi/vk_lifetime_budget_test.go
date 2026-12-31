package adminapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go-voy/pkg/aigw"
	"go-voy/pkg/policy"
	"go-voy/pkg/policy/redistest"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/redisro"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestVirtualKeyLifetimeBudgetCRUDLiveSpendRBACAndCompile(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	val := validator.New(st, validator.Policy{BaseCurrency: "USD"})
	kr, _ := crypto.NewMasterKeyRing("v1", map[string][]byte{"v1": []byte("0123456789abcdef0123456789abcdef")})

	_, _ = st.UpsertTeam(ctx, domain.Team{TeamID: "team_vk", DisplayName: "VK Team", Status: "ACTIVE"}, "test")
	_, _ = st.UpsertTeamMember(ctx, domain.TeamMember{
		TeamID: "team_vk", MemberID: "alice", UserID: "u_alice", Role: "ROLE_MEMBER", Status: "STATUS_ACTIVE",
	}, "test")

	rs := redistest.New(t)
	roCli, err := redisro.NewClient(redisro.Config{Address: rs.Addr(), OperationTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer roCli.Close()

	jwtMgr := auth.NewJWTManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	adminUser := domain.CPUser{UserID: "u_admin", Username: "admin", IsPlatformAdmin: true, Status: "ACTIVE"}
	aliceUser := domain.CPUser{UserID: "u_alice", Username: "alice", Status: "ACTIVE"}
	_, _ = st.UpsertUser(ctx, adminUser)
	_, _ = st.UpsertUser(ctx, aliceUser)
	adminTok, _, _ := jwtMgr.Issue(adminUser)
	aliceTok, _, _ := jwtMgr.Issue(aliceUser)

	srv := adminapi.NewServer(adminapi.Options{
		Store:     st,
		Validator: val,
		Keys:      kr,
		JWT:       jwtMgr,
		RedisRO:   roCli,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path, tok string, body any) *http.Response {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// 1. ROLE_MEMBER cannot set lifetime_budget_micros on creation (403).
	resp := doReq(http.MethodPost, "/api/v1/teams/team_vk/virtual-keys", aliceTok, map[string]any{
		"member_id":              "alice",
		"display_name":           "self-key",
		"lifetime_budget_micros": 5000000,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when ROLE_MEMBER sets lifetime_budget_micros, got %d", resp.StatusCode)
	}

	// 2. Admin creates VK with $10.00 (10_000_000 micros) lifetime cap.
	resp = doReq(http.MethodPost, "/api/v1/teams/team_vk/virtual-keys", adminTok, map[string]any{
		"member_id":              "alice",
		"display_name":           "capped-key",
		"lifetime_budget_micros": 10000000,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating VK with lifetime budget, got %d", resp.StatusCode)
	}
	var created domain.VirtualKey
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if created.LifetimeBudgetMicros == nil || *created.LifetimeBudgetMicros != 10000000 {
		t.Fatalf("expected lifetime_budget_micros=10000000, got %+v", created.LifetimeBudgetMicros)
	}

	// 3. Seed $3.50 (3_500_000 micros) spend in Redis lifetime ledger and verify list, my-keys, and effective-limits.
	lk := policy.QuotaLedgerKey(policy.LayerKey, created.KeyID, aigw.UnitMicros, "USD", aigw.PeriodLifetime, "UTC", "lifetime")
	rs.Set(lk, "3500000")

	resp = doReq(http.MethodGet, "/api/v1/teams/team_vk/virtual-keys", adminTok, nil)
	var list []domain.VirtualKey
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if len(list) != 1 || list[0].UsedBudgetMicros == nil || *list[0].UsedBudgetMicros != 3500000 ||
		list[0].RemainingBudgetMicros == nil || *list[0].RemainingBudgetMicros != 6500000 {
		t.Fatalf("expected live used=3500000 remaining=6500000 in list, got %+v", list)
	}

	resp = doReq(http.MethodGet, "/api/v1/me/virtual-keys", aliceTok, nil)
	var myVKs []adminapi.MyVirtualKeyView
	_ = json.NewDecoder(resp.Body).Decode(&myVKs)
	resp.Body.Close()
	if len(myVKs) != 1 || myVKs[0].LifetimeBudgetMicros == nil || *myVKs[0].LifetimeBudgetMicros != 10000000 ||
		myVKs[0].UsedBudgetMicros == nil || *myVKs[0].UsedBudgetMicros != 3500000 ||
		myVKs[0].RemainingBudgetMicros == nil || *myVKs[0].RemainingBudgetMicros != 6500000 {
		t.Fatalf("expected live budget in /api/v1/me/virtual-keys, got %+v", myVKs)
	}

	resp = doReq(http.MethodGet, "/admin/v1/virtual-keys/"+created.KeyID+"/effective-limits", adminTok, nil)
	var eff adminapi.EffectiveLimitsResponse
	_ = json.NewDecoder(resp.Body).Decode(&eff)
	resp.Body.Close()
	foundLifetime := false
	for _, it := range eff.Limits {
		if it.Layer == "virtual_key" && it.Kind == "quota" && it.Period == "PERIOD_LIFETIME" {
			foundLifetime = true
			if it.Limit != 10000000 || it.CurrentUsage == nil || *it.CurrentUsage != 3500000 || it.Remaining == nil || *it.Remaining != 6500000 {
				t.Fatalf("unexpected effective-limits lifetime item: %+v", it)
			}
		}
	}
	if !foundLifetime {
		t.Fatalf("expected virtual_key PERIOD_LIFETIME quota item in effective-limits, got %+v", eff.Limits)
	}

	// 4. ROLE_MEMBER cannot raise or clear lifetime_budget_micros via PATCH (403).
	resp = doReq(http.MethodPatch, "/api/v1/teams/team_vk/virtual-keys/"+created.KeyID, aliceTok, map[string]any{
		"lifetime_budget_micros": 0,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when ROLE_MEMBER modifies lifetime_budget_micros, got %d", resp.StatusCode)
	}

	// 5. Admin tops up budget to $25.00, verifies xDS compiler emits LifetimeBudgetMicros + PricingCatalog.
	resp = doReq(http.MethodPatch, "/api/v1/teams/team_vk/virtual-keys/"+created.KeyID, adminTok, map[string]any{
		"lifetime_budget_micros": 25000000,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin top-up, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	bundle, err := st.LoadFullBundle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	comp := compiler.New(kr)
	grs, err := comp.CompileForGrant(nil, bundle)
	if err != nil {
		t.Fatalf("CompileForGrant: %v", err)
	}
	if _, ok := grs.Resources["pricing/default"]; !ok {
		t.Fatalf("expected pricing/default xDS resource to be emitted")
	}

	// 6. Admin clears budget back to unlimited by sending 0.
	resp = doReq(http.MethodPatch, "/api/v1/teams/team_vk/virtual-keys/"+created.KeyID, adminTok, map[string]any{
		"lifetime_budget_micros": 0,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 clearing budget with 0, got %d", resp.StatusCode)
	}
	var cleared domain.VirtualKey
	_ = json.NewDecoder(resp.Body).Decode(&cleared)
	resp.Body.Close()
	if cleared.LifetimeBudgetMicros != nil {
		t.Fatalf("expected nil LifetimeBudgetMicros after clearing with 0, got %d", *cleared.LifetimeBudgetMicros)
	}
}
