package adminapi_test

import (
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
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/redisro"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func ptrU64(v uint64) *uint64 { return &v }
func ptrU32(v uint32) *uint32 { return &v }

func TestEffectiveLimitsLiveRedisDegradationRBACAndConsistencyWarnings(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	val := validator.New(st, validator.Policy{BaseCurrency: "USD"})
	kr, _ := crypto.NewMasterKeyRing("v1", map[string][]byte{"v1": []byte("0123456789abcdef0123456789abcdef")})

	// Seed policies (intentionally set member conc > team conc to trigger consistency warning!).
	_, _ = st.UpsertRateLimitPolicy(ctx, domain.RateLimitPolicy{Name: "ratelimit/team_c", Concurrency: ptrU32(5), FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS"}, "test")
	_, _ = st.UpsertRateLimitPolicy(ctx, domain.RateLimitPolicy{Name: "ratelimit/mem_c", Concurrency: ptrU32(10), FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS"}, "test")
	_, _ = st.UpsertRateLimitPolicy(ctx, domain.RateLimitPolicy{Name: "ratelimit/vk_qpm", QPM: ptrU64(60), Burst: ptrU64(10), FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS"}, "test")
	_, _ = st.UpsertRateLimitPolicy(ctx, domain.RateLimitPolicy{
		Name: "ratelimit/team_gpt4", TPM: ptrU64(10000), Estimation: "ESTIMATION_CHARS_DIV_4",
		FailureMode: "FAIL_CLOSED", Backend: "BACKEND_REDIS", EnforcementMode: "ENFORCEMENT_SHADOW",
		ModelMatch: &domain.ModelMatch{Models: []string{"gpt-4o"}},
	}, "test")
	_, _ = st.UpsertQuotaPolicy(ctx, domain.QuotaPolicy{
		Name: "quota/team_daily", Period: "PERIOD_DAILY", Timezone: "UTC", Unit: "UNIT_MICROS", Currency: "USD",
		HardLimit: 5000, MaxReservation: 500, FailureMode: "FAIL_CLOSED",
	}, "test")

	_, _ = st.UpsertTeam(ctx, domain.Team{
		TeamID: "team_eff", DisplayName: "Eff", Status: "ACTIVE", Priority: "PRIORITY_P1_NORMAL",
		RateLimitPolicies: []string{"ratelimit/team_c", "ratelimit/team_gpt4"},
		QuotaPolicies:     []string{"quota/team_daily"},
	}, "test")
	_, _ = st.UpsertTeamMember(ctx, domain.TeamMember{
		TeamID: "team_eff", MemberID: "alice", UserID: "u_alice", Role: "ROLE_MEMBER", Status: "STATUS_ACTIVE",
		RateLimitPolicies: []string{"ratelimit/mem_c"},
	}, "test")
	_, _ = st.UpsertTeamMember(ctx, domain.TeamMember{
		TeamID: "team_eff", MemberID: "bob", UserID: "u_bob", Role: "ROLE_MEMBER", Status: "STATUS_ACTIVE",
	}, "test")

	_, _ = st.UpsertVirtualKey(ctx, domain.VirtualKey{
		KeyID: "vk_eff00001", TeamID: "team_eff", MemberID: "alice", Status: "STATUS_ACTIVE",
		VerifierAlgorithm: "ALGORITHM_HMAC_SHA256", VerifierVersion: 1, VerifierSecretName: "sds/hmac", VerifierDigest: make([]byte, 32),
		AllowedModels: []string{"*"}, AllowedRoutes: []string{"*"},
		RateLimitPolicies: []string{"ratelimit/vk_qpm"},
	}, "test")

	// Seed live usage in redistest!
	rs := redistest.New(t)
	now := time.Now()
	pk, _, _ := policy.QuotaPeriodWindow(aigw.PeriodDaily, "UTC", now)
	quotaKey := policy.QuotaLedgerKey(policy.LayerTeam, "team_eff", aigw.UnitMicros, "USD", aigw.PeriodDaily, "UTC", pk)
	rs.Set(quotaKey, "1200")

	roCli, err := redisro.NewClient(redisro.Config{Address: rs.Addr(), OperationTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer roCli.Close()

	jwtMgr := auth.NewJWTManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	aliceUser := domain.CPUser{UserID: "u_alice", Username: "alice", Status: "ACTIVE"}
	bobUser := domain.CPUser{UserID: "u_bob", Username: "bob", Status: "ACTIVE"}
	_, _ = st.UpsertUser(ctx, aliceUser)
	_, _ = st.UpsertUser(ctx, bobUser)
	aliceTok, _, _ := jwtMgr.Issue(aliceUser)
	bobTok, _, _ := jwtMgr.Issue(bobUser)

	srv := adminapi.NewServer(adminapi.Options{
		Store:      st,
		Validator:  val,
		Keys:       kr,
		JWT:        jwtMgr,
		RedisRO:    roCli,
		AdminToken: "admin-secret",
	})

	// 1. Live Redis + model=gpt-4o (matches team_gpt4 SHADOW TPM + team quota with live usage=1200, rem=3800)
	req := httptest.NewRequest(http.MethodGet, "/admin/v1/virtual-keys/vk_eff00001/effective-limits?model=gpt-4o", nil)
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice self effective-limits = %d %s", rec.Code, rec.Body.String())
	}
	var resp adminapi.EffectiveLimitsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.RedisLive {
		t.Fatalf("expected redis_live=true, got err=%q", resp.RedisError)
	}
	if resp.StableMemberID != "team_eff/u_alice" {
		t.Fatalf("stable_member_id = %q, want team_eff/u_alice", resp.StableMemberID)
	}
	foundQuota := false
	foundShadowTPM := false
	for _, lim := range resp.Limits {
		if lim.PolicyName == "quota/team_daily" {
			foundQuota = true
			if lim.CurrentUsage == nil || *lim.CurrentUsage != 1200 || lim.Remaining == nil || *lim.Remaining != 3800 {
				t.Fatalf("unexpected live quota usage/remaining: %+v", lim)
			}
		}
		if lim.PolicyName == "ratelimit/team_gpt4" && lim.EnforcementMode == "SHADOW" {
			foundShadowTPM = true
		}
	}
	if !foundQuota || !foundShadowTPM {
		t.Fatalf("missing expected limits: foundQuota=%v foundShadowTPM=%v limits=%+v", foundQuota, foundShadowTPM, resp.Limits)
	}
	if len(resp.ConsistencyWarnings) == 0 {
		t.Fatalf("expected child_exceeds_parent_concurrency warning")
	}

	// 2. RBAC: bob (ROLE_MEMBER) MUST NOT inspect alice's VK effective-limits!
	reqBob := httptest.NewRequest(http.MethodGet, "/admin/v1/virtual-keys/vk_eff00001/effective-limits", nil)
	reqBob.Header.Set("Authorization", "Bearer "+bobTok)
	recBob := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBob, reqBob)
	if recBob.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bob inspecting alice VK, got %d", recBob.Code)
	}

	// 3. Redis outage graceful degradation: returns 200 with redis_live=false and static policy list!
	rs.Close()
	reqDeg := httptest.NewRequest(http.MethodGet, "/admin/v1/virtual-keys/vk_eff00001/effective-limits?model=other", nil)
	reqDeg.Header.Set("Authorization", "Bearer admin-secret")
	recDeg := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDeg, reqDeg)
	if recDeg.Code != http.StatusOK {
		t.Fatalf("expected 200 graceful degradation on Redis down, got %d %s", recDeg.Code, recDeg.Body.String())
	}
	var respDeg adminapi.EffectiveLimitsResponse
	_ = json.Unmarshal(recDeg.Body.Bytes(), &respDeg)
	if respDeg.RedisLive {
		t.Fatalf("expected redis_live=false when Redis is down")
	}
	// model=other must skip team_gpt4 (ModelMatch only includes gpt-4o)
	for _, lim := range respDeg.Limits {
		if lim.PolicyName == "ratelimit/team_gpt4" {
			t.Fatalf("model=other must skip ratelimit/team_gpt4")
		}
	}
}
