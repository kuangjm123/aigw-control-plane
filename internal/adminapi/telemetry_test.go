package adminapi_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/aigw"
	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/stats"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestTelemetryPricingAPIsAndTokenScopes(t *testing.T) {
	st := memory.New()
	ls := ledger.NewMemoryStore()
	reg := stats.NewRegistry()
	reg.Counter("billing.test_events_total").Add(3)
	keys, _ := crypto.NewEphemeralKeyRing()
	val := validator.New(st, validator.Policy{
		BaseURL:             aigw.BaseURLPolicy{BlockPrivateIPs: false},
		MaxFallbackAttempts: 5,
	})
	jwtMgr := auth.NewJWTManager([]byte("test-jwt-secret-32-bytes-long!!!"), time.Hour)
	srv := adminapi.NewServer(adminapi.Options{
		Store:      st,
		Ledger:     ls,
		Stats:      reg,
		Validator:  val,
		Keys:       keys,
		JWT:        jwtMgr,
		GitOps:     gitops.NewEngine(st, val),
		AdminToken: "root-admin-token",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	rootTok := "root-admin-token"

	// 1. Seed a pricing rule via PUT /api/v1/pricing and verify GET /api/v1/pricing.
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/pricing", map[string]any{
		"pricing_version":            "v1",
		"provider":                   "openai",
		"upstream_model":             "gpt-4o",
		"currency":                   "USD",
		"input_micros_per_1k":        2500,
		"output_micros_per_1k":       10000,
		"cached_input_micros_per_1k": 1250,
	}, http.StatusOK)

	var rules []ledger.PricingRule
	mustStatusOut(t, ts.URL, rootTok, http.MethodGet, "/api/v1/pricing", nil, http.StatusOK, &rules)
	if len(rules) != 1 || rules[0].UpstreamModel != "gpt-4o" || rules[0].CachedInputMicrosPer1K != 1250 {
		t.Fatalf("unexpected pricing rules: %+v", rules)
	}

	// 2. Seed usage reports for team_a and team_b.
	_, err := ls.SaveUsageReport(t.Context(), &aigwv1.UsageReport{
		EventId:           "ev-1",
		RequestUuid:       "req-1",
		OccurredAt:        timestamppb.New(time.Now().UTC()),
		Duration:          durationpb.New(450 * time.Millisecond),
		Ttft:              durationpb.New(120 * time.Millisecond),
		Identity:          &aigwv1.RequestIdentity{TeamId: "team_a", MemberId: "alice", VirtualKeyId: "vk_alice1"},
		RequestedModel:    "gpt-4o",
		UpstreamModel:     "gpt-4o",
		ResponseCode:      200,
		PromptTokens:      1000,
		CompletionTokens:  200,
		TotalTokens:       1200,
		CachedInputTokens: 500,
		TokenUsageSource:  aigwv1.TokenUsageSource_TOKEN_USAGE_UPSTREAM,
		PricingVersion:    "v1",
		UserPrompt:        "请帮我总结今天的系统运行报告",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create team_a + member alice (ROLE_VIEWER) and verify team-scoped telemetry access.
	aliceTok := registerAndGetToken(t, ts.URL, "alice_t", "alice_t@co.io", "pass12345")
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a", map[string]any{"display_name": "Team A"}, http.StatusOK)
	mustStatus(t, ts.URL, rootTok, http.MethodPut, "/api/v1/teams/team_a/members/alice_t", map[string]any{
		"user_id": "usr_alice_t", "role": "ROLE_VIEWER", "status": "STATUS_ACTIVE",
	}, http.StatusOK)

	// Non-admin without team_id or wrong team_id is rejected.
	if code := doReq(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/usage/summary", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 without team_id, got %d", code)
	}
	if code := doReq(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/usage/summary?team_id=team_b", nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for team_b, got %d", code)
	}

	var sum ledger.UsageSummary
	mustStatusOut(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/usage/summary?team_id=team_a&hours=24", nil, http.StatusOK, &sum)
	if sum.TotalRequests != 1 || sum.TotalTokens != 1200 || sum.CachedInputTokens != 500 || sum.AvgTTFTMs != 120 {
		t.Fatalf("unexpected usage summary: %+v", sum)
	}

	var logs []ledger.UsageLogRecord
	mustStatusOut(t, ts.URL, aliceTok, http.MethodGet, "/api/v1/usage/logs?team_id=team_a", nil, http.StatusOK, &logs)
	if len(logs) != 1 || logs[0].EventID != "ev-1" || logs[0].UserPrompt != "请帮我总结今天的系统运行报告" {
		t.Fatalf("unexpected usage logs: %+v", logs)
	}

	// 3. Verify API Token scope enforcement ("read" token cannot POST/PUT/DELETE).
	var roTokResp struct {
		Token string `json:"token"`
	}
	mustStatusOut(t, ts.URL, aliceTok, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "readonly-ci", "scopes": []string{"read"},
	}, http.StatusCreated, &roTokResp)
	if !strings.HasPrefix(roTokResp.Token, "cpk_") {
		t.Fatalf("expected cpk_ token, got %q", roTokResp.Token)
	}
	mustStatus(t, ts.URL, roTokResp.Token, http.MethodGet, "/api/v1/usage/summary?team_id=team_a", nil, http.StatusOK)
	if code := doReq(t, ts.URL, roTokResp.Token, http.MethodPost, "/api/v1/auth/tokens", map[string]any{"name": "should-fail"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only API token performing POST, got %d", code)
	}

	// 4. Verify /metrics exposes stats.Registry Prometheus metrics.
	resp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "billing_test_events_total 3") {
		t.Fatalf("expected billing_test_events_total in /metrics, got:\n%s", string(body))
	}
}
