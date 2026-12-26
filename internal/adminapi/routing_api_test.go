package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go-voy/pkg/routegroup"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestRouteGroupAPILifecycleDryRunReplayAndHistory(t *testing.T) {
	st := memory.New()
	keys, _ := crypto.NewMasterKeyRing("dev-key", map[string][]byte{"dev-key": []byte("0123456789abcdef0123456789abcdef")})

	// Seed two providers so Dry-Run & Replay resolve real targets
	_, _ = st.UpsertCluster(context.Background(), domain.Cluster{
		Name: "cl-openai", DiscoveryType: "STATIC", AIProvider: "openai", AIBaseURL: "https://api.openai.com", AIAPIStyle: "API_STYLE_OPENAI_CHAT_COMPLETIONS", AISupportsStreaming: true,
	}, "test")
	_, _ = st.UpsertCluster(context.Background(), domain.Cluster{
		Name: "cl-deepseek", DiscoveryType: "STATIC", AIProvider: "deepseek", AIBaseURL: "https://api.deepseek.com", AIAPIStyle: "API_STYLE_OPENAI_CHAT_COMPLETIONS", AISupportsStreaming: true,
	}, "test")
	_, _ = st.UpsertProviderPool(context.Background(), domain.ProviderPool{
		Name: "pool/openai", Selection: "TARGET_SELECTION_WEIGHTED_ROUND_ROBIN",
		Targets: []domain.ProviderTarget{{Name: "t1", Cluster: "cl-openai", CredentialSecret: "sds/openai", Weight: 1, Enabled: true, Models: []domain.ModelMapping{{RequestedModel: "gpt-4o", UpstreamModel: "gpt-4o"}}}},
	}, "test")
	_, _ = st.UpsertProviderPool(context.Background(), domain.ProviderPool{
		Name: "pool/deepseek", Selection: "TARGET_SELECTION_WEIGHTED_ROUND_ROBIN",
		Targets: []domain.ProviderTarget{{Name: "t1", Cluster: "cl-deepseek", CredentialSecret: "sds/ds", Weight: 1, Enabled: true, Models: []domain.ModelMapping{{RequestedModel: "deepseek-chat", UpstreamModel: "deepseek-chat"}}}},
	}, "test")

	srv := NewServer(Options{
		Store:            st,
		Validator:        validator.New(st, validator.Policy{}),
		Keys:             keys,
		AdminToken:       "adm-secret",
		AllowInsecureDev: true,
	})
	h := srv.Handler()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer adm-secret")
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Create RouteGroup v1
	rr := doReq(http.MethodPut, "/api/v1/route-groups/coder", map[string]any{
		"name":     "Coding Smart",
		"routing":  "cheapest",
		"affinity": "",
		"sink":     true,
		"members":  []string{"openai/gpt-4o", "deepseek/deepseek-chat"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create route group failed: %d %s", rr.Code, rr.Body.String())
	}

	// 2. Quick toggle should NOT add a new Git history version
	rr = doReq(http.MethodPost, "/api/v1/route-groups/coder/quick", map[string]any{"pinned": true})
	if rr.Code != http.StatusOK {
		t.Fatalf("quick update failed: %d %s", rr.Code, rr.Body.String())
	}

	// 3. Update routing to ordered -> creates v2 in history
	rr = doReq(http.MethodPut, "/api/v1/route-groups/coder", map[string]any{
		"name":    "Coding Smart",
		"routing": "ordered",
		"members": []string{"openai/gpt-4o", "deepseek/deepseek-chat"},
		"summary": "switch to ordered",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update route group failed: %d %s", rr.Code, rr.Body.String())
	}

	// 4. Verify history has 2 entries (quick toggle skipped!)
	rr = doReq(http.MethodGet, "/api/v1/route-groups/coder/history", nil)
	var hist []routegroup.GroupVersion
	if err := json.Unmarshal(rr.Body.Bytes(), &hist); err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 history versions, got %d: %s", len(hist), rr.Body.String())
	}

	// 5. Dry-Run Preview using cheapest
	rr = doReq(http.MethodPost, "/api/v1/route-groups/plan", map[string]any{
		"draft": map[string]any{
			"id":      "coder",
			"routing": "cheapest",
			"members": []string{"openai/gpt-4o", "deepseek/deepseek-chat"},
		},
		"occurred_at": "2026-12-22T20:00:00Z", // off-peak: deepseek-chat is cheaper than gpt-4o!
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("dry-run failed: %d %s", rr.Code, rr.Body.String())
	}
	var dry routegroup.DryRunResult
	_ = json.Unmarshal(rr.Body.Bytes(), &dry)
	if len(dry.Order) != 2 || dry.Order[0].Member != "deepseek/deepseek-chat" {
		t.Fatalf("expected cheapest off-peak deepseek-chat first, got %+v", dry.Order)
	}

	// 6. Seed a historical trace & run Replay
	_, _ = st.AppendRouteTrace(context.Background(), routegroup.RouteTrace{
		TraceID:        "tr-1",
		GroupID:        "coder",
		OccurredAt:     time.Now().UTC().Add(-time.Hour),
		PromptTokens:   1000,
		SelectedMember: "openai/gpt-4o",
	})
	rr = doReq(http.MethodPost, "/api/v1/route-groups/coder/replay", map[string]any{
		"draft": map[string]any{
			"id":      "coder",
			"routing": "cheapest",
			"members": []string{"openai/gpt-4o", "deepseek/deepseek-chat"},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("replay failed: %d %s", rr.Code, rr.Body.String())
	}
	var rep routegroup.ReplayResult
	_ = json.Unmarshal(rr.Body.Bytes(), &rep)
	if rep.TotalTraces != 1 || rep.ChangedCount != 1 {
		t.Fatalf("unexpected replay: %+v", rep)
	}

	// 7. Rollback to v1 (cheapest)
	rr = doReq(http.MethodPost, "/api/v1/route-groups/coder/history/1/rollback", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("rollback failed: %d %s", rr.Code, rr.Body.String())
	}
	var rolled routegroup.Group
	_ = json.Unmarshal(rr.Body.Bytes(), &rolled)
	if rolled.Routing != "cheapest" {
		t.Fatalf("expected rollback routing=cheapest, got %q", rolled.Routing)
	}
}
