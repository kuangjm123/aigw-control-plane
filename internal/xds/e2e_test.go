package xds_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"

	"go-voy/pkg/aigw"
	"go-voy/pkg/config"
	"go-voy/pkg/istio"
	"go-voy/pkg/router"
	"go-voy/pkg/secret"
	"go-voy/pkg/stats"
	"go-voy/pkg/upstream"

	"aigw-control-plane/internal/adminapi"
	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
	cpxds "aigw-control-plane/internal/xds"
)

func TestControlPlaneWithRealGoVoyDataPlane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Boot control plane (MemoryStore + AES-256 MasterKey + AdminAPI + ADS Server).
	st := memory.New()
	changesCh, unsub := st.SubscribeChanges()
	defer unsub()

	keys, err := crypto.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	comp := compiler.New(keys)
	val := validator.New(st, validator.Policy{
		BaseURL: aigw.BaseURLPolicy{
			AllowedDomains:  []string{"api.openai.com"},
			BlockPrivateIPs: false,
		},
		MaxFallbackAttempts: 5,
	})
	xdsSrv := cpxds.NewServer("cp-test", false, st, comp)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(grpcSrv, xdsSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	go xdsSrv.RunSyncLoop(ctx, changesCh, 20*time.Millisecond, 2*time.Second)

	apiSrv := adminapi.NewServer(adminapi.Options{
		Store:            st,
		Validator:        val,
		Keys:             keys,
		XDS:              xdsSrv,
		AllowInsecureDev: true,
	})
	httpSrv := httptest.NewServer(apiSrv.Handler())
	defer httpSrv.Close()

	// 2. Provision initial config via REST Admin API.
	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/teams/team_ai", map[string]any{
		"display_name": "AI Platform",
		"status":       "ACTIVE",
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/teams/team_ai/members/alice", map[string]any{
		"role":   "ROLE_OWNER",
		"status": "STATUS_ACTIVE",
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPost, "/api/v1/secrets", map[string]any{
		"name":    "sds/vk-hmac-v1",
		"kind":    "GENERIC",
		"purpose": "VK_HMAC",
		"value":   "super-secret-hmac-key-32bytes!!!",
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPost, "/api/v1/secrets", map[string]any{
		"name":    "sds/openai-key-1",
		"kind":    "GENERIC",
		"purpose": "PROVIDER_CREDENTIAL",
		"value":   "sk-openai-initial-v1",
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/clusters/openai_prod", map[string]any{
		"discovery_type":        "STATIC",
		"lb_policy":             "ROUND_ROBIN",
		"connect_timeout_ms":    3000,
		"max_connections":       128,
		"tls_enabled":           true,
		"ai_provider":           "openai",
		"ai_base_url":           "https://api.openai.com",
		"ai_api_style":          "API_STYLE_OPENAI_CHAT_COMPLETIONS",
		"ai_supports_streaming": true,
		"endpoints": []map[string]any{
			{"address": "127.0.0.1", "port": 8443, "weight": 1, "enabled": true},
		},
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/provider-pools/pool/openai", map[string]any{
		"selection": "TARGET_SELECTION_WEIGHTED_ROUND_ROBIN",
		"targets": []map[string]any{
			{
				"name":              "primary",
				"cluster":           "openai_prod",
				"credential_secret": "sds/openai-key-1",
				"weight":            100,
				"enabled":           true,
			},
		},
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/fallback-policies/fallback/default", map[string]any{
		"triggers":     []string{"TRIGGER_RATE_LIMITED", "TRIGGER_SERVER_ERROR"},
		"target_refs":  []string{"pool/openai"},
		"max_attempts": 2,
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/rate-limit-policies/ratelimit/default", map[string]any{
		"scope":        "SCOPE_KEY",
		"qpm":          100,
		"failure_mode": "FAIL_OPEN",
		"backend":      "BACKEND_LOCAL",
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/quota-policies/quota/daily", map[string]any{
		"period":          "PERIOD_DAILY",
		"timezone":        "UTC",
		"unit":            "UNIT_TOKENS",
		"hard_limit":      1000000,
		"max_reservation": 10000,
		"failure_mode":    "FAIL_CLOSED",
	}, nil)

	var vkResp domain.VirtualKey
	apiCall(t, httpSrv.URL, http.MethodPost, "/api/v1/teams/team_ai/virtual-keys", map[string]any{
		"display_name":         "alice-dev",
		"member_id":            "alice",
		"verifier_secret_name": "sds/vk-hmac-v1",
		"allowed_models":       []string{"gpt-4o"},
		"allowed_routes":       []string{"chat"},
		"rate_limit_policy":    "ratelimit/default",
		"quota_policy":         "quota/daily",
	}, &vkResp)
	if vkResp.Token == "" {
		t.Fatal("expected one-time plaintext token on VirtualKey creation")
	}

	apiCall(t, httpSrv.URL, http.MethodPut, "/api/v1/routes/ai_routes", map[string]any{
		"virtual_hosts": []map[string]any{
			{
				"name":    "default",
				"domains": []string{"*"},
				"routes": []map[string]any{
					{
						"name":  "chat",
						"match": map[string]any{"prefix": "/v1/chat/completions"},
						"ai": map[string]any{
							"provider_pool":     "pool/openai",
							"fallback_policy":   "fallback/default",
							"rate_limit_policy": "ratelimit/default",
							"quota_policy":      "quota/daily",
							"allow_streaming":   true,
						},
					},
				},
			},
		},
	}, nil)

	// 3. Connect real go-voy data-plane istio.Module to control plane ADS.
	reg := stats.NewRegistry()
	clusters := upstream.NewManager(reg.Scope("cluster."))
	secrets := secret.NewStore()
	aigwStore := aigw.NewSnapshotStore()
	routeHandles := map[string]*router.ProviderHandle{
		"ai_routes": router.NewProviderHandle(nil),
	}
	mod, err := istio.New(istio.Options{
		Node: config.Node{ID: "govoy-e2e-01", Cluster: "ai-prod"},
		ADS: &config.ADSConfig{
			Address:             lis.Addr().String(),
			Insecure:            true,
			InitialFetchTimeout: config.Duration(5 * time.Second),
			BackoffBase:         config.Duration(20 * time.Millisecond),
			BackoffMax:          config.Duration(100 * time.Millisecond),
			RequiredTypes: []string{
				"CDS", "EDS", "RDS", "SDS",
				"TEAM_MEMBER", "VIRTUAL_KEY", "PROVIDER_POOL", "FALLBACK", "RATE_LIMIT", "QUOTA",
			},
		},
		Clusters:          clusters,
		RouteHandles:      routeHandles,
		Secrets:           secrets,
		AIGW:              aigwStore,
		EnableM3Resources: true,
		Security: &aigw.SecurityPolicy{
			BaseURL: aigw.BaseURLPolicy{
				AllowedDomains:  []string{"api.openai.com"},
				BlockPrivateIPs: false,
			},
			MaxFallbackAttempts: 5,
		},
	})
	if err != nil {
		t.Fatalf("istio.New: %v", err)
	}
	mod.Start()
	defer mod.Close()

	waitUntil(t, 5*time.Second, func() bool {
		return mod.Ready() && aigwStore.Get() != nil
	}, "go-voy data plane to become Ready with AIGW snapshot")

	// Verify decrypted provider secret arrived via SDS.
	rawKey, _, ok := secrets.GetGeneric("sds/openai-key-1")
	if !ok || string(rawKey) != "sk-openai-initial-v1" {
		t.Fatalf("unexpected SDS provider key: ok=%v val=%q", ok, string(rawKey))
	}

	// Verify VirtualKey authenticates against go-voy's auth engine.
	_, id, authErr := aigw.AuthenticateVirtualKey(aigwStore.Get(), secrets, "Bearer "+vkResp.Token)
	if authErr != nil {
		t.Fatalf("AuthenticateVirtualKey failed: %v", authErr)
	}
	if id.TeamID != "team_ai" || id.MemberID != "alice" || id.VirtualKeyID != vkResp.KeyID {
		t.Fatalf("unexpected identity: %+v", id)
	}

	// 4. Hot-rotate provider key via REST API and disable VirtualKey -> verify live propagation.
	apiCall(t, httpSrv.URL, http.MethodPost, "/api/v1/secrets", map[string]any{
		"name":    "sds/openai-key-1",
		"kind":    "GENERIC",
		"purpose": "PROVIDER_CREDENTIAL",
		"value":   "sk-openai-rotated-v2",
	}, nil)
	apiCall(t, httpSrv.URL, http.MethodPatch, "/api/v1/teams/team_ai/virtual-keys/"+vkResp.KeyID, map[string]any{
		"status": "STATUS_DISABLED",
	}, nil)

	waitUntil(t, 5*time.Second, func() bool {
		k, _, has := secrets.GetGeneric("sds/openai-key-1")
		return has && string(k) == "sk-openai-rotated-v2"
	}, "SDS hot-rotated provider key on go-voy")

	waitUntil(t, 5*time.Second, func() bool {
		_, _, aErr := aigw.AuthenticateVirtualKey(aigwStore.Get(), secrets, "Bearer "+vkResp.Token)
		return aErr != nil && aErr.Reason == "key_disabled"
	}, "disabled VirtualKey to take effect on go-voy")
}

func apiCall(t *testing.T, baseURL, method, path string, body any, out any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode %s %s: %v", method, path, err)
		}
	}
	req, err := http.NewRequest(method, baseURL+path, &buf)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody bytes.Buffer
		_, _ = errBody.ReadFrom(resp.Body)
		t.Fatalf("%s %s status=%d body=%s", method, path, resp.StatusCode, errBody.String())
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode %s %s: %v", method, path, err)
		}
	}
}

func waitUntil(t *testing.T, timeout time.Duration, fn func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
