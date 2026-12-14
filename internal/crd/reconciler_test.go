package crd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go-voy/pkg/aigw"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestCRDControllerSyncsSecretAndEndpointSlice(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	keys, _ := crypto.NewEphemeralKeyRing()
	val := validator.New(st, validator.Policy{
		BaseURL:             aigw.BaseURLPolicy{BlockPrivateIPs: false},
		MaxFallbackAttempts: 5,
	})
	rec := NewReconciler(st, val, keys)

	var (
		mu         sync.Mutex
		statusPuts []string
	)
	k8sAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/aisecretbindings"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []AiSecretBinding{{
					Metadata: ObjectMeta{Name: "vllm-key-bind", Namespace: "ai-sys", Generation: 1},
					Spec: AiSecretBindingSpec{
						SecretName:   "sds/vllm-key",
						Kind:         "GENERIC",
						Purpose:      "PROVIDER_CREDENTIAL",
						K8sSecretRef: "vllm-k8s-sec",
						DataKey:      "token",
					},
				}},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/secrets/vllm-k8s-sec"):
			_ = json.NewEncoder(w).Encode(K8sSecret{
				Metadata: ObjectMeta{Name: "vllm-k8s-sec", Namespace: "ai-sys"},
				Data:     map[string]string{"token": base64.StdEncoding.EncodeToString([]byte("sk-vllm-k8s"))},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/aiclusters"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []AiCluster{{
					Metadata: ObjectMeta{Name: "vllm-local", Namespace: "ai-sys", Generation: 2},
					Spec: AiClusterSpec{
						DiscoveryType: "EDS",
						LBPolicy:      "ROUND_ROBIN",
						TLSEnabled:    false,
						ServiceRef:    &ServiceRef{Name: "vllm-svc", Port: 8000},
					},
				}},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/endpointslices"):
			readyTrue := true
			readyFalse := false
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []EndpointSlice{{
					Endpoints: []struct {
						Addresses  []string `json:"addresses"`
						Conditions struct {
							Ready *bool `json:"ready"`
						} `json:"conditions"`
					}{
						{Addresses: []string{"10.0.1.10"}, Conditions: struct {
							Ready *bool `json:"ready"`
						}{Ready: &readyTrue}},
						{Addresses: []string{"10.0.1.11"}, Conditions: struct {
							Ready *bool `json:"ready"`
						}{Ready: &readyFalse}},
					},
				}},
			})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/status"):
			mu.Lock()
			statusPuts = append(statusPuts, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer k8sAPI.Close()

	ctrl := NewController(KubeClientConfig{APIServerURL: k8sAPI.URL, Namespace: "ai-sys"}, k8sAPI.Client(), rec)
	if err := ctrl.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	if _, err := st.GetSecret(ctx, "sds/vllm-key"); err != nil {
		t.Fatalf("expected encrypted secret from K8s: %v", err)
	}
	cl, err := st.GetCluster(ctx, "vllm-local")
	if err != nil {
		t.Fatalf("expected cluster from K8s: %v", err)
	}
	if len(cl.Endpoints) != 1 || cl.Endpoints[0].Address != "10.0.1.10" || cl.Endpoints[0].Port != 8000 {
		t.Fatalf("unexpected EDS endpoints synced from EndpointSlice: %+v", cl.Endpoints)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(statusPuts) != 2 {
		t.Fatalf("expected 2 status updates, got %d (%v)", len(statusPuts), statusPuts)
	}
}

func TestControllerSyncsGatewayPods(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	keys, _ := crypto.NewEphemeralKeyRing()
	val := validator.New(st, validator.Policy{})
	rec := NewReconciler(st, val, keys)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/aisecretbindings"):
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/aiclusters"):
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods"):
			if got := r.URL.Query().Get("labelSelector"); got != "app.kubernetes.io/component=gateway" {
				t.Errorf("unexpected labelSelector: %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{
							"name":      "aigw-gateway-7d9c4b-xyz",
							"namespace": "aigw-system",
							"labels":    map[string]string{"app.kubernetes.io/component": "gateway"},
						},
						"spec": map[string]any{"nodeName": "worker-01"},
						"status": map[string]any{
							"phase": "Running",
							"podIP": "10.244.1.15",
							"conditions": []map[string]any{
								{"type": "Ready", "status": "True"},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctrl := NewController(KubeClientConfig{
		APIServerURL:         srv.URL,
		Namespace:            "aigw-system",
		GatewayLabelSelector: "app.kubernetes.io/component=gateway",
	}, srv.Client(), rec)

	if err := ctrl.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	pods := ctrl.GatewayPods().List()
	if len(pods) != 1 {
		t.Fatalf("expected 1 gateway pod, got %d", len(pods))
	}
	if pods[0].Name != "aigw-gateway-7d9c4b-xyz" || pods[0].PodIP != "10.244.1.15" || !pods[0].Ready {
		t.Fatalf("unexpected gateway pod: %+v", pods[0])
	}
}
