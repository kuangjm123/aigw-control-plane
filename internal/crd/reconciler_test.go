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
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"go-voy/pkg/aigw"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/store"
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

func TestInformerControllerWatchesAllCRDsAndDeletes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st := memory.New()
	keys, _ := crypto.NewEphemeralKeyRing()
	val := validator.New(st, validator.Policy{
		BaseURL:             aigw.BaseURLPolicy{BlockPrivateIPs: false},
		MaxFallbackAttempts: 5,
	})
	rec := NewReconciler(st, val, keys)

	kubeFake := k8sfake.NewSimpleClientset()
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvrSecretBinding:  "AiSecretBindingList",
		gvrCluster:        "AiClusterList",
		gvrProviderPool:   "AiProviderPoolList",
		gvrFallbackPolicy: "AiFallbackPolicyList",
		gvrRateLimit:      "AiRateLimitPolicyList",
		gvrQuotaPolicy:    "AiQuotaPolicyList",
		gvrRoute:          "AiRouteList",
		gvrNodeGrant:      "AiNodeGrantList",
	}
	dynFake := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)

	ctrl := NewInformerController(kubeFake, dynFake, "ai-sys", "app.kubernetes.io/component=gateway", rec)
	go ctrl.Run(ctx, 30*time.Second)

	// Create K8s Secret, EndpointSlice, and Gateway Pod.
	_, err := kubeFake.CoreV1().Secrets("ai-sys").Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "openai-k8s-sec", Namespace: "ai-sys"},
		Data:       map[string][]byte{"api_key": []byte("sk-informer-test")},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	port := int32(8000)
	readyTrue := true
	_, err = kubeFake.DiscoveryV1().EndpointSlices("ai-sys").Create(ctx, &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "vllm-svc-abc",
			Namespace: "ai-sys",
			Labels:    map[string]string{"kubernetes.io/service-name": "vllm-svc"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.1.0.5"},
			Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
		}},
		Ports: []discoveryv1.EndpointPort{{Port: &port}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = kubeFake.CoreV1().Pods("ai-sys").Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "gw-pod-1",
			Namespace: "ai-sys",
			Labels:    map[string]string{"app.kubernetes.io/component": "gateway"},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			PodIP:      "10.2.0.9",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	createCR := func(gvr schema.GroupVersionResource, kind, name string, spec map[string]any) {
		t.Helper()
		obj := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": CRDGroup + "/" + CRDVersion,
				"kind":       kind,
				"metadata": map[string]any{
					"name":       name,
					"namespace":  "ai-sys",
					"generation": int64(1),
				},
				"spec": spec,
			},
		}
		if _, err := dynFake.Resource(gvr).Namespace("ai-sys").Create(ctx, obj, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create %s %s: %v", kind, name, err)
		}
	}

	createCR(gvrSecretBinding, "AiSecretBinding", "openai-bind", map[string]any{
		"secretName":   "sds/openai-key",
		"kind":         "GENERIC",
		"purpose":      "PROVIDER_CREDENTIAL",
		"k8sSecretRef": "openai-k8s-sec",
	})
	createCR(gvrCluster, "AiCluster", "vllm-cluster", map[string]any{
		"discoveryType": "EDS",
		"lbPolicy":      "ROUND_ROBIN",
		"serviceRef":    map[string]any{"name": "vllm-svc", "port": int64(8000)},
	})
	createCR(gvrProviderPool, "AiProviderPool", "pool-main", map[string]any{
		"selection": "TARGET_SELECTION_WEIGHTED_ROUND_ROBIN",
		"targets": []any{map[string]any{
			"name":              "t1",
			"cluster":           "vllm-cluster",
			"credential_secret": "sds/openai-key",
			"weight":            int64(100),
			"enabled":           true,
		}},
	})
	createCR(gvrFallbackPolicy, "AiFallbackPolicy", "fb-main", map[string]any{
		"triggers":    []any{"TRIGGER_SERVER_ERROR"},
		"targetRefs":  []any{"pool/pool-main/target/t1"},
		"maxAttempts": int64(2),
	})
	createCR(gvrRateLimit, "AiRateLimitPolicy", "rl-main", map[string]any{
		"scope":       "SCOPE_KEY",
		"qpm":         int64(100),
		"failureMode": "FAIL_OPEN",
		"estimation":  "ESTIMATION_CHARS_DIV_4",
		"backend":     "BACKEND_LOCAL",
	})
	createCR(gvrQuotaPolicy, "AiQuotaPolicy", "quota-main", map[string]any{
		"period":         "PERIOD_DAILY",
		"timezone":       "UTC",
		"unit":           "UNIT_TOKENS",
		"hardLimit":      int64(100000),
		"maxReservation": int64(1000),
		"failureMode":    "FAIL_CLOSED",
	})
	createCR(gvrRoute, "AiRoute", "ai_routes", map[string]any{
		"virtualHosts": []any{map[string]any{
			"name":    "default",
			"domains": []any{"*"},
			"routes": []any{map[string]any{
				"name":  "chat",
				"match": map[string]any{"prefix": "/v1/chat/completions"},
				"ai": map[string]any{
					"provider_pool":     "pool/pool-main",
					"fallback_policy":   "fallback/fb-main",
					"rate_limit_policy": "ratelimit/rl-main",
					"quota_policy":      "quota/quota-main",
					"allow_streaming":   true,
				},
			}},
		}},
	})
	createCR(gvrNodeGrant, "AiNodeGrant", "gw-grant", map[string]any{
		"peerIdentity":   "spiffe://cluster.local/ns/ai-sys/sa/aigw-gateway",
		"allowedNodeIds": []any{"gw-pod-1"},
	})

	// Wait for event-driven watch to sync all 8 CRs + GatewayPod.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, errSec := st.GetSecret(ctx, "sds/openai-key")
		_, errCl := st.GetCluster(ctx, "vllm-cluster")
		_, errPool := st.GetProviderPool(ctx, "pool/pool-main")
		_, errFB := st.GetFallbackPolicy(ctx, "fallback/fb-main")
		_, errRL := st.GetRateLimitPolicy(ctx, "ratelimit/rl-main")
		_, errQ := st.GetQuotaPolicy(ctx, "quota/quota-main")
		_, errRt := st.GetRouteConfig(ctx, "ai_routes")
		_, errNG := st.GetNodeGrant(ctx, "gw-grant")
		pods := ctrl.GatewayPods().List()
		if errSec == nil && errCl == nil && errPool == nil && errFB == nil && errRL == nil && errQ == nil && errRt == nil && errNG == nil && len(pods) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if _, err := st.GetRouteConfig(ctx, "ai_routes"); err != nil {
		u, _ := dynFake.Resource(gvrRoute).Namespace("ai-sys").Get(ctx, "ai_routes", metav1.GetOptions{})
		t.Fatalf("expected AiRoute synced via informer watch: %v (status=%v)", err, u.Object["status"])
	}
	if _, err := st.GetNodeGrant(ctx, "gw-grant"); err != nil {
		t.Fatalf("expected AiNodeGrant synced via informer watch: %v", err)
	}
	if pods := ctrl.GatewayPods().List(); len(pods) != 1 || pods[0].PodIP != "10.2.0.9" {
		t.Fatalf("unexpected gateway pods from informer: %+v", pods)
	}

	// Verify DeleteFunc removes deleted CR from store.
	if err := dynFake.Resource(gvrRoute).Namespace("ai-sys").Delete(ctx, "ai_routes", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	delDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(delDeadline) {
		if _, err := st.GetRouteConfig(ctx, "ai_routes"); err == store.ErrNotFound {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected AiRoute deletion to propagate to store via informer DeleteFunc")
}
