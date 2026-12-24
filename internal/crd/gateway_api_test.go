package crd

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestSyncGatewayAPIProducesListenersRoutesAndClusters(t *testing.T) {
	st := memory.New()
	keys, err := crypto.NewEphemeralKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	rec := NewReconciler(st, validator.New(st, validator.Policy{}), keys)

	gwObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "Gateway",
			"metadata": map[string]any{
				"name":      "ai-gw",
				"namespace": "aigw-system",
			},
			"spec": map[string]any{
				"listeners": []any{
					map[string]any{
						"name":     "http",
						"protocol": "HTTP",
						"port":     int64(8080),
						"hostname": "ai.example.com",
					},
					map[string]any{
						"name":     "https",
						"protocol": "HTTPS",
						"port":     int64(8443),
						"hostname": "ai.example.com",
						"tls": map[string]any{
							"certificateRefs": []any{
								map[string]any{"name": "ai-tls-cert"},
							},
						},
					},
				},
			},
		},
	}
	hrObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata": map[string]any{
				"name":      "chat",
				"namespace": "aigw-system",
			},
			"spec": map[string]any{
				"parentRefs": []any{map[string]any{"name": "ai-gw"}},
				"rules": []any{
					map[string]any{
						"backendRefs": []any{
							map[string]any{"name": "vllm-svc", "port": int64(8000), "weight": int64(1)},
						},
					},
				},
			},
		},
	}

	scheme := runtime.NewScheme()
	dynClient := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		gvrK8sGateway:   "GatewayList",
		gvrK8sHTTPRoute: "HTTPRouteList",
	})
	if _, err := dynClient.Resource(gvrK8sGateway).Namespace("aigw-system").Create(context.Background(), gwObj, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create gateway: %v", err)
	}
	if _, err := dynClient.Resource(gvrK8sHTTPRoute).Namespace("aigw-system").Create(context.Background(), hrObj, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create httproute: %v", err)
	}

	ctrl := NewInformerController(k8sfake.NewSimpleClientset(), dynClient, "aigw-system", "", rec)
	ctrl.EnableGatewayAPI()
	ctrl.syncGatewayAPIResources(context.Background())

	listeners, err := st.ListListeners(context.Background())
	if err != nil {
		t.Fatalf("ListListeners: %v", err)
	}
	if len(listeners) != 2 {
		t.Fatalf("expected 2 translated listeners, got %+v", listeners)
	}
	if listeners[0].Port != 8080 || listeners[0].Protocol != "HTTP" {
		t.Fatalf("unexpected http listener: %+v", listeners[0])
	}
	if listeners[1].Port != 8443 || listeners[1].Protocol != "HTTPS" || listeners[1].TLSCertSecret != "aigw-system/ai-tls-cert" {
		t.Fatalf("unexpected https listener: %+v", listeners[1])
	}
	if _, err := st.GetRouteConfig(context.Background(), "gateway_api_routes"); err != nil {
		t.Fatalf("expected gateway_api_routes in store: %v", err)
	}
}
