package gatewayir

import (
	"context"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"aigw-control-plane/internal/store/memory"
)

func TestTranslateIngressAndApplyToStore(t *testing.T) {
	ptPrefix := networkingv1.PathTypePrefix
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ai-ingress",
			Namespace: "prod",
			Annotations: map[string]string{
				"aigw.govoy.io/provider-pool":   "pool/openai",
				"aigw.govoy.io/allow-streaming": "true",
				"aigw.govoy.io/rewrite-target":  "/v1",
			},
		},
		Spec: networkingv1.IngressSpec{
			TLS: []networkingv1.IngressTLS{{Hosts: []string{"api.example.com"}, SecretName: "gw-tls"}},
			Rules: []networkingv1.IngressRule{{
				Host: "api.example.com",
				IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{
						Paths: []networkingv1.HTTPIngressPath{{
							Path:     "/ai",
							PathType: &ptPrefix,
							Backend: networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{
									Name: "vllm-svc",
									Port: networkingv1.ServiceBackendPort{Number: 8000},
								},
							},
						}},
					},
				},
			}},
		},
	}

	tr := NewTranslator()
	ir, err := tr.TranslateIngress([]*networkingv1.Ingress{ing})
	if err != nil {
		t.Fatal(err)
	}
	if len(ir.Clusters) != 1 || ir.Clusters[0].Name != "k8s-prod-vllm-svc-8000" {
		t.Fatalf("unexpected clusters: %+v", ir.Clusters)
	}
	if len(ir.TLSSecrets) != 1 || ir.TLSSecrets[0] != "prod/gw-tls" {
		t.Fatalf("unexpected tls secrets: %+v", ir.TLSSecrets)
	}
	if len(ir.VirtualHosts) != 1 || ir.VirtualHosts[0].Routes[0].AI == nil || !ir.VirtualHosts[0].Routes[0].AI.AllowStreaming {
		t.Fatalf("unexpected virtual hosts: %+v", ir.VirtualHosts)
	}

	st := memory.New()
	if err := tr.ApplyToStore(context.Background(), st, "ingress-controller", ir); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetRouteConfig(context.Background(), "ai_routes"); err != nil {
		t.Fatalf("expected ai_routes in store: %v", err)
	}
}

func TestTranslateGatewayAPI(t *testing.T) {
	tr := NewTranslator()
	ir, err := tr.TranslateGatewayAPI(
		[]GatewaySpec{{
			Namespace: "prod",
			Name:      "main-gw",
			Listeners: []GatewayListener{{Name: "https", Hostname: "gw.example.com", Port: 443, Protocol: "HTTPS", TLSSecrets: []string{"prod/gw-cert"}}},
		}},
		[]HTTPRouteSpec{{
			Namespace:   "prod",
			Name:        "chat-route",
			ParentNames: []string{"main-gw"},
			Rules: []HTTPRouteRule{{
				Matches: []HTTPRouteMatch{{
					Path:    &HTTPRoutePathMatch{Type: "PathPrefix", Value: "/v1/chat"},
					Headers: []HTTPRouteHeaderMatch{{Type: "Exact", Name: "x-env", Value: "canary"}},
				}},
				Filters: []HTTPRouteFilter{
					{Type: "URLRewrite", ReplacePrefixMatch: "/chat"},
					{Type: "RequestHeaderModifier", SetHeaders: map[string]string{"x-gw": "aigw"}},
					{Type: "ExtensionRef", AIProviderPool: "pool/qwen", AIAllowStreaming: true},
				},
				BackendRefs: []HTTPRouteBackendRef{{Name: "qwen-svc", Port: 8080, Weight: 100}},
			}},
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(ir.Clusters) != 1 || ir.Clusters[0].Name != "k8s-prod-qwen-svc-8080" {
		t.Fatalf("unexpected clusters: %+v", ir.Clusters)
	}
	if len(ir.VirtualHosts) != 1 || ir.VirtualHosts[0].Routes[0].PrefixRewrite != "/chat" {
		t.Fatalf("unexpected virtual hosts: %+v", ir.VirtualHosts)
	}
}
