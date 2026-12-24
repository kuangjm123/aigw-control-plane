// Package gatewayir defines the unified GatewayIR intermediate representation
// and Translators from Kubernetes networking.k8s.io/v1 Ingress and Gateway API
// (Gateway / HTTPRoute) into control-plane domain.Cluster and domain.RouteConfig.
package gatewayir

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
)

// GatewayIR is the canonical intermediate representation produced by Ingress
// and Gateway API translators before committing to store.ConfigStore.
type GatewayIR struct {
	RouteConfigName string
	Clusters        []domain.Cluster
	VirtualHosts    []domain.VirtualHost
	Listeners       []domain.Listener
	TLSSecrets      []string
}

// GatewayListener mirrors gateway.networking.k8s.io/v1 Gateway Listener.
type GatewayListener struct {
	Name       string   `json:"name"`
	Hostname   string   `json:"hostname,omitempty"`
	Port       uint32   `json:"port"`
	Protocol   string   `json:"protocol"` // HTTP | HTTPS
	TLSSecrets []string `json:"tls_secrets,omitempty"`
}

// GatewaySpec mirrors gateway.networking.k8s.io/v1 Gateway.
type GatewaySpec struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Listeners []GatewayListener `json:"listeners"`
}

// HTTPRoutePathMatch mirrors Gateway API HTTPPathMatch.
type HTTPRoutePathMatch struct {
	Type  string `json:"type"` // PathPrefix | Exact | RegularExpression
	Value string `json:"value"`
}

// HTTPRouteHeaderMatch mirrors Gateway API HTTPHeaderMatch.
type HTTPRouteHeaderMatch struct {
	Type  string `json:"type"` // Exact | RegularExpression
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HTTPRouteMatch mirrors Gateway API HTTPRouteMatch.
type HTTPRouteMatch struct {
	Path    *HTTPRoutePathMatch    `json:"path,omitempty"`
	Headers []HTTPRouteHeaderMatch `json:"headers,omitempty"`
}

// HTTPRouteBackendRef mirrors Gateway API HTTPBackendRef.
type HTTPRouteBackendRef struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Port      uint32 `json:"port"`
	Weight    uint32 `json:"weight,omitempty"`
}

// HTTPRouteFilter mirrors Gateway API HTTPRouteFilter (URLRewrite / HeaderModifier / ExtensionRef).
type HTTPRouteFilter struct {
	Type               string            `json:"type"` // URLRewrite | RequestHeaderModifier | ResponseHeaderModifier | ExtensionRef
	ReplacePrefixMatch string            `json:"replace_prefix_match,omitempty"`
	HostnameRewrite    string            `json:"hostname_rewrite,omitempty"`
	SetHeaders         map[string]string `json:"set_headers,omitempty"`
	RemoveHeaders      []string          `json:"remove_headers,omitempty"`
	AIProviderPool     string            `json:"ai_provider_pool,omitempty"`
	AIFallbackPolicy   string            `json:"ai_fallback_policy,omitempty"`
	AIRateLimitPolicy  string            `json:"ai_rate_limit_policy,omitempty"`
	AIQuotaPolicy      string            `json:"ai_quota_policy,omitempty"`
	AIAllowStreaming   bool              `json:"ai_allow_streaming,omitempty"`
}

// HTTPRouteRule mirrors Gateway API HTTPRouteRule.
type HTTPRouteRule struct {
	Matches     []HTTPRouteMatch      `json:"matches,omitempty"`
	Filters     []HTTPRouteFilter     `json:"filters,omitempty"`
	BackendRefs []HTTPRouteBackendRef `json:"backend_refs,omitempty"`
	TimeoutMs   int64                 `json:"timeout_ms,omitempty"`
}

// HTTPRouteSpec mirrors gateway.networking.k8s.io/v1 HTTPRoute.
type HTTPRouteSpec struct {
	Namespace   string          `json:"namespace"`
	Name        string          `json:"name"`
	ParentNames []string        `json:"parent_names,omitempty"`
	Hostnames   []string        `json:"hostnames,omitempty"`
	Rules       []HTTPRouteRule `json:"rules"`
}

// Translator converts Kubernetes Ingress and Gateway API resources to GatewayIR.
type Translator struct {
	DefaultRouteConfigName string
}

// NewTranslator creates a Translator with default route config name "ai_routes".
func NewTranslator() *Translator {
	return &Translator{DefaultRouteConfigName: "ai_routes"}
}

// TranslateIngress converts one or more networking.k8s.io/v1 Ingress objects
// into a unified GatewayIR.
func (t *Translator) TranslateIngress(ingresses []*networkingv1.Ingress) (*GatewayIR, error) {
	ir := &GatewayIR{
		RouteConfigName: t.routeConfigName(),
	}
	clustersByName := make(map[string]domain.Cluster)
	vhByHost := make(map[string]*domain.VirtualHost)
	tlsSeen := make(map[string]struct{})

	for _, ing := range ingresses {
		if ing == nil {
			continue
		}
		ns := ing.Namespace
		if ns == "" {
			ns = "default"
		}
		ann := ing.Annotations
		srcRef := ns + "/" + ing.Name

		for _, tls := range ing.Spec.TLS {
			if tls.SecretName != "" {
				key := ns + "/" + tls.SecretName
				if _, ok := tlsSeen[key]; !ok {
					tlsSeen[key] = struct{}{}
					ir.TLSSecrets = append(ir.TLSSecrets, key)
				}
			}
		}

		for _, rule := range ing.Spec.Rules {
			host := strings.TrimSpace(rule.Host)
			if host == "" {
				host = "*"
			}
			vh := ensureVH(vhByHost, host)
			if rule.HTTP == nil {
				continue
			}
			for idx, path := range rule.HTTP.Paths {
				svcName := ""
				var svcPort uint32 = 80
				if path.Backend.Service != nil {
					svcName = path.Backend.Service.Name
					if path.Backend.Service.Port.Number > 0 {
						svcPort = uint32(path.Backend.Service.Port.Number)
					}
				}
				clName := fmt.Sprintf("k8s-%s-%s-%d", ns, svcName, svcPort)
				if svcName != "" {
					clustersByName[clName] = domain.Cluster{
						Name:             clName,
						DiscoveryType:    "STRICT_DNS",
						LBPolicy:         "ROUND_ROBIN",
						ConnectTimeoutMs: 3000,
						MaxConnections:   1024,
						Endpoints: []domain.Endpoint{{
							Address: fmt.Sprintf("%s.%s.svc.cluster.local", svcName, ns),
							Port:    svcPort,
							Weight:  1,
							Enabled: true,
						}},
						Source:    "K8S_INGRESS",
						SourceRef: srcRef,
					}
				}

				rm := domain.RouteMatch{Prefix: path.Path}
				if path.Path == "" {
					rm.Prefix = "/"
				}
				if path.PathType != nil && *path.PathType == networkingv1.PathTypeExact {
					rm = domain.RouteMatch{Path: rm.Prefix}
				}

				rt := domain.Route{
					Name:          fmt.Sprintf("%s-%d", ing.Name, idx),
					Match:         rm,
					Cluster:       clName,
					PrefixRewrite: ann["aigw.govoy.io/rewrite-target"],
					AI:            aiExtFromAnnotations(ann),
				}
				vh.Routes = append(vh.Routes, rt)
			}
		}
	}

	ir.Clusters = sortedClusters(clustersByName)
	ir.VirtualHosts = sortedVHs(vhByHost)
	sort.Strings(ir.TLSSecrets)
	return ir, nil
}

// TranslateGatewayAPI converts Gateway API Gateways and HTTPRoutes into GatewayIR.
func (t *Translator) TranslateGatewayAPI(gateways []GatewaySpec, routes []HTTPRouteSpec) (*GatewayIR, error) {
	ir := &GatewayIR{
		RouteConfigName: t.routeConfigName(),
	}
	gwByName := make(map[string]GatewaySpec, len(gateways))
	tlsSeen := make(map[string]struct{})
	listenersByName := make(map[string]domain.Listener)
	for _, gw := range gateways {
		gwByName[gw.Name] = gw
		gwNS := gw.Namespace
		if gwNS == "" {
			gwNS = "default"
		}
		gwSrcRef := gwNS + "/" + gw.Name
		for i, l := range gw.Listeners {
			for _, sec := range l.TLSSecrets {
				if _, ok := tlsSeen[sec]; !ok {
					tlsSeen[sec] = struct{}{}
					ir.TLSSecrets = append(ir.TLSSecrets, sec)
				}
			}
			proto := strings.ToUpper(strings.TrimSpace(l.Protocol))
			if proto == "" {
				proto = "HTTP"
			}
			if proto != "HTTP" && proto != "HTTPS" {
				continue
			}
			port := l.Port
			if port == 0 {
				if proto == "HTTPS" {
					port = 443
				} else {
					port = 80
				}
			}
			lName := l.Name
			if lName == "" {
				lName = fmt.Sprintf("l%d", i)
			}
			fullName := fmt.Sprintf("gw-%s-%s-%s", gwNS, gw.Name, lName)
			var serverNames []string
			if strings.TrimSpace(l.Hostname) != "" {
				serverNames = []string{strings.TrimSpace(l.Hostname)}
			}
			var tlsSecret string
			if len(l.TLSSecrets) > 0 {
				tlsSecret = l.TLSSecrets[0]
			}
			listenersByName[fullName] = domain.Listener{
				Name:            fullName,
				Address:         "0.0.0.0",
				Port:            port,
				Protocol:        proto,
				RouteConfigName: ir.RouteConfigName,
				ServerNames:     serverNames,
				TLSCertSecret:   tlsSecret,
				Source:          "K8S_GATEWAY_API",
				SourceRef:       gwSrcRef,
			}
		}
	}

	clustersByName := make(map[string]domain.Cluster)
	vhByHost := make(map[string]*domain.VirtualHost)

	for _, hr := range routes {
		ns := hr.Namespace
		if ns == "" {
			ns = "default"
		}
		srcRef := ns + "/" + hr.Name
		hostnames := hr.Hostnames
		if len(hostnames) == 0 {
			for _, p := range hr.ParentNames {
				if gw, ok := gwByName[p]; ok {
					for _, l := range gw.Listeners {
						if l.Hostname != "" {
							hostnames = append(hostnames, l.Hostname)
						}
					}
				}
			}
		}
		if len(hostnames) == 0 {
			hostnames = []string{"*"}
		}

		for _, host := range hostnames {
			vh := ensureVH(vhByHost, host)
			for rIdx, rule := range hr.Rules {
				var clName string
				if len(rule.BackendRefs) > 0 {
					if len(rule.BackendRefs) == 1 {
						br := rule.BackendRefs[0]
						bns := br.Namespace
						if bns == "" {
							bns = ns
						}
						port := br.Port
						if port == 0 {
							port = 80
						}
						w := br.Weight
						if w == 0 {
							w = 1
						}
						clName = fmt.Sprintf("k8s-%s-%s-%d", bns, br.Name, port)
						clustersByName[clName] = domain.Cluster{
							Name:             clName,
							DiscoveryType:    "STRICT_DNS",
							LBPolicy:         "ROUND_ROBIN",
							ConnectTimeoutMs: 3000,
							MaxConnections:   1024,
							Endpoints: []domain.Endpoint{{
								Address: fmt.Sprintf("%s.%s.svc.cluster.local", br.Name, bns),
								Port:    port,
								Weight:  w,
								Enabled: true,
							}},
							Source:    "K8S_GATEWAY_API",
							SourceRef: srcRef,
						}
					} else {
						// Weighted multi-backend split: aggregate all BackendRefs into a
						// weighted cluster honoring each BackendRef's Weight via SWRR.
						clName = fmt.Sprintf("k8s-%s-%s-r%d", ns, hr.Name, rIdx)
						eps := make([]domain.Endpoint, 0, len(rule.BackendRefs))
						for _, br := range rule.BackendRefs {
							bns := br.Namespace
							if bns == "" {
								bns = ns
							}
							port := br.Port
							if port == 0 {
								port = 80
							}
							w := br.Weight
							if w == 0 {
								w = 1
							}
							eps = append(eps, domain.Endpoint{
								Address: fmt.Sprintf("%s.%s.svc.cluster.local", br.Name, bns),
								Port:    port,
								Weight:  w,
								Enabled: true,
							})
						}
						clustersByName[clName] = domain.Cluster{
							Name:             clName,
							DiscoveryType:    "STRICT_DNS",
							LBPolicy:         "ROUND_ROBIN",
							ConnectTimeoutMs: 3000,
							MaxConnections:   1024,
							Endpoints:        eps,
							Source:           "K8S_GATEWAY_API",
							SourceRef:        srcRef,
						}
					}
				}

				matches := rule.Matches
				if len(matches) == 0 {
					matches = []HTTPRouteMatch{{Path: &HTTPRoutePathMatch{Type: "PathPrefix", Value: "/"}}}
				}
				for mIdx, m := range matches {
					rt := domain.Route{
						Name:      fmt.Sprintf("%s-r%d-m%d", hr.Name, rIdx, mIdx),
						Match:     convertMatch(m),
						Cluster:   clName,
						TimeoutMs: rule.TimeoutMs,
					}
					applyFilters(&rt, rule.Filters)
					vh.Routes = append(vh.Routes, rt)
				}
			}
		}
	}

	ir.Clusters = sortedClusters(clustersByName)
	ir.VirtualHosts = sortedVHs(vhByHost)
	ir.Listeners = sortedListeners(listenersByName)
	sort.Strings(ir.TLSSecrets)
	return ir, nil
}

func sortedListeners(m map[string]domain.Listener) []domain.Listener {
	out := make([]domain.Listener, 0, len(m))
	for _, l := range m {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ApplyToStore commits translated Clusters, RouteConfig, and Listeners into store.ConfigStore.
func (t *Translator) ApplyToStore(ctx context.Context, st store.ConfigStore, actor string, ir *GatewayIR) error {
	if ir == nil {
		return nil
	}
	for _, cl := range ir.Clusters {
		if _, err := st.UpsertCluster(ctx, cl, actor); err != nil {
			return fmt.Errorf("upsert cluster %q: %w", cl.Name, err)
		}
	}
	if len(ir.VirtualHosts) > 0 {
		rc := domain.RouteConfig{
			Name:         ir.RouteConfigName,
			VirtualHosts: ir.VirtualHosts,
			Source:       "K8S_GATEWAY_IR",
		}
		if _, err := st.UpsertRouteConfig(ctx, rc, actor); err != nil {
			return fmt.Errorf("upsert route config %q: %w", ir.RouteConfigName, err)
		}
	}
	for _, l := range ir.Listeners {
		if _, err := st.UpsertListener(ctx, l, actor); err != nil {
			return fmt.Errorf("upsert listener %q: %w", l.Name, err)
		}
	}
	return nil
}

func (t *Translator) routeConfigName() string {
	if t.DefaultRouteConfigName != "" {
		return t.DefaultRouteConfigName
	}
	return "ai_routes"
}

func ensureVH(m map[string]*domain.VirtualHost, host string) *domain.VirtualHost {
	if vh, ok := m[host]; ok {
		return vh
	}
	vh := &domain.VirtualHost{
		Name:    "vh-" + strings.ReplaceAll(strings.ReplaceAll(host, "*", "wildcard"), ".", "-"),
		Domains: []string{host},
	}
	m[host] = vh
	return vh
}

func aiExtFromAnnotations(ann map[string]string) *domain.AIRouteExtension {
	if len(ann) == 0 {
		return nil
	}
	pool := ann["aigw.govoy.io/provider-pool"]
	fb := ann["aigw.govoy.io/fallback-policy"]
	rl := ann["aigw.govoy.io/rate-limit-policy"]
	quota := ann["aigw.govoy.io/quota-policy"]
	stream, _ := strconv.ParseBool(ann["aigw.govoy.io/allow-streaming"])
	if pool == "" && fb == "" && rl == "" && quota == "" && !stream {
		return nil
	}
	return &domain.AIRouteExtension{
		ProviderPool:    pool,
		FallbackPolicy:  fb,
		RateLimitPolicy: rl,
		QuotaPolicy:     quota,
		AllowStreaming:  stream,
	}
}

func convertMatch(m HTTPRouteMatch) domain.RouteMatch {
	out := domain.RouteMatch{Prefix: "/"}
	if m.Path != nil && m.Path.Value != "" {
		switch m.Path.Type {
		case "Exact":
			out = domain.RouteMatch{Path: m.Path.Value}
		case "RegularExpression":
			out = domain.RouteMatch{Regex: m.Path.Value}
		default:
			out = domain.RouteMatch{Prefix: m.Path.Value}
		}
	}
	for _, h := range m.Headers {
		hm := domain.HeaderMatcher{Name: h.Name}
		if h.Type == "RegularExpression" {
			hm.RegexMatch = h.Value
		} else {
			hm.ExactMatch = h.Value
		}
		out.Headers = append(out.Headers, hm)
	}
	return out
}

func applyFilters(rt *domain.Route, filters []HTTPRouteFilter) {
	for _, f := range filters {
		switch f.Type {
		case "URLRewrite":
			if f.ReplacePrefixMatch != "" {
				rt.PrefixRewrite = f.ReplacePrefixMatch
			}
			if f.HostnameRewrite != "" {
				rt.HostRewrite = f.HostnameRewrite
			}
		case "RequestHeaderModifier":
			if len(f.SetHeaders) > 0 {
				if rt.RequestHeadersToAdd == nil {
					rt.RequestHeadersToAdd = make(map[string]string, len(f.SetHeaders))
				}
				for k, v := range f.SetHeaders {
					rt.RequestHeadersToAdd[k] = v
				}
			}
			rt.RequestHeadersRemove = append(rt.RequestHeadersRemove, f.RemoveHeaders...)
		case "ResponseHeaderModifier":
			if len(f.SetHeaders) > 0 {
				if rt.ResponseHeadersToAdd == nil {
					rt.ResponseHeadersToAdd = make(map[string]string, len(f.SetHeaders))
				}
				for k, v := range f.SetHeaders {
					rt.ResponseHeadersToAdd[k] = v
				}
			}
			rt.ResponseHeadersRemove = append(rt.ResponseHeadersRemove, f.RemoveHeaders...)
		case "ExtensionRef":
			if rt.AI == nil {
				rt.AI = &domain.AIRouteExtension{}
			}
			if f.AIProviderPool != "" {
				rt.AI.ProviderPool = f.AIProviderPool
			}
			if f.AIFallbackPolicy != "" {
				rt.AI.FallbackPolicy = f.AIFallbackPolicy
			}
			if f.AIRateLimitPolicy != "" {
				rt.AI.RateLimitPolicy = f.AIRateLimitPolicy
			}
			if f.AIQuotaPolicy != "" {
				rt.AI.QuotaPolicy = f.AIQuotaPolicy
			}
			if f.AIAllowStreaming {
				rt.AI.AllowStreaming = true
			}
		}
	}
}

func sortedClusters(m map[string]domain.Cluster) []domain.Cluster {
	out := make([]domain.Cluster, 0, len(m))
	for _, c := range m {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sortedVHs(m map[string]*domain.VirtualHost) []domain.VirtualHost {
	out := make([]domain.VirtualHost, 0, len(m))
	for _, vh := range m {
		out = append(out, *vh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
