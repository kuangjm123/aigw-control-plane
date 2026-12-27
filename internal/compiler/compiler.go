// Package compiler translates domain.FullConfigBundle into per-grant,
// least-privilege fine-grained govoy.aigw.v1.Resource Delta xDS sets with
// deterministic protobuf marshaling and stateless xxHash64 versioning.
package compiler

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/xds"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
)

// DiscoveryResource is one compiled, pre-marshaled Delta xDS Resource entry
// with a deterministic stateless xxHash64 version.
type DiscoveryResource struct {
	Key      string
	Version  string
	Resource *discoveryv3.Resource
}

// GrantResourceSet is the compiled fine-grained resource map for one
// NodeGrant fingerprint (or global unrestricted view when grant is nil).
type GrantResourceSet struct {
	Revision  int64
	Resources map[string]*DiscoveryResource // keyed by Resource.key
}

// Compiler builds GrantResourceSets from FullConfigBundle + MasterKeyRing.
type Compiler struct {
	keys *crypto.MasterKeyRing
}

// New creates a Compiler.
func New(keys *crypto.MasterKeyRing) *Compiler {
	return &Compiler{keys: keys}
}

// DiffGrantSets returns the exact set of resource keys that were added,
// modified (different xxHash64 version), or removed between prev and next.
func DiffGrantSets(prev, next *GrantResourceSet) map[string]struct{} {
	dirty := make(map[string]struct{})
	if next != nil {
		for k, nr := range next.Resources {
			if prev == nil {
				dirty[k] = struct{}{}
				continue
			}
			pr, ok := prev.Resources[k]
			if !ok || pr.Version != nr.Version {
				dirty[k] = struct{}{}
			}
		}
	}
	if prev != nil {
		for k := range prev.Resources {
			if next == nil {
				dirty[k] = struct{}{}
				continue
			}
			if _, ok := next.Resources[k]; !ok {
				dirty[k] = struct{}{}
			}
		}
	}
	return dirty
}

// CompileForGrant compiles a least-privilege GrantResourceSet of fine-grained
// govoy.aigw.v1.Resource objects for the given NodeGrant (nil allows full view).
func (c *Compiler) CompileForGrant(grant *domain.NodeGrant, bundle *domain.FullConfigBundle) (*GrantResourceSet, error) {
	if bundle == nil {
		return nil, fmt.Errorf("compiler: nil config bundle")
	}

	out := make(map[string]*DiscoveryResource)
	add := func(res *aigwv1.Resource) error {
		dr, err := wrapDiscoveryResource(res)
		if err != nil {
			return err
		}
		out[dr.Key] = dr
		return nil
	}

	allowedSecrets := make(map[string]struct{})
	if grant != nil {
		for _, s := range grant.ListenerSecrets {
			if s != "" {
				allowedSecrets[s] = struct{}{}
			}
		}
	}

	// 1. Clusters & EDS Endpoints (filtered by NodeGrant.AllowedClusters).
	clusterSet := make(map[string]domain.Cluster)
	for _, cl := range bundle.Clusters {
		if grant != nil && len(grant.AllowedClusters) > 0 && !slices.Contains(grant.AllowedClusters, cl.Name) {
			continue
		}
		clusterSet[cl.Name] = cl
		if cl.TLSClientCertSecret != "" {
			allowedSecrets[cl.TLSClientCertSecret] = struct{}{}
		}
		if cl.TLSValidationSecret != "" {
			allowedSecrets[cl.TLSValidationSecret] = struct{}{}
		}

		pbCluster := buildClusterResource(cl)
		if err := add(&aigwv1.Resource{
			Key:  xds.ClusterKey(cl.Name),
			Kind: &aigwv1.Resource_Cluster{Cluster: pbCluster},
		}); err != nil {
			return nil, fmt.Errorf("compile cluster %q: %w", cl.Name, err)
		}

		if strings.EqualFold(cl.DiscoveryType, "EDS") {
			edsName := cl.EDSServiceName
			if edsName == "" {
				edsName = cl.Name
			}
			pbEP := &aigwv1.EndpointResource{
				ClusterName: edsName,
				Endpoints:   buildSocketEndpoints(cl.Endpoints),
			}
			if err := add(&aigwv1.Resource{
				Key:  xds.EndpointKey(edsName),
				Kind: &aigwv1.Resource_Endpoint{Endpoint: pbEP},
			}); err != nil {
				return nil, fmt.Errorf("compile endpoint %q: %w", edsName, err)
			}
		}
	}

	// 2. ProviderPools (keep targets whose cluster is permitted).
	for _, p := range bundle.ProviderPools {
		var keptTargets []*aigwv1.ProviderTarget
		for _, t := range p.Targets {
			if _, ok := clusterSet[t.Cluster]; !ok {
				continue
			}
			if t.CredentialSecret != "" {
				allowedSecrets[t.CredentialSecret] = struct{}{}
			}
			models := make([]*aigwv1.ModelMapping, 0, len(t.Models))
			for _, m := range t.Models {
				models = append(models, &aigwv1.ModelMapping{
					RequestedModel: m.RequestedModel,
					UpstreamModel:  m.UpstreamModel,
				})
			}
			keptTargets = append(keptTargets, &aigwv1.ProviderTarget{
				Name:             t.Name,
				Cluster:          t.Cluster,
				CredentialSecret: t.CredentialSecret,
				Weight:           t.Weight,
				Models:           models,
				Enabled:          t.Enabled,
			})
		}
		if len(keptTargets) == 0 {
			continue
		}
		var cd *aigwv1.Cooldown
		if p.Cooldown != nil {
			cd = &aigwv1.Cooldown{
				Duration:    durationpb.New(time.Duration(p.Cooldown.DurationMs) * time.Millisecond),
				StatusCodes: append([]uint32(nil), p.Cooldown.StatusCodes...),
				Scope:       aigwv1.CooldownScope(aigwv1.CooldownScope_value[p.Cooldown.Scope]),
			}
		}
		pbPool := &aigwv1.ProviderPool{
			Name:      p.Name,
			Targets:   keptTargets,
			Selection: aigwv1.TargetSelectionPolicy(aigwv1.TargetSelectionPolicy_value[p.Selection]),
			Cooldown:  cd,
		}
		if err := add(&aigwv1.Resource{
			Key:  xds.PoolKey(p.Name),
			Kind: &aigwv1.Resource_ProviderPool{ProviderPool: pbPool},
		}); err != nil {
			return nil, fmt.Errorf("compile provider_pool %q: %w", p.Name, err)
		}
	}

	// 3. FallbackPolicies.
	for _, f := range bundle.FallbackPolicies {
		triggers := make([]aigwv1.FallbackTrigger, 0, len(f.Triggers))
		for _, tr := range f.Triggers {
			triggers = append(triggers, aigwv1.FallbackTrigger(aigwv1.FallbackTrigger_value[tr]))
		}
		pbFB := &aigwv1.FallbackPolicy{
			Name:                    f.Name,
			Triggers:                triggers,
			TargetRefs:              append([]string(nil), f.TargetRefs...),
			MaxAttempts:             f.MaxAttempts,
			RespectRetryAfter:       f.RespectRetryAfter,
			AllowRetryNonIdempotent: f.AllowRetryNonIdempotent,
			RetriableStatusCodes:    append([]uint32(nil), f.RetriableStatusCodes...),
		}
		if f.TotalTimeoutMs != nil {
			pbFB.TotalTimeout = durationpb.New(time.Duration(*f.TotalTimeoutMs) * time.Millisecond)
		}
		if f.PerTryTimeoutMs != nil {
			pbFB.PerTryTimeout = durationpb.New(time.Duration(*f.PerTryTimeoutMs) * time.Millisecond)
		}
		if f.MaxRetryAfterMs != nil {
			pbFB.MaxRetryAfter = durationpb.New(time.Duration(*f.MaxRetryAfterMs) * time.Millisecond)
		}
		if err := add(&aigwv1.Resource{
			Key:  xds.FallbackKey(f.Name),
			Kind: &aigwv1.Resource_FallbackPolicy{FallbackPolicy: pbFB},
		}); err != nil {
			return nil, fmt.Errorf("compile fallback %q: %w", f.Name, err)
		}
	}

	// 4. RateLimitPolicies & QuotaPolicies.
	for _, r := range bundle.RateLimitPolicies {
		pbRL := &aigwv1.RateLimitPolicy{
			Name:        r.Name,
			Scope:       aigwv1.RateLimitPolicy_Scope(aigwv1.RateLimitPolicy_Scope_value[r.Scope]),
			Qpm:         r.QPM,
			Tpm:         r.TPM,
			Concurrency: r.Concurrency,
			FailureMode: aigwv1.FailureMode(aigwv1.FailureMode_value[r.FailureMode]),
			Estimation:  aigwv1.TokenEstimationStrategy(aigwv1.TokenEstimationStrategy_value[r.Estimation]),
			Backend:     aigwv1.RateLimitPolicy_Backend(aigwv1.RateLimitPolicy_Backend_value[r.Backend]),
		}
		if r.OperationTimeoutMs != nil {
			pbRL.OperationTimeout = durationpb.New(time.Duration(*r.OperationTimeoutMs) * time.Millisecond)
		}
		if err := add(&aigwv1.Resource{
			Key:  xds.RateLimitKey(r.Name),
			Kind: &aigwv1.Resource_RateLimitPolicy{RateLimitPolicy: pbRL},
		}); err != nil {
			return nil, fmt.Errorf("compile rate_limit %q: %w", r.Name, err)
		}
	}

	for _, q := range bundle.QuotaPolicies {
		pbQ := &aigwv1.QuotaPolicy{
			Name:           q.Name,
			Period:         aigwv1.QuotaPolicy_Period(aigwv1.QuotaPolicy_Period_value[q.Period]),
			Timezone:       q.Timezone,
			Unit:           aigwv1.QuotaPolicy_Unit(aigwv1.QuotaPolicy_Unit_value[q.Unit]),
			Currency:       q.Currency,
			HardLimit:      q.HardLimit,
			SoftLimit:      q.SoftLimit,
			MaxReservation: q.MaxReservation,
			FailureMode:    aigwv1.FailureMode(aigwv1.FailureMode_value[q.FailureMode]),
		}
		if err := add(&aigwv1.Resource{
			Key:  xds.QuotaKey(q.Name),
			Kind: &aigwv1.Resource_QuotaPolicy{QuotaPolicy: pbQ},
		}); err != nil {
			return nil, fmt.Errorf("compile quota %q: %w", q.Name, err)
		}
	}

	// 5. TeamMembers & VirtualKeys (filtered by NodeGrant.AllowedTeams).
	for _, m := range bundle.TeamMembers {
		if grant != nil && len(grant.AllowedTeams) > 0 && !slices.Contains(grant.AllowedTeams, m.TeamID) {
			continue
		}
		key := xds.TeamMemberKey(m.TeamID, m.MemberID)
		pbTM := &aigwv1.TeamMemberConfig{
			Name:     key,
			TeamId:   m.TeamID,
			MemberId: m.MemberID,
			Role:     aigwv1.Role(aigwv1.Role_value[m.Role]),
			Status:   aigwv1.Status(aigwv1.Status_value[m.Status]),
		}
		if err := add(&aigwv1.Resource{
			Key:  key,
			Kind: &aigwv1.Resource_TeamMember{TeamMember: pbTM},
		}); err != nil {
			return nil, fmt.Errorf("compile team_member %q: %w", key, err)
		}
	}

	now := time.Now().UTC()
	for _, vk := range bundle.VirtualKeys {
		if grant != nil && len(grant.AllowedTeams) > 0 && !slices.Contains(grant.AllowedTeams, vk.TeamID) {
			continue
		}
		if vk.ExpiresAt != nil && now.After(*vk.ExpiresAt) {
			continue
		}
		if vk.VerifierSecretName != "" {
			allowedSecrets[vk.VerifierSecretName] = struct{}{}
		}
		key := xds.VirtualKeyKey(vk.KeyID)
		pbVK := &aigwv1.VirtualKeyConfig{
			Name:     key,
			KeyId:    vk.KeyID,
			TeamId:   vk.TeamID,
			MemberId: vk.MemberID,
			Status:   aigwv1.Status(aigwv1.Status_value[vk.Status]),
			Verifier: &aigwv1.VirtualKeyVerifier{
				Algorithm:  aigwv1.VirtualKeyVerifier_ALGORITHM_HMAC_SHA256,
				Version:    vk.VerifierVersion,
				SecretName: vk.VerifierSecretName,
				Digest:     append([]byte(nil), vk.VerifierDigest...),
			},
			AllowedModels:   append([]string(nil), vk.AllowedModels...),
			AllowedRoutes:   append([]string(nil), vk.AllowedRoutes...),
			RateLimitPolicy: vk.RateLimitPolicy,
			QuotaPolicy:     vk.QuotaPolicy,
		}
		if err := add(&aigwv1.Resource{
			Key:  key,
			Kind: &aigwv1.Resource_VirtualKey{VirtualKey: pbVK},
		}); err != nil {
			return nil, fmt.Errorf("compile virtual_key %q: %w", key, err)
		}
	}

	// 6. Fine-grained Routes (flattened from RouteConfig -> VirtualHost -> Route,
	//    child points upward to parent via route_config_name to prevent fan-out).
	for _, rc := range bundle.RouteConfigs {
		if grant != nil && len(grant.RouteConfigNames) > 0 && !slices.Contains(grant.RouteConfigNames, rc.Name) {
			continue
		}
		for _, vh := range rc.VirtualHosts {
			for idx, r := range vh.Routes {
				routeName := r.Name
				if routeName == "" {
					routeName = fmt.Sprintf("r-%d", idx)
				}
				key := xds.RouteKey(rc.Name, vh.Name, routeName)
				pbRoute := buildRouteResource(rc.Name, vh.Name, vh.Domains, uint32(idx), routeName, r)
				if err := add(&aigwv1.Resource{
					Key:  key,
					Kind: &aigwv1.Resource_Route{Route: pbRoute},
				}); err != nil {
					return nil, fmt.Errorf("compile route %q: %w", key, err)
				}
			}
		}
	}

	// 7. Listeners.
	for _, l := range bundle.Listeners {
		if grant != nil && len(grant.RouteConfigNames) > 0 && !slices.Contains(grant.RouteConfigNames, l.RouteConfigName) {
			continue
		}
		if l.TLSCertSecret != "" {
			allowedSecrets[l.TLSCertSecret] = struct{}{}
		}
		if l.ClientCASecret != "" {
			allowedSecrets[l.ClientCASecret] = struct{}{}
		}
		pbListener := buildListenerResource(l)
		if err := add(&aigwv1.Resource{
			Key:  xds.ListenerKey(l.Name),
			Kind: &aigwv1.Resource_Listener{Listener: pbListener},
		}); err != nil {
			return nil, fmt.Errorf("compile listener %q: %w", l.Name, err)
		}
	}

	// 8. RouteGroups (team-scoped filtered by NodeGrant.AllowedTeams).
	for _, rg := range bundle.RouteGroups {
		if rg.TeamID != "" && grant != nil && len(grant.AllowedTeams) > 0 && !slices.Contains(grant.AllowedTeams, rg.TeamID) {
			continue
		}
		key := xds.RouteGroupKey(rg.TeamID, rg.ID)
		specBytes, err := json.Marshal(rg)
		if err != nil {
			return nil, fmt.Errorf("marshal route_group %q: %w", key, err)
		}
		pbRG := &aigwv1.RouteGroupConfig{
			Name:     key,
			Id:       rg.ID,
			TeamId:   rg.TeamID,
			SpecJson: string(specBytes),
			Version:  rg.Version,
		}
		if err := add(&aigwv1.Resource{
			Key:  key,
			Kind: &aigwv1.Resource_RouteGroup{RouteGroup: pbRG},
		}); err != nil {
			return nil, fmt.Errorf("compile route_group %q: %w", key, err)
		}
	}

	// 9. Secrets: decrypt in-memory only for allowedSecrets referenced by this grant.
	for _, meta := range bundle.Secrets {
		if grant != nil {
			if _, ok := allowedSecrets[meta.Name]; !ok {
				continue
			}
		}
		ver, ok := bundle.SecretVersions[meta.Name]
		if !ok {
			continue
		}
		plain, err := c.keys.Decrypt(meta.Name, ver.Version, string(meta.Kind), ver.KeyID, ver.Nonce, ver.Ciphertext)
		if err != nil {
			return nil, fmt.Errorf("decrypt secret %q: %w", meta.Name, err)
		}
		pbSecret, err := buildSecretResource(meta.Name, meta.Kind, plain)
		if err != nil {
			return nil, fmt.Errorf("compile secret %q: %w", meta.Name, err)
		}
		if err := add(&aigwv1.Resource{
			Key:  xds.SecretKey(meta.Name),
			Kind: &aigwv1.Resource_Secret{Secret: pbSecret},
		}); err != nil {
			return nil, fmt.Errorf("marshal secret %q: %w", meta.Name, err)
		}
	}

	return &GrantResourceSet{
		Revision:  bundle.Revision,
		Resources: out,
	}, nil
}

func wrapDiscoveryResource(res *aigwv1.Resource) (*DiscoveryResource, error) {
	b, err := (proto.MarshalOptions{Deterministic: true}).Marshal(res)
	if err != nil {
		return nil, err
	}
	ver := xds.VersionHash(b)
	anyMsg := &anypb.Any{
		TypeUrl: string(xds.ResourceType),
		Value:   b,
	}
	return &DiscoveryResource{
		Key:     res.Key,
		Version: ver,
		Resource: &discoveryv3.Resource{
			Name:     res.Key,
			Version:  ver,
			Resource: anyMsg,
		},
	}, nil
}

func buildClusterResource(c domain.Cluster) *aigwv1.ClusterResource {
	dt := c.DiscoveryType
	if dt == "" {
		dt = "STATIC"
	}
	lb := c.LBPolicy
	if lb == "" {
		lb = "ROUND_ROBIN"
	}
	out := &aigwv1.ClusterResource{
		Name:                c.Name,
		DiscoveryType:       dt,
		EdsServiceName:      c.EDSServiceName,
		LbPolicy:            lb,
		MaxConnections:      uint32(max(0, c.MaxConnections)),
		MaxRequestsPerConn:  uint32(max(0, c.MaxRequestsPerConn)),
		TlsEnabled:          c.TLSEnabled,
		TlsSni:              c.TLSSNI,
		TlsClientCertSecret: c.TLSClientCertSecret,
		TlsValidationSecret: c.TLSValidationSecret,
	}
	if c.ConnectTimeoutMs > 0 {
		out.ConnectTimeout = durationpb.New(time.Duration(c.ConnectTimeoutMs) * time.Millisecond)
	}
	if !strings.EqualFold(dt, "EDS") {
		out.StaticEndpoints = buildSocketEndpoints(c.Endpoints)
	} else if out.EdsServiceName == "" {
		out.EdsServiceName = c.Name
	}
	if c.AIProvider != "" || c.AIBaseURL != "" || c.AIAPIStyle != "" {
		out.Provider = &aigwv1.ProviderClusterConfig{
			Provider:          c.AIProvider,
			BaseUrl:           c.AIBaseURL,
			ApiStyle:          aigwv1.ApiStyle(aigwv1.ApiStyle_value[c.AIAPIStyle]),
			SupportsStreaming: c.AISupportsStreaming,
		}
	}
	return out
}

func buildSocketEndpoints(eps []domain.Endpoint) []*aigwv1.SocketEndpoint {
	if len(eps) == 0 {
		return nil
	}
	out := make([]*aigwv1.SocketEndpoint, 0, len(eps))
	for _, ep := range eps {
		w := ep.Weight
		if w == 0 {
			w = 1
		}
		var md map[string]string
		if len(ep.Metadata) > 0 {
			md = make(map[string]string, len(ep.Metadata))
			for k, v := range ep.Metadata {
				md[k] = v
			}
		}
		out = append(out, &aigwv1.SocketEndpoint{
			Address:  ep.Address,
			Port:     ep.Port,
			Weight:   w,
			Enabled:  ep.Enabled,
			Region:   ep.LocalityRegion,
			Zone:     ep.LocalityZone,
			SubZone:  ep.LocalitySubZone,
			Metadata: md,
		})
	}
	return out
}

func buildRouteResource(rcName, vhName string, domains []string, order uint32, routeName string, r domain.Route) *aigwv1.RouteResource {
	var headers []*aigwv1.HeaderMatcher
	for _, h := range r.Match.Headers {
		headers = append(headers, &aigwv1.HeaderMatcher{
			Name:         h.Name,
			ExactMatch:   h.ExactMatch,
			PrefixMatch:  h.PrefixMatch,
			SuffixMatch:  h.SuffixMatch,
			RegexMatch:   h.RegexMatch,
			PresentMatch: h.PresentMatch,
		})
	}
	out := &aigwv1.RouteResource{
		Name:            routeName,
		RouteConfigName: rcName,
		VhostName:       vhName,
		Domains:         append([]string(nil), domains...),
		Order:           order,
		Match: &aigwv1.RouteMatch{
			Prefix:  r.Match.Prefix,
			Path:    r.Match.Path,
			Regex:   r.Match.Regex,
			Headers: headers,
		},
		Cluster:                r.Cluster,
		PrefixRewrite:          r.PrefixRewrite,
		HostRewrite:            r.HostRewrite,
		RequestHeadersToRemove: append([]string(nil), r.RequestHeadersRemove...),
		ResponseHeadersToRemove: append([]string(nil), r.ResponseHeadersRemove...),
	}
	if r.TimeoutMs > 0 {
		out.Timeout = durationpb.New(time.Duration(r.TimeoutMs) * time.Millisecond)
	}
	if len(r.RequestHeadersToAdd) > 0 {
		out.RequestHeadersToAdd = make(map[string]string, len(r.RequestHeadersToAdd))
		for k, v := range r.RequestHeadersToAdd {
			out.RequestHeadersToAdd[k] = v
		}
	}
	if len(r.ResponseHeadersToAdd) > 0 {
		out.ResponseHeadersToAdd = make(map[string]string, len(r.ResponseHeadersToAdd))
		for k, v := range r.ResponseHeadersToAdd {
			out.ResponseHeadersToAdd[k] = v
		}
	}
	if r.RetryPolicy != nil {
		rp := &aigwv1.RouteRetryPolicy{
			RetryOn:    r.RetryPolicy.RetryOn,
			NumRetries: r.RetryPolicy.NumRetries,
		}
		if r.RetryPolicy.PerTryTimeoutMs > 0 {
			rp.PerTryTimeout = durationpb.New(time.Duration(r.RetryPolicy.PerTryTimeoutMs) * time.Millisecond)
		}
		out.RetryPolicy = rp
	}
	if r.AI != nil {
		var modelRoutes []*aigwv1.ModelRoute
		for _, mr := range r.AI.ModelRoutes {
			modelRoutes = append(modelRoutes, &aigwv1.ModelRoute{
				Model:        mr.Model,
				ProviderPool: mr.ProviderPool,
			})
		}
		out.Ai = &aigwv1.AiRouteConfig{
			ProviderPool:    r.AI.ProviderPool,
			FallbackPolicy:  r.AI.FallbackPolicy,
			RateLimitPolicy: r.AI.RateLimitPolicy,
			QuotaPolicy:     r.AI.QuotaPolicy,
			ModelRoutes:     modelRoutes,
			UpstreamModel:   r.AI.UpstreamModel,
			AllowStreaming:  r.AI.AllowStreaming,
		}
	}
	return out
}

func buildListenerResource(l domain.Listener) *aigwv1.ListenerResource {
	addr := l.Address
	if addr == "" {
		addr = "0.0.0.0"
	}
	protoName := l.Protocol
	if protoName == "" {
		if l.TLSCertSecret != "" {
			protoName = "HTTPS"
		} else {
			protoName = "HTTP"
		}
	}
	serverNames := append([]string(nil), l.ServerNames...)
	sort.Strings(serverNames)
	out := &aigwv1.ListenerResource{
		Name:                     l.Name,
		Address:                  addr,
		Port:                     l.Port,
		Protocol:                 protoName,
		RouteConfigName:          l.RouteConfigName,
		ServerNames:              serverNames,
		TlsCertSecret:            l.TLSCertSecret,
		ClientCaSecret:           l.ClientCASecret,
		RequireClientCert:        l.RequireClientCert,
		EnableAiGateway:          l.EnableAIGateway,
		MaxConcurrentConnections: uint32(max(0, l.MaxConcurrentConnections)),
	}
	if l.RequestTimeoutMs > 0 {
		out.RequestTimeout = durationpb.New(time.Duration(l.RequestTimeoutMs) * time.Millisecond)
	}
	if l.IdleTimeoutMs > 0 {
		out.IdleTimeout = durationpb.New(time.Duration(l.IdleTimeoutMs) * time.Millisecond)
	}
	return out
}

func buildSecretResource(name string, kind domain.SecretKind, plain []byte) (*aigwv1.SecretResource, error) {
	switch kind {
	case domain.SecretKindGeneric:
		return &aigwv1.SecretResource{
			Name:          name,
			Kind:          aigwv1.SecretResource_KIND_GENERIC,
			GenericSecret: append([]byte(nil), plain...),
		}, nil
	case domain.SecretKindTLSCertificate:
		certPEM, keyPEM, err := crypto.DecodeTLSCertPayload(plain)
		if err != nil {
			return nil, err
		}
		return &aigwv1.SecretResource{
			Name:       name,
			Kind:       aigwv1.SecretResource_KIND_TLS_CERTIFICATE,
			TlsCertPem: certPEM,
			TlsKeyPem:  keyPEM,
		}, nil
	case domain.SecretKindValidationContext:
		return &aigwv1.SecretResource{
			Name:         name,
			Kind:         aigwv1.SecretResource_KIND_VALIDATION_CONTEXT,
			TrustedCaPem: append([]byte(nil), plain...),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported secret kind %q", kind)
	}
}
