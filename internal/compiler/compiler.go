// Package compiler translates domain.FullConfigBundle into per-node,
// least-privilege Envoy v3 + govoy.aigw.v1 xDS resource sets with deterministic
// per-TypeURL content-hash versions.
package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/xds"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
)

// TypedResourceSet is the compiled, pre-marshaled resource set for one TypeURL.
type TypedResourceSet struct {
	TypeURL   string
	Version   string
	Wildcard  bool
	Resources map[string]*anypb.Any // keyed by xDS resource name
}

// NodeSnapshot is the complete compiled xDS state for one data-plane node.
type NodeSnapshot struct {
	NodeID   string
	Revision int64
	Types    map[string]*TypedResourceSet
}

// Compiler builds NodeSnapshots from FullConfigBundle + MasterKeyRing.
type Compiler struct {
	keys *crypto.MasterKeyRing
}

// New creates a Compiler.
func New(keys *crypto.MasterKeyRing) *Compiler {
	return &Compiler{keys: keys}
}

// CompileForNode compiles a least-privilege NodeSnapshot for the given node
// using its matching NodeGrant (nil grant allows unrestricted access when
// node_grants are not configured).
func (c *Compiler) CompileForNode(nodeID string, grant *domain.NodeGrant, bundle *domain.FullConfigBundle) (*NodeSnapshot, error) {
	if bundle == nil {
		return nil, fmt.Errorf("compiler: nil config bundle")
	}

	allowedSecrets := make(map[string]struct{})
	if grant != nil {
		for _, s := range grant.ListenerSecrets {
			if s != "" {
				allowedSecrets[s] = struct{}{}
			}
		}
	}

	// 1. Filter Clusters by NodeGrant.AllowedClusters.
	clusterSet := make(map[string]domain.Cluster)
	cdsResources := make(map[string]*anypb.Any)
	edsResources := make(map[string]*anypb.Any)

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
		pbCluster, err := buildEnvoyCluster(cl)
		if err != nil {
			return nil, fmt.Errorf("compile cluster %q: %w", cl.Name, err)
		}
		anyMsg, err := marshalDeterministicAny(pbCluster)
		if err != nil {
			return nil, err
		}
		cdsResources[cl.Name] = anyMsg

		if cl.DiscoveryType == "EDS" {
			edsName := cl.EDSServiceName
			if edsName == "" {
				edsName = cl.Name
			}
			la := buildLoadAssignment(edsName, cl.Endpoints)
			laAny, err := marshalDeterministicAny(la)
			if err != nil {
				return nil, err
			}
			edsResources[edsName] = laAny
		}
	}

	// 2. Filter ProviderPools (keep targets whose cluster is permitted).
	poolResources := make(map[string]*anypb.Any)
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
		anyMsg, err := marshalDeterministicAny(pbPool)
		if err != nil {
			return nil, err
		}
		poolResources[p.Name] = anyMsg
	}

	// 3. FallbackPolicies.
	fbResources := make(map[string]*anypb.Any)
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
		anyMsg, err := marshalDeterministicAny(pbFB)
		if err != nil {
			return nil, err
		}
		fbResources[f.Name] = anyMsg
	}

	// 4. RateLimitPolicies & QuotaPolicies.
	rlResources := make(map[string]*anypb.Any)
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
		anyMsg, err := marshalDeterministicAny(pbRL)
		if err != nil {
			return nil, err
		}
		rlResources[r.Name] = anyMsg
	}

	quotaResources := make(map[string]*anypb.Any)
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
		anyMsg, err := marshalDeterministicAny(pbQ)
		if err != nil {
			return nil, err
		}
		quotaResources[q.Name] = anyMsg
	}

	// 5. TeamMembers & VirtualKeys (filtered by NodeGrant.AllowedTeams).
	tmResources := make(map[string]*anypb.Any)
	for _, m := range bundle.TeamMembers {
		if grant != nil && len(grant.AllowedTeams) > 0 && !slices.Contains(grant.AllowedTeams, m.TeamID) {
			continue
		}
		name := fmt.Sprintf("tm/%s/%s", m.TeamID, m.MemberID)
		pbTM := &aigwv1.TeamMemberConfig{
			Name:     name,
			TeamId:   m.TeamID,
			MemberId: m.MemberID,
			Role:     aigwv1.Role(aigwv1.Role_value[m.Role]),
			Status:   aigwv1.Status(aigwv1.Status_value[m.Status]),
		}
		anyMsg, err := marshalDeterministicAny(pbTM)
		if err != nil {
			return nil, err
		}
		tmResources[name] = anyMsg
	}

	now := time.Now().UTC()
	vkResources := make(map[string]*anypb.Any)
	for _, vk := range bundle.VirtualKeys {
		if grant != nil && len(grant.AllowedTeams) > 0 && !slices.Contains(grant.AllowedTeams, vk.TeamID) {
			continue
		}
		// Enforce VirtualKey expiration at compile time so expired keys are revoked.
		if vk.ExpiresAt != nil && now.After(*vk.ExpiresAt) {
			continue
		}
		if vk.VerifierSecretName != "" {
			allowedSecrets[vk.VerifierSecretName] = struct{}{}
		}
		name := "vk/" + vk.KeyID
		pbVK := &aigwv1.VirtualKeyConfig{
			Name:     name,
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
		anyMsg, err := marshalDeterministicAny(pbVK)
		if err != nil {
			return nil, err
		}
		vkResources[name] = anyMsg
	}

	// 6. RouteConfigurations (filtered by NodeGrant.RouteConfigNames when set).
	rdsResources := make(map[string]*anypb.Any)
	for _, rc := range bundle.RouteConfigs {
		if grant != nil && len(grant.RouteConfigNames) > 0 && !slices.Contains(grant.RouteConfigNames, rc.Name) {
			continue
		}
		pbRC, err := buildRouteConfiguration(rc)
		if err != nil {
			return nil, fmt.Errorf("compile route_config %q: %w", rc.Name, err)
		}
		anyMsg, err := marshalDeterministicAny(pbRC)
		if err != nil {
			return nil, err
		}
		rdsResources[rc.Name] = anyMsg
	}

	// 6b. LDS Listeners: filter by NodeGrant.RouteConfigNames when restricted and
	// authorize referenced TLS/CA secrets for SDS delivery.
	ldsResources := make(map[string]*anypb.Any)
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
		pbListener, err := buildEnvoyListener(l)
		if err != nil {
			return nil, fmt.Errorf("compile listener %q: %w", l.Name, err)
		}
		anyMsg, err := marshalDeterministicAny(pbListener)
		if err != nil {
			return nil, err
		}
		ldsResources[l.Name] = anyMsg
	}

	// 6c. RouteGroups: filter team-scoped groups by NodeGrant.AllowedTeams.
	rgResources := make(map[string]*anypb.Any)
	for _, rg := range bundle.RouteGroups {
		if rg.TeamID != "" && grant != nil && len(grant.AllowedTeams) > 0 && !slices.Contains(grant.AllowedTeams, rg.TeamID) {
			continue
		}
		resName := "rg/" + rg.ID
		if rg.TeamID != "" {
			resName = "rg/" + rg.TeamID + "/" + rg.ID
		}
		specBytes, err := json.Marshal(rg)
		if err != nil {
			return nil, fmt.Errorf("marshal route_group %q: %w", resName, err)
		}
		pbRG := &aigwv1.RouteGroupConfig{
			Name:     resName,
			Id:       rg.ID,
			TeamId:   rg.TeamID,
			SpecJson: string(specBytes),
			Version:  rg.Version,
		}
		anyMsg, err := marshalDeterministicAny(pbRG)
		if err != nil {
			return nil, err
		}
		rgResources[resName] = anyMsg
	}

	// 7. SDS Secrets: decrypt in-memory only for allowedSecrets referenced by this node.
	sdsResources := make(map[string]*anypb.Any)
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
		pbSecret, err := buildEnvoySecret(meta.Name, meta.Kind, plain)
		if err != nil {
			return nil, fmt.Errorf("compile secret %q: %w", meta.Name, err)
		}
		anyMsg, err := marshalDeterministicAny(pbSecret)
		if err != nil {
			return nil, err
		}
		sdsResources[meta.Name] = anyMsg
	}

	snap := &NodeSnapshot{
		NodeID:   nodeID,
		Revision: bundle.Revision,
		Types: map[string]*TypedResourceSet{
			string(xds.SecretType):          makeTypedSet(string(xds.SecretType), false, sdsResources),
			string(xds.ClusterType):         makeTypedSet(string(xds.ClusterType), true, cdsResources),
			string(xds.EndpointType):        makeTypedSet(string(xds.EndpointType), false, edsResources),
			string(xds.TeamMemberType):      makeTypedSet(string(xds.TeamMemberType), true, tmResources),
			string(xds.RateLimitPolicyType): makeTypedSet(string(xds.RateLimitPolicyType), true, rlResources),
			string(xds.QuotaPolicyType):     makeTypedSet(string(xds.QuotaPolicyType), true, quotaResources),
			string(xds.ProviderPoolType):    makeTypedSet(string(xds.ProviderPoolType), true, poolResources),
			string(xds.FallbackPolicyType):  makeTypedSet(string(xds.FallbackPolicyType), true, fbResources),
			string(xds.RouteGroupType):      makeTypedSet(string(xds.RouteGroupType), true, rgResources),
			string(xds.VirtualKeyType):      makeTypedSet(string(xds.VirtualKeyType), true, vkResources),
			string(xds.RouteType):           makeTypedSet(string(xds.RouteType), false, rdsResources),
			string(xds.ListenerType):        makeTypedSet(string(xds.ListenerType), true, ldsResources),
		},
	}
	return snap, nil
}

func makeTypedSet(typeURL string, wildcard bool, res map[string]*anypb.Any) *TypedResourceSet {
	names := make([]string, 0, len(res))
	for k := range res {
		names = append(names, k)
	}
	sort.Strings(names)
	h := sha256.New()
	h.Write([]byte(typeURL))
	for _, name := range names {
		h.Write([]byte{0})
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(res[name].GetValue())
	}
	sum := hex.EncodeToString(h.Sum(nil))[:12]
	return &TypedResourceSet{
		TypeURL:   typeURL,
		Version:   "v-" + sum,
		Wildcard:  wildcard,
		Resources: res,
	}
}

func marshalDeterministicAny(msg proto.Message) (*anypb.Any, error) {
	b, err := (proto.MarshalOptions{Deterministic: true}).Marshal(msg)
	if err != nil {
		return nil, err
	}
	return &anypb.Any{
		TypeUrl: "type.googleapis.com/" + string(msg.ProtoReflect().Descriptor().FullName()),
		Value:   b,
	}, nil
}

func buildEnvoyCluster(c domain.Cluster) (*clusterv3.Cluster, error) {
	var dt clusterv3.Cluster_DiscoveryType
	switch c.DiscoveryType {
	case "STRICT_DNS":
		dt = clusterv3.Cluster_STRICT_DNS
	case "EDS":
		dt = clusterv3.Cluster_EDS
	default:
		dt = clusterv3.Cluster_STATIC
	}

	var lb clusterv3.Cluster_LbPolicy
	switch c.LBPolicy {
	case "LEAST_REQUEST":
		lb = clusterv3.Cluster_LEAST_REQUEST
	case "RANDOM":
		lb = clusterv3.Cluster_RANDOM
	default:
		lb = clusterv3.Cluster_ROUND_ROBIN
	}

	out := &clusterv3.Cluster{
		Name:                 c.Name,
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: dt},
		LbPolicy:             lb,
		ConnectTimeout:       durationpb.New(time.Duration(c.ConnectTimeoutMs) * time.Millisecond),
	}
	if c.MaxConnections > 0 {
		out.CircuitBreakers = &clusterv3.CircuitBreakers{
			Thresholds: []*clusterv3.CircuitBreakers_Thresholds{{
				MaxConnections: wrapperspb.UInt32(uint32(c.MaxConnections)),
			}},
		}
	}
	if c.MaxRequestsPerConn > 0 {
		out.MaxRequestsPerConnection = wrapperspb.UInt32(uint32(c.MaxRequestsPerConn))
	}

	if dt == clusterv3.Cluster_EDS {
		svc := c.EDSServiceName
		if svc == "" {
			svc = c.Name
		}
		out.EdsClusterConfig = &clusterv3.Cluster_EdsClusterConfig{
			EdsConfig:   &corev3.ConfigSource{ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}}},
			ServiceName: svc,
		}
	} else {
		out.LoadAssignment = buildLoadAssignment(c.Name, c.Endpoints)
	}

	if c.TLSEnabled {
		utc := &tlsv3.UpstreamTlsContext{
			Sni: c.TLSSNI,
		}
		common := &tlsv3.CommonTlsContext{}
		hasCommon := false
		if c.TLSClientCertSecret != "" {
			common.TlsCertificateSdsSecretConfigs = []*tlsv3.SdsSecretConfig{{
				Name:      c.TLSClientCertSecret,
				SdsConfig: &corev3.ConfigSource{ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}}},
			}}
			hasCommon = true
		}
		if c.TLSValidationSecret != "" {
			common.ValidationContextType = &tlsv3.CommonTlsContext_ValidationContextSdsSecretConfig{
				ValidationContextSdsSecretConfig: &tlsv3.SdsSecretConfig{
					Name:      c.TLSValidationSecret,
					SdsConfig: &corev3.ConfigSource{ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}}},
				},
			}
			hasCommon = true
		}
		if hasCommon {
			utc.CommonTlsContext = common
		}
		tsAny, err := marshalDeterministicAny(utc)
		if err != nil {
			return nil, err
		}
		out.TransportSocket = &corev3.TransportSocket{
			Name:       "envoy.transport_sockets.tls",
			ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: tsAny},
		}
	}

	if c.AIProvider != "" {
		st, err := structpb.NewStruct(map[string]any{
			"provider":           c.AIProvider,
			"base_url":           c.AIBaseURL,
			"api_style":          c.AIAPIStyle,
			"supports_streaming": c.AISupportsStreaming,
		})
		if err != nil {
			return nil, err
		}
		out.Metadata = &corev3.Metadata{
			FilterMetadata: map[string]*structpb.Struct{
				"go_voy.aigw": st,
			},
		}
	}
	return out, nil
}

func buildLoadAssignment(clusterName string, eps []domain.Endpoint) *endpointv3.ClusterLoadAssignment {
	type locKey struct {
		region, zone, subZone string
	}
	groups := make(map[locKey][]*endpointv3.LbEndpoint)
	var order []locKey
	for _, ep := range eps {
		if !ep.Enabled {
			continue
		}
		w := ep.Weight
		if w == 0 {
			w = 1
		}
		k := locKey{region: ep.LocalityRegion, zone: ep.LocalityZone, subZone: ep.LocalitySubZone}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], &endpointv3.LbEndpoint{
			HostIdentifier: &endpointv3.LbEndpoint_Endpoint{
				Endpoint: &endpointv3.Endpoint{
					Address: &corev3.Address{
						Address: &corev3.Address_SocketAddress{
							SocketAddress: &corev3.SocketAddress{
								Address: ep.Address,
								PortSpecifier: &corev3.SocketAddress_PortValue{
									PortValue: ep.Port,
								},
							},
						},
					},
				},
			},
			LoadBalancingWeight: wrapperspb.UInt32(w),
		})
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].region != order[j].region {
			return order[i].region < order[j].region
		}
		if order[i].zone != order[j].zone {
			return order[i].zone < order[j].zone
		}
		return order[i].subZone < order[j].subZone
	})
	localities := make([]*endpointv3.LocalityLbEndpoints, 0, len(order))
	for _, k := range order {
		lle := &endpointv3.LocalityLbEndpoints{LbEndpoints: groups[k]}
		if k.region != "" || k.zone != "" || k.subZone != "" {
			lle.Locality = &corev3.Locality{
				Region:  k.region,
				Zone:    k.zone,
				SubZone: k.subZone,
			}
		}
		localities = append(localities, lle)
	}
	return &endpointv3.ClusterLoadAssignment{
		ClusterName: clusterName,
		Endpoints:   localities,
	}
}

func buildRouteConfiguration(rc domain.RouteConfig) (*routev3.RouteConfiguration, error) {
	vhs := make([]*routev3.VirtualHost, 0, len(rc.VirtualHosts))
	for _, vh := range rc.VirtualHosts {
		routes := make([]*routev3.Route, 0, len(vh.Routes))
		for _, r := range vh.Routes {
			match := &routev3.RouteMatch{}
			switch {
			case r.Match.Path != "":
				match.PathSpecifier = &routev3.RouteMatch_Path{Path: r.Match.Path}
			case r.Match.Regex != "":
				match.PathSpecifier = &routev3.RouteMatch_SafeRegex{SafeRegex: &matcherv3.RegexMatcher{Regex: r.Match.Regex}}
			default:
				match.PathSpecifier = &routev3.RouteMatch_Prefix{Prefix: r.Match.Prefix}
			}
			for _, hm := range r.Match.Headers {
				match.Headers = append(match.Headers, buildHeaderMatcher(hm))
			}

			ra := &routev3.RouteAction{
				PrefixRewrite: r.PrefixRewrite,
			}
			if r.Cluster != "" {
				ra.ClusterSpecifier = &routev3.RouteAction_Cluster{Cluster: r.Cluster}
			}
			if r.TimeoutMs > 0 {
				ra.Timeout = durationpb.New(time.Duration(r.TimeoutMs) * time.Millisecond)
			}
			if r.HostRewrite != "" {
				ra.HostRewriteSpecifier = &routev3.RouteAction_HostRewriteLiteral{HostRewriteLiteral: r.HostRewrite}
			}
			if r.RetryPolicy != nil {
				ra.RetryPolicy = &routev3.RetryPolicy{
					RetryOn:       r.RetryPolicy.RetryOn,
					NumRetries:    wrapperspb.UInt32(r.RetryPolicy.NumRetries),
					PerTryTimeout: durationpb.New(time.Duration(r.RetryPolicy.PerTryTimeoutMs) * time.Millisecond),
				}
			}

			pbRoute := &routev3.Route{
				Name:   r.Name,
				Match:  match,
				Action: &routev3.Route_Route{Route: ra},
			}
			if len(r.RequestHeadersToAdd) > 0 {
				keys := make([]string, 0, len(r.RequestHeadersToAdd))
				for k := range r.RequestHeadersToAdd {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					pbRoute.RequestHeadersToAdd = append(pbRoute.RequestHeadersToAdd, &corev3.HeaderValueOption{
						Header: &corev3.HeaderValue{Key: k, Value: r.RequestHeadersToAdd[k]},
					})
				}
			}
			pbRoute.RequestHeadersToRemove = append([]string(nil), r.RequestHeadersRemove...)
			if len(r.ResponseHeadersToAdd) > 0 {
				keys := make([]string, 0, len(r.ResponseHeadersToAdd))
				for k := range r.ResponseHeadersToAdd {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					pbRoute.ResponseHeadersToAdd = append(pbRoute.ResponseHeadersToAdd, &corev3.HeaderValueOption{
						Header: &corev3.HeaderValue{Key: k, Value: r.ResponseHeadersToAdd[k]},
					})
				}
			}
			pbRoute.ResponseHeadersToRemove = append([]string(nil), r.ResponseHeadersRemove...)

			if r.AI != nil {
				mrs := make([]*aigwv1.ModelRoute, 0, len(r.AI.ModelRoutes))
				for _, mr := range r.AI.ModelRoutes {
					mrs = append(mrs, &aigwv1.ModelRoute{
						Model:        mr.Model,
						ProviderPool: mr.ProviderPool,
					})
				}
				aiAny, err := marshalDeterministicAny(&aigwv1.AiRouteConfig{
					ProviderPool:    r.AI.ProviderPool,
					FallbackPolicy:  r.AI.FallbackPolicy,
					RateLimitPolicy: r.AI.RateLimitPolicy,
					QuotaPolicy:     r.AI.QuotaPolicy,
					ModelRoutes:     mrs,
					UpstreamModel:   r.AI.UpstreamModel,
					AllowStreaming:  r.AI.AllowStreaming,
				})
				if err != nil {
					return nil, err
				}
				pbRoute.TypedPerFilterConfig = map[string]*anypb.Any{
					"go_voy.filters.http.aigw": aiAny,
				}
			}
			routes = append(routes, pbRoute)
		}
		vhs = append(vhs, &routev3.VirtualHost{
			Name:    vh.Name,
			Domains: append([]string(nil), vh.Domains...),
			Routes:  routes,
		})
	}
	return &routev3.RouteConfiguration{
		Name:         rc.Name,
		VirtualHosts: vhs,
	}, nil
}

func buildHeaderMatcher(hm domain.HeaderMatcher) *routev3.HeaderMatcher {
	out := &routev3.HeaderMatcher{Name: hm.Name}
	switch {
	case hm.ExactMatch != "":
		out.HeaderMatchSpecifier = &routev3.HeaderMatcher_ExactMatch{ExactMatch: hm.ExactMatch}
	case hm.PrefixMatch != "":
		out.HeaderMatchSpecifier = &routev3.HeaderMatcher_PrefixMatch{PrefixMatch: hm.PrefixMatch}
	case hm.SuffixMatch != "":
		out.HeaderMatchSpecifier = &routev3.HeaderMatcher_SuffixMatch{SuffixMatch: hm.SuffixMatch}
	case hm.RegexMatch != "":
		out.HeaderMatchSpecifier = &routev3.HeaderMatcher_SafeRegexMatch{SafeRegexMatch: &matcherv3.RegexMatcher{Regex: hm.RegexMatch}}
	case hm.PresentMatch != nil:
		out.HeaderMatchSpecifier = &routev3.HeaderMatcher_PresentMatch{PresentMatch: *hm.PresentMatch}
	}
	return out
}

func buildEnvoySecret(name string, kind domain.SecretKind, plain []byte) (*tlsv3.Secret, error) {
	switch kind {
	case domain.SecretKindGeneric:
		return &tlsv3.Secret{
			Name: name,
			Type: &tlsv3.Secret_GenericSecret{
				GenericSecret: &tlsv3.GenericSecret{
					Secret: &corev3.DataSource{
						Specifier: &corev3.DataSource_InlineBytes{InlineBytes: plain},
					},
				},
			},
		}, nil
	case domain.SecretKindTLSCertificate:
		certPEM, keyPEM, err := crypto.DecodeTLSCertPayload(plain)
		if err != nil {
			return nil, err
		}
		return &tlsv3.Secret{
			Name: name,
			Type: &tlsv3.Secret_TlsCertificate{
				TlsCertificate: &tlsv3.TlsCertificate{
					CertificateChain: &corev3.DataSource{
						Specifier: &corev3.DataSource_InlineBytes{InlineBytes: certPEM},
					},
					PrivateKey: &corev3.DataSource{
						Specifier: &corev3.DataSource_InlineBytes{InlineBytes: keyPEM},
					},
				},
			},
		}, nil
	case domain.SecretKindValidationContext:
		return &tlsv3.Secret{
			Name: name,
			Type: &tlsv3.Secret_ValidationContext{
				ValidationContext: &tlsv3.CertificateValidationContext{
					TrustedCa: &corev3.DataSource{
						Specifier: &corev3.DataSource_InlineBytes{InlineBytes: plain},
					},
				},
			},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported secret kind %q", kind)
	}
}

func buildEnvoyListener(l domain.Listener) (*listenerv3.Listener, error) {
	addr := l.Address
	if addr == "" {
		addr = "0.0.0.0"
	}
	enableAI := true
	if l.EnableAIGateway != nil {
		enableAI = *l.EnableAIGateway
	}
	var httpFilters []*hcmv3.HttpFilter
	if enableAI {
		httpFilters = append(httpFilters, &hcmv3.HttpFilter{Name: "go_voy.filters.http.aigw"})
	}
	httpFilters = append(httpFilters, &hcmv3.HttpFilter{Name: "envoy.filters.http.router"})

	hcm := &hcmv3.HttpConnectionManager{
		StatPrefix: l.Name,
		ServerName: "go-voy",
		RouteSpecifier: &hcmv3.HttpConnectionManager_Rds{
			Rds: &hcmv3.Rds{
				RouteConfigName: l.RouteConfigName,
				ConfigSource: &corev3.ConfigSource{
					ConfigSourceSpecifier: &corev3.ConfigSource_Ads{
						Ads: &corev3.AggregatedConfigSource{},
					},
				},
			},
		},
		HttpFilters: httpFilters,
	}
	if l.RequestTimeoutMs > 0 {
		hcm.RequestTimeout = durationpb.New(time.Duration(l.RequestTimeoutMs) * time.Millisecond)
	}
	if l.IdleTimeoutMs > 0 {
		hcm.CommonHttpProtocolOptions = &corev3.HttpProtocolOptions{
			IdleTimeout: durationpb.New(time.Duration(l.IdleTimeoutMs) * time.Millisecond),
		}
	}
	hcmAny, err := marshalDeterministicAny(hcm)
	if err != nil {
		return nil, err
	}

	chain := &listenerv3.FilterChain{
		Name: "default",
		Filters: []*listenerv3.Filter{{
			Name:       "envoy.filters.network.http_connection_manager",
			ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: hcmAny},
		}},
	}
	if len(l.ServerNames) > 0 {
		serverNames := append([]string(nil), l.ServerNames...)
		sort.Strings(serverNames)
		chain.FilterChainMatch = &listenerv3.FilterChainMatch{
			ServerNames: serverNames,
		}
	}
	if l.TLSCertSecret != "" || l.ClientCASecret != "" {
		commonTLS := &tlsv3.CommonTlsContext{
			AlpnProtocols: []string{"h2", "http/1.1"},
		}
		if l.TLSCertSecret != "" {
			commonTLS.TlsCertificateSdsSecretConfigs = []*tlsv3.SdsSecretConfig{{
				Name: l.TLSCertSecret,
				SdsConfig: &corev3.ConfigSource{
					ConfigSourceSpecifier: &corev3.ConfigSource_Ads{
						Ads: &corev3.AggregatedConfigSource{},
					},
				},
			}}
		}
		if l.ClientCASecret != "" {
			commonTLS.ValidationContextType = &tlsv3.CommonTlsContext_ValidationContextSdsSecretConfig{
				ValidationContextSdsSecretConfig: &tlsv3.SdsSecretConfig{
					Name: l.ClientCASecret,
					SdsConfig: &corev3.ConfigSource{
						ConfigSourceSpecifier: &corev3.ConfigSource_Ads{
							Ads: &corev3.AggregatedConfigSource{},
						},
					},
				},
			}
		}
		dtc := &tlsv3.DownstreamTlsContext{
			CommonTlsContext:         commonTLS,
			RequireClientCertificate: wrapperspb.Bool(l.RequireClientCert),
		}
		dtcAny, err := marshalDeterministicAny(dtc)
		if err != nil {
			return nil, err
		}
		chain.TransportSocket = &corev3.TransportSocket{
			Name:       "envoy.transport_sockets.tls",
			ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: dtcAny},
		}
	}

	return &listenerv3.Listener{
		Name: l.Name,
		Address: &corev3.Address{
			Address: &corev3.Address_SocketAddress{
				SocketAddress: &corev3.SocketAddress{
					Address:       addr,
					PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: l.Port},
				},
			},
		},
		FilterChains: []*listenerv3.FilterChain{chain},
	}, nil
}
