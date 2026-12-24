// Package validator performs pre-flight syntax, proto-contract, SSRF,
// cross-resource referential integrity, and delete-protection checks before
// mutations are persisted.
package validator

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/aigw"
	"google.golang.org/protobuf/types/known/durationpb"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
)

var resSegPattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)

// Policy configures validator security bounds.
type Policy struct {
	BaseURL             aigw.BaseURLPolicy
	MaxFallbackAttempts int
}

// Validator validates mutations against proto contracts and store state.
type Validator struct {
	store  store.ConfigStore
	policy Policy
}

// New creates a Validator.
func New(st store.ConfigStore, policy Policy) *Validator {
	if policy.MaxFallbackAttempts <= 0 {
		policy.MaxFallbackAttempts = 5
	}
	return &Validator{store: st, policy: policy}
}

// BaseURLPolicy returns the configured upstream URL allowlist and SSRF policy.
func (v *Validator) BaseURLPolicy() aigw.BaseURLPolicy {
	if v == nil {
		return aigw.BaseURLPolicy{}
	}
	return v.policy.BaseURL
}

func (v *Validator) ValidateTeam(t domain.Team) error {
	if !resSegPattern.MatchString(t.TeamID) {
		return fmt.Errorf("invalid team_id %q", t.TeamID)
	}
	if strings.TrimSpace(t.DisplayName) == "" {
		return errors.New("display_name is required")
	}
	if t.Status != "ACTIVE" && t.Status != "DISABLED" {
		return fmt.Errorf("invalid team status %q (must be ACTIVE or DISABLED)", t.Status)
	}
	return nil
}

func (v *Validator) ValidateTeamMember(ctx context.Context, m domain.TeamMember) error {
	pb := &aigwv1.TeamMemberConfig{
		Name:     fmt.Sprintf("tm/%s/%s", m.TeamID, m.MemberID),
		TeamId:   m.TeamID,
		MemberId: m.MemberID,
		Role:     parseRole(m.Role),
		Status:   parseStatus(m.Status),
	}
	if err := aigwv1.ValidateTeamMemberConfig(pb); err != nil {
		return err
	}
	if _, err := v.store.GetTeam(ctx, m.TeamID); err != nil {
		return fmt.Errorf("team %q not found: %w", m.TeamID, err)
	}
	return nil
}

func (v *Validator) ValidateVirtualKey(ctx context.Context, vk domain.VirtualKey) error {
	pb := &aigwv1.VirtualKeyConfig{
		Name:     "vk/" + vk.KeyID,
		KeyId:    vk.KeyID,
		TeamId:   vk.TeamID,
		MemberId: vk.MemberID,
		Status:   parseStatus(vk.Status),
		Verifier: &aigwv1.VirtualKeyVerifier{
			Algorithm:  aigwv1.VirtualKeyVerifier_ALGORITHM_HMAC_SHA256,
			Version:    vk.VerifierVersion,
			SecretName: vk.VerifierSecretName,
			Digest:     vk.VerifierDigest,
		},
		AllowedModels:   vk.AllowedModels,
		AllowedRoutes:   vk.AllowedRoutes,
		RateLimitPolicy: vk.RateLimitPolicy,
		QuotaPolicy:     vk.QuotaPolicy,
	}
	if err := aigwv1.ValidateVirtualKeyConfig(pb); err != nil {
		return err
	}
	members, err := v.store.ListTeamMembers(ctx, vk.TeamID)
	if err != nil {
		return err
	}
	foundMember := false
	for _, m := range members {
		if m.MemberID == vk.MemberID {
			foundMember = true
			break
		}
	}
	if !foundMember {
		return fmt.Errorf("team_member %s/%s does not exist", vk.TeamID, vk.MemberID)
	}
	sec, err := v.store.GetSecret(ctx, vk.VerifierSecretName)
	if err != nil {
		return fmt.Errorf("verifier_secret_name %q not found: %w", vk.VerifierSecretName, err)
	}
	if sec.Kind != domain.SecretKindGeneric {
		return fmt.Errorf("verifier_secret_name %q must have kind GENERIC", vk.VerifierSecretName)
	}
	if vk.RateLimitPolicy != "" {
		if _, err := v.store.GetRateLimitPolicy(ctx, vk.RateLimitPolicy); err != nil {
			return fmt.Errorf("rate_limit_policy %q not found: %w", vk.RateLimitPolicy, err)
		}
	}
	if vk.QuotaPolicy != "" {
		if _, err := v.store.GetQuotaPolicy(ctx, vk.QuotaPolicy); err != nil {
			return fmt.Errorf("quota_policy %q not found: %w", vk.QuotaPolicy, err)
		}
	}
	return nil
}

func (v *Validator) ValidateCluster(ctx context.Context, c domain.Cluster) error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("cluster name is required")
	}
	switch c.DiscoveryType {
	case "STATIC", "STRICT_DNS", "EDS":
	default:
		return fmt.Errorf("unsupported discovery_type %q", c.DiscoveryType)
	}
	switch c.LBPolicy {
	case "ROUND_ROBIN", "LEAST_REQUEST", "RANDOM":
	default:
		return fmt.Errorf("unsupported lb_policy %q", c.LBPolicy)
	}
	if c.DiscoveryType != "EDS" {
		hasEnabled := false
		for _, ep := range c.Endpoints {
			if ep.Address == "" || ep.Port == 0 || ep.Port > 65535 {
				return fmt.Errorf("cluster %q: invalid endpoint %s:%d", c.Name, ep.Address, ep.Port)
			}
			if err := aigw.ValidateEndpointHost(ep.Address, v.policy.BaseURL.BlockPrivateIPs); err != nil {
				return fmt.Errorf("cluster %q: %w", c.Name, err)
			}
			if ep.Enabled {
				hasEnabled = true
			}
		}
		if !hasEnabled {
			return fmt.Errorf("cluster %q: non-EDS cluster requires at least one enabled endpoint", c.Name)
		}
	} else {
		for _, ep := range c.Endpoints {
			if ep.Address == "" || ep.Port == 0 || ep.Port > 65535 {
				return fmt.Errorf("cluster %q: invalid endpoint %s:%d", c.Name, ep.Address, ep.Port)
			}
			if err := aigw.ValidateEndpointHost(ep.Address, v.policy.BaseURL.BlockPrivateIPs); err != nil {
				return fmt.Errorf("cluster %q: %w", c.Name, err)
			}
		}
	}
	if c.TLSClientCertSecret != "" {
		sec, err := v.store.GetSecret(ctx, c.TLSClientCertSecret)
		if err != nil {
			return fmt.Errorf("tls_client_cert_secret %q not found: %w", c.TLSClientCertSecret, err)
		}
		if sec.Kind != domain.SecretKindTLSCertificate {
			return fmt.Errorf("tls_client_cert_secret %q must have kind TLS_CERTIFICATE", c.TLSClientCertSecret)
		}
	}
	if c.TLSValidationSecret != "" {
		sec, err := v.store.GetSecret(ctx, c.TLSValidationSecret)
		if err != nil {
			return fmt.Errorf("tls_validation_secret %q not found: %w", c.TLSValidationSecret, err)
		}
		if sec.Kind != domain.SecretKindValidationContext {
			return fmt.Errorf("tls_validation_secret %q must have kind VALIDATION_CONTEXT", c.TLSValidationSecret)
		}
	}
	if c.AIProvider != "" || c.AIBaseURL != "" || c.AIAPIStyle != "" {
		pb := &aigwv1.ProviderClusterConfig{
			Provider:          c.AIProvider,
			BaseUrl:           c.AIBaseURL,
			ApiStyle:          parseAPIStyle(c.AIAPIStyle),
			SupportsStreaming: c.AISupportsStreaming,
		}
		if err := aigwv1.ValidateProviderClusterConfig(pb); err != nil {
			return err
		}
		if err := v.policy.BaseURL.Validate(c.AIBaseURL); err != nil {
			return err
		}
	}
	return nil
}

func (v *Validator) ValidateProviderPool(ctx context.Context, p domain.ProviderPool) error {
	targets := make([]*aigwv1.ProviderTarget, 0, len(p.Targets))
	for _, t := range p.Targets {
		models := make([]*aigwv1.ModelMapping, 0, len(t.Models))
		for _, mm := range t.Models {
			models = append(models, &aigwv1.ModelMapping{
				RequestedModel: mm.RequestedModel,
				UpstreamModel:  mm.UpstreamModel,
			})
		}
		targets = append(targets, &aigwv1.ProviderTarget{
			Name:             t.Name,
			Cluster:          t.Cluster,
			CredentialSecret: t.CredentialSecret,
			Weight:           t.Weight,
			Models:           models,
			Enabled:          t.Enabled,
		})
	}
	var cd *aigwv1.Cooldown
	if p.Cooldown != nil {
		cd = &aigwv1.Cooldown{
			Duration:    durationpb.New(time.Duration(p.Cooldown.DurationMs) * time.Millisecond),
			StatusCodes: p.Cooldown.StatusCodes,
			Scope:       parseCooldownScope(p.Cooldown.Scope),
		}
	}
	pb := &aigwv1.ProviderPool{
		Name:      p.Name,
		Targets:   targets,
		Selection: parseTargetSelection(p.Selection),
		Cooldown:  cd,
	}
	if err := aigwv1.ValidateProviderPool(pb); err != nil {
		return err
	}
	var poolOwnerTeam string
	for _, t := range p.Targets {
		if _, err := v.store.GetCluster(ctx, t.Cluster); err != nil {
			return fmt.Errorf("target %q: cluster %q not found: %w", t.Name, t.Cluster, err)
		}
		sec, err := v.store.GetSecret(ctx, t.CredentialSecret)
		if err != nil {
			return fmt.Errorf("target %q: credential_secret %q not found: %w", t.Name, t.CredentialSecret, err)
		}
		if sec.Kind != domain.SecretKindGeneric {
			return fmt.Errorf("target %q: credential_secret %q must have kind GENERIC", t.Name, t.CredentialSecret)
		}
		if sec.OwnerTeamID != "" {
			if poolOwnerTeam == "" {
				poolOwnerTeam = sec.OwnerTeamID
			} else if poolOwnerTeam != sec.OwnerTeamID {
				return fmt.Errorf("target %q: cannot mix secrets from different teams (%q vs %q)", t.Name, poolOwnerTeam, sec.OwnerTeamID)
			}
		}
	}
	return nil
}

func (v *Validator) ValidateFallbackPolicy(ctx context.Context, f domain.FallbackPolicy) error {
	if int(f.MaxAttempts) > v.policy.MaxFallbackAttempts {
		return fmt.Errorf("max_attempts %d exceeds platform security limit %d", f.MaxAttempts, v.policy.MaxFallbackAttempts)
	}
	triggers := make([]aigwv1.FallbackTrigger, 0, len(f.Triggers))
	for _, tr := range f.Triggers {
		triggers = append(triggers, parseFallbackTrigger(tr))
	}
	pb := &aigwv1.FallbackPolicy{
		Name:                    f.Name,
		Triggers:                triggers,
		TargetRefs:              f.TargetRefs,
		MaxAttempts:             f.MaxAttempts,
		RespectRetryAfter:       f.RespectRetryAfter,
		AllowRetryNonIdempotent: f.AllowRetryNonIdempotent,
		RetriableStatusCodes:    f.RetriableStatusCodes,
	}
	if f.TotalTimeoutMs != nil {
		pb.TotalTimeout = durationpb.New(time.Duration(*f.TotalTimeoutMs) * time.Millisecond)
	}
	if f.PerTryTimeoutMs != nil {
		pb.PerTryTimeout = durationpb.New(time.Duration(*f.PerTryTimeoutMs) * time.Millisecond)
	}
	if f.MaxRetryAfterMs != nil {
		pb.MaxRetryAfter = durationpb.New(time.Duration(*f.MaxRetryAfterMs) * time.Millisecond)
	}
	if err := aigwv1.ValidateFallbackPolicy(pb); err != nil {
		return err
	}
	seenRefs := make(map[string]struct{}, len(f.TargetRefs))
	for _, ref := range f.TargetRefs {
		if _, dup := seenRefs[ref]; dup {
			return fmt.Errorf("duplicate target_ref %q in fallback_policy %q", ref, f.Name)
		}
		seenRefs[ref] = struct{}{}
		poolName, targetName := parseTargetRef(ref)
		pool, err := v.store.GetProviderPool(ctx, poolName)
		if err != nil {
			return fmt.Errorf("target_ref %q: pool %q not found: %w", ref, poolName, err)
		}
		if targetName != "" {
			found := false
			for _, t := range pool.Targets {
				if t.Name == targetName {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("target_ref %q: target %q not found in pool %q", ref, targetName, poolName)
			}
		}
	}
	return nil
}

func (v *Validator) ValidateRateLimitPolicy(r domain.RateLimitPolicy) error {
	pb := &aigwv1.RateLimitPolicy{
		Name:        r.Name,
		Scope:       parseRLScope(r.Scope),
		Qpm:         r.QPM,
		Tpm:         r.TPM,
		Concurrency: r.Concurrency,
		FailureMode: parseFailureMode(r.FailureMode),
		Estimation:  parseEstimation(r.Estimation),
		Backend:     parseRLBackend(r.Backend),
	}
	if r.OperationTimeoutMs != nil {
		pb.OperationTimeout = durationpb.New(time.Duration(*r.OperationTimeoutMs) * time.Millisecond)
	}
	return aigwv1.ValidateRateLimitPolicy(pb)
}

func (v *Validator) ValidateQuotaPolicy(q domain.QuotaPolicy) error {
	pb := &aigwv1.QuotaPolicy{
		Name:           q.Name,
		Period:         parseQuotaPeriod(q.Period),
		Timezone:       q.Timezone,
		Unit:           parseQuotaUnit(q.Unit),
		Currency:       q.Currency,
		HardLimit:      q.HardLimit,
		SoftLimit:      q.SoftLimit,
		MaxReservation: q.MaxReservation,
		FailureMode:    parseFailureMode(q.FailureMode),
	}
	return aigwv1.ValidateQuotaPolicy(pb)
}

func (v *Validator) ValidateRouteConfig(ctx context.Context, rc domain.RouteConfig) error {
	if strings.TrimSpace(rc.Name) == "" {
		return errors.New("route_config name is required")
	}
	for i, vh := range rc.VirtualHosts {
		if len(vh.Domains) == 0 {
			return fmt.Errorf("virtual_hosts[%d]: domains is required", i)
		}
		for j, r := range vh.Routes {
			if r.Match.Prefix == "" && r.Match.Path == "" && r.Match.Regex == "" {
				return fmt.Errorf("virtual_hosts[%d].routes[%d]: match prefix, path, or regex is required", i, j)
			}
			if r.AI == nil {
				if r.Cluster == "" {
					return fmt.Errorf("virtual_hosts[%d].routes[%d]: cluster is required when ai config is absent", i, j)
				}
				if _, err := v.store.GetCluster(ctx, r.Cluster); err != nil {
					return fmt.Errorf("virtual_hosts[%d].routes[%d]: cluster %q not found", i, j, r.Cluster)
				}
				continue
			}
			mrs := make([]*aigwv1.ModelRoute, 0, len(r.AI.ModelRoutes))
			for _, mr := range r.AI.ModelRoutes {
				mrs = append(mrs, &aigwv1.ModelRoute{Model: mr.Model, ProviderPool: mr.ProviderPool})
			}
			pb := &aigwv1.AiRouteConfig{
				ProviderPool:    r.AI.ProviderPool,
				FallbackPolicy:  r.AI.FallbackPolicy,
				RateLimitPolicy: r.AI.RateLimitPolicy,
				QuotaPolicy:     r.AI.QuotaPolicy,
				ModelRoutes:     mrs,
				UpstreamModel:   r.AI.UpstreamModel,
				AllowStreaming:  r.AI.AllowStreaming,
			}
			if err := aigwv1.ValidateAiRouteConfig(pb); err != nil {
				return fmt.Errorf("virtual_hosts[%d].routes[%d]: %w", i, j, err)
			}
			if r.AI.ProviderPool != "" {
				if _, err := v.store.GetProviderPool(ctx, r.AI.ProviderPool); err != nil {
					return fmt.Errorf("route %q: provider_pool %q not found", r.Name, r.AI.ProviderPool)
				}
			}
			for _, mr := range r.AI.ModelRoutes {
				if mr.ProviderPool != "" {
					if _, err := v.store.GetProviderPool(ctx, mr.ProviderPool); err != nil {
						return fmt.Errorf("route %q model %q: provider_pool %q not found", r.Name, mr.Model, mr.ProviderPool)
					}
				}
			}
			if r.AI.FallbackPolicy != "" {
				if _, err := v.store.GetFallbackPolicy(ctx, r.AI.FallbackPolicy); err != nil {
					return fmt.Errorf("route %q: fallback_policy %q not found", r.Name, r.AI.FallbackPolicy)
				}
			}
			if r.AI.RateLimitPolicy != "" {
				if _, err := v.store.GetRateLimitPolicy(ctx, r.AI.RateLimitPolicy); err != nil {
					return fmt.Errorf("route %q: rate_limit_policy %q not found", r.Name, r.AI.RateLimitPolicy)
				}
			}
			if r.AI.QuotaPolicy != "" {
				if _, err := v.store.GetQuotaPolicy(ctx, r.AI.QuotaPolicy); err != nil {
					return fmt.Errorf("route %q: quota_policy %q not found", r.Name, r.AI.QuotaPolicy)
				}
			}
		}
	}
	return nil
}

// ValidateListener enforces listener naming, port bounds, protocol, TLS secret
// references, and port collision safety before committing to storage.
func (v *Validator) ValidateListener(ctx context.Context, l domain.Listener) error {
	if strings.TrimSpace(l.Name) == "" {
		return errors.New("listener: name is required")
	}
	if l.Port == 0 || l.Port > 65535 {
		return fmt.Errorf("listener %q: port %d must be in 1..65535", l.Name, l.Port)
	}
	proto := strings.ToUpper(strings.TrimSpace(l.Protocol))
	if proto == "" {
		proto = "HTTP"
	}
	if proto != "HTTP" && proto != "HTTPS" {
		return fmt.Errorf("listener %q: unsupported protocol %q (supported: HTTP, HTTPS)", l.Name, l.Protocol)
	}
	if strings.TrimSpace(l.RouteConfigName) == "" {
		return fmt.Errorf("listener %q: route_config_name is required", l.Name)
	}
	if proto == "HTTPS" && strings.TrimSpace(l.TLSCertSecret) == "" {
		return fmt.Errorf("listener %q: tls_cert_secret is required for HTTPS", l.Name)
	}
	if v.store != nil {
		if l.TLSCertSecret != "" {
			sec, err := v.store.GetSecret(ctx, l.TLSCertSecret)
			if err != nil {
				return fmt.Errorf("listener %q: tls_cert_secret %q not found", l.Name, l.TLSCertSecret)
			}
			if sec.Kind != domain.SecretKindTLSCertificate {
				return fmt.Errorf("listener %q: tls_cert_secret %q must have kind TLS_CERTIFICATE", l.Name, l.TLSCertSecret)
			}
		}
		if l.ClientCASecret != "" {
			sec, err := v.store.GetSecret(ctx, l.ClientCASecret)
			if err != nil {
				return fmt.Errorf("listener %q: client_ca_secret %q not found", l.Name, l.ClientCASecret)
			}
			if sec.Kind != domain.SecretKindValidationContext {
				return fmt.Errorf("listener %q: client_ca_secret %q must have kind VALIDATION_CONTEXT", l.Name, l.ClientCASecret)
			}
		}
		existing, err := v.store.ListListeners(ctx)
		if err == nil {
			addr := l.Address
			if addr == "" {
				addr = "0.0.0.0"
			}
			for _, other := range existing {
				if other.Name == l.Name {
					continue
				}
				otherAddr := other.Address
				if otherAddr == "" {
					otherAddr = "0.0.0.0"
				}
				if otherAddr == addr && other.Port == l.Port {
					return fmt.Errorf("listener %q: address %s:%d conflicts with existing listener %q", l.Name, addr, l.Port, other.Name)
				}
			}
		}
	}
	return nil
}

// CheckDeleteSecret ensures a secret is not referenced by any cluster, pool, or virtual key.
func (v *Validator) CheckDeleteSecret(ctx context.Context, name string) error {
	b, err := v.store.LoadFullBundle(ctx)
	if err != nil {
		return err
	}
	for _, c := range b.Clusters {
		if c.TLSClientCertSecret == name || c.TLSValidationSecret == name {
			return fmt.Errorf("%w: secret %q is referenced by cluster %q", store.ErrReferenced, name, c.Name)
		}
	}
	for _, p := range b.ProviderPools {
		for _, t := range p.Targets {
			if t.CredentialSecret == name {
				return fmt.Errorf("%w: secret %q is referenced by pool %q target %q", store.ErrReferenced, name, p.Name, t.Name)
			}
		}
	}
	for _, vk := range b.VirtualKeys {
		if vk.VerifierSecretName == name {
			return fmt.Errorf("%w: secret %q is referenced by virtual_key %q", store.ErrReferenced, name, vk.KeyID)
		}
	}
	for _, l := range b.Listeners {
		if l.TLSCertSecret == name || l.ClientCASecret == name {
			return fmt.Errorf("%w: secret %q is referenced by listener %q", store.ErrReferenced, name, l.Name)
		}
	}
	return nil
}

// CheckDeleteCluster ensures a cluster is not referenced by any pool or route.
func (v *Validator) CheckDeleteCluster(ctx context.Context, name string) error {
	b, err := v.store.LoadFullBundle(ctx)
	if err != nil {
		return err
	}
	for _, p := range b.ProviderPools {
		for _, t := range p.Targets {
			if t.Cluster == name {
				return fmt.Errorf("%w: cluster %q is referenced by pool %q", store.ErrReferenced, name, p.Name)
			}
		}
	}
	for _, rc := range b.RouteConfigs {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.Cluster == name {
					return fmt.Errorf("%w: cluster %q is referenced by route %s/%s", store.ErrReferenced, name, rc.Name, r.Name)
				}
			}
		}
	}
	return nil
}

// CheckDeletePool ensures a pool is not referenced by any fallback or route.
func (v *Validator) CheckDeletePool(ctx context.Context, name string) error {
	b, err := v.store.LoadFullBundle(ctx)
	if err != nil {
		return err
	}
	for _, fb := range b.FallbackPolicies {
		for _, ref := range fb.TargetRefs {
			pName, _ := parseTargetRef(ref)
			if pName == name {
				return fmt.Errorf("%w: pool %q is referenced by fallback_policy %q", store.ErrReferenced, name, fb.Name)
			}
		}
	}
	for _, rc := range b.RouteConfigs {
		for _, vh := range rc.VirtualHosts {
			for _, r := range vh.Routes {
				if r.AI == nil {
					continue
				}
				if r.AI.ProviderPool == name {
					return fmt.Errorf("%w: pool %q is referenced by route %s/%s", store.ErrReferenced, name, rc.Name, r.Name)
				}
				for _, mr := range r.AI.ModelRoutes {
					if mr.ProviderPool == name {
						return fmt.Errorf("%w: pool %q is referenced by route %s/%s", store.ErrReferenced, name, rc.Name, r.Name)
					}
				}
			}
		}
	}
	return nil
}

func parseTargetRef(ref string) (poolName, targetName string) {
	rest := strings.TrimPrefix(ref, "pool/")
	parts := strings.Split(rest, "/")
	if len(parts) == 3 && parts[1] == "target" {
		return "pool/" + parts[0], parts[2]
	}
	return ref, ""
}

func parseRole(s string) aigwv1.Role {
	if v, ok := aigwv1.Role_value[s]; ok {
		return aigwv1.Role(v)
	}
	return aigwv1.Role_ROLE_UNSPECIFIED
}

func parseStatus(s string) aigwv1.Status {
	if v, ok := aigwv1.Status_value[s]; ok {
		return aigwv1.Status(v)
	}
	return aigwv1.Status_STATUS_UNSPECIFIED
}

func parseAPIStyle(s string) aigwv1.ApiStyle {
	if v, ok := aigwv1.ApiStyle_value[s]; ok {
		return aigwv1.ApiStyle(v)
	}
	return aigwv1.ApiStyle_API_STYLE_UNSPECIFIED
}

func parseTargetSelection(s string) aigwv1.TargetSelectionPolicy {
	if v, ok := aigwv1.TargetSelectionPolicy_value[s]; ok {
		return aigwv1.TargetSelectionPolicy(v)
	}
	return aigwv1.TargetSelectionPolicy_TARGET_SELECTION_UNSPECIFIED
}

func parseCooldownScope(s string) aigwv1.CooldownScope {
	if v, ok := aigwv1.CooldownScope_value[s]; ok {
		return aigwv1.CooldownScope(v)
	}
	return aigwv1.CooldownScope_COOLDOWN_SCOPE_UNSPECIFIED
}

func parseFallbackTrigger(s string) aigwv1.FallbackTrigger {
	if v, ok := aigwv1.FallbackTrigger_value[s]; ok {
		return aigwv1.FallbackTrigger(v)
	}
	return aigwv1.FallbackTrigger_TRIGGER_UNSPECIFIED
}

func parseRLScope(s string) aigwv1.RateLimitPolicy_Scope {
	if v, ok := aigwv1.RateLimitPolicy_Scope_value[s]; ok {
		return aigwv1.RateLimitPolicy_Scope(v)
	}
	return aigwv1.RateLimitPolicy_SCOPE_UNSPECIFIED
}

func parseRLBackend(s string) aigwv1.RateLimitPolicy_Backend {
	if v, ok := aigwv1.RateLimitPolicy_Backend_value[s]; ok {
		return aigwv1.RateLimitPolicy_Backend(v)
	}
	return aigwv1.RateLimitPolicy_BACKEND_UNSPECIFIED
}

func parseEstimation(s string) aigwv1.TokenEstimationStrategy {
	if v, ok := aigwv1.TokenEstimationStrategy_value[s]; ok {
		return aigwv1.TokenEstimationStrategy(v)
	}
	return aigwv1.TokenEstimationStrategy_ESTIMATION_CHARS_DIV_4
}

func parseFailureMode(s string) aigwv1.FailureMode {
	if v, ok := aigwv1.FailureMode_value[s]; ok {
		return aigwv1.FailureMode(v)
	}
	return aigwv1.FailureMode_FAILURE_MODE_UNSPECIFIED
}

func parseQuotaPeriod(s string) aigwv1.QuotaPolicy_Period {
	if v, ok := aigwv1.QuotaPolicy_Period_value[s]; ok {
		return aigwv1.QuotaPolicy_Period(v)
	}
	return aigwv1.QuotaPolicy_PERIOD_UNSPECIFIED
}

func parseQuotaUnit(s string) aigwv1.QuotaPolicy_Unit {
	if v, ok := aigwv1.QuotaPolicy_Unit_value[s]; ok {
		return aigwv1.QuotaPolicy_Unit(v)
	}
	return aigwv1.QuotaPolicy_UNIT_UNSPECIFIED
}
