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
	BaseURL                aigw.BaseURLPolicy
	MaxFallbackAttempts    int
	BaseCurrency           string // Phase 1 locked currency (default "USD")
	MaxActiveKeysPerMember int    // Default 10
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
	if strings.TrimSpace(policy.BaseCurrency) == "" {
		policy.BaseCurrency = aigw.DefaultBaseCurrency
	}
	if policy.MaxActiveKeysPerMember <= 0 {
		policy.MaxActiveKeysPerMember = 10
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
	return v.ValidateTeamCtx(context.Background(), t)
}

func (v *Validator) ValidateTeamCtx(ctx context.Context, t domain.Team) error {
	if !resSegPattern.MatchString(t.TeamID) {
		return fmt.Errorf("invalid team_id %q", t.TeamID)
	}
	if strings.TrimSpace(t.DisplayName) == "" {
		return errors.New("display_name is required")
	}
	if t.Status != "ACTIVE" && t.Status != "DISABLED" {
		return fmt.Errorf("invalid team status %q (must be ACTIVE or DISABLED)", t.Status)
	}
	if t.Priority != "" && parsePriority(t.Priority) == aigwv1.TrafficPriority_PRIORITY_UNSPECIFIED {
		return fmt.Errorf("invalid team priority %q", t.Priority)
	}
	pb := &aigwv1.TeamConfig{
		Name:              "team/" + t.TeamID,
		TeamId:            t.TeamID,
		Status:            parseTeamStatus(t.Status),
		Priority:          parsePriority(t.Priority),
		RateLimitPolicies: t.RateLimitPolicies,
		QuotaPolicies:     t.QuotaPolicies,
	}
	if err := aigwv1.ValidateTeamConfig(pb); err != nil {
		return err
	}
	if v.store != nil {
		for _, name := range t.RateLimitPolicies {
			rl, err := v.store.GetRateLimitPolicy(ctx, name)
			if err != nil {
				return fmt.Errorf("team rate_limit_policy %q not found: %w", name, err)
			}
			// Team layer allows: concurrency; and TPM ONLY with model_match. Reject QPM and non-model_match TPM!
			if rl.QPM != nil || rl.Burst != nil {
				return fmt.Errorf("team rate_limit_policy %q: qpm/burst is not allowed on team layer", name)
			}
			if rl.TPM != nil && (rl.ModelMatch == nil || (len(rl.ModelMatch.Models) == 0 && !rl.ModelMatch.PerModel)) {
				return fmt.Errorf("team rate_limit_policy %q: tpm on team layer requires model_match", name)
			}
		}
		for _, name := range t.QuotaPolicies {
			qp, err := v.store.GetQuotaPolicy(ctx, name)
			if err != nil {
				return fmt.Errorf("team quota_policy %q not found: %w", name, err)
			}
			if err := v.checkBaseCurrency(qp); err != nil {
				return fmt.Errorf("team quota_policy %q: %w", name, err)
			}
		}
	}
	return nil
}

func (v *Validator) ValidateTeamMember(ctx context.Context, m domain.TeamMember) error {
	pb := &aigwv1.TeamMemberConfig{
		Name:              fmt.Sprintf("tm/%s/%s", m.TeamID, m.MemberID),
		TeamId:            m.TeamID,
		MemberId:          m.MemberID,
		UserId:            m.UserID,
		Role:              parseRole(m.Role),
		Status:            parseStatus(m.Status),
		RateLimitPolicies: m.RateLimitPolicies,
		QuotaPolicies:     m.QuotaPolicies,
	}
	if err := aigwv1.ValidateTeamMemberConfig(pb); err != nil {
		return err
	}
	if _, err := v.store.GetTeam(ctx, m.TeamID); err != nil {
		return fmt.Errorf("team %q not found: %w", m.TeamID, err)
	}
	// Enforce team_members.user_id immutability once non-empty.
	if members, err := v.store.ListTeamMembers(ctx, m.TeamID); err == nil {
		for _, existing := range members {
			if existing.MemberID == m.MemberID {
				if existing.UserID != "" && m.UserID != existing.UserID {
					return fmt.Errorf("team_member %s/%s: user_id is immutable once set (existing %q, got %q)", m.TeamID, m.MemberID, existing.UserID, m.UserID)
				}
				break
			}
		}
	}
	for _, name := range m.RateLimitPolicies {
		rl, err := v.store.GetRateLimitPolicy(ctx, name)
		if err != nil {
			return fmt.Errorf("team_member rate_limit_policy %q not found: %w", name, err)
		}
		// TeamMember layer allows ONLY concurrency (no QPM, no TPM, no model_match).
		if rl.QPM != nil || rl.Burst != nil || rl.TPM != nil || rl.ModelMatch != nil {
			return fmt.Errorf("team_member rate_limit_policy %q: only concurrency is allowed on member layer", name)
		}
	}
	for _, name := range m.QuotaPolicies {
		qp, err := v.store.GetQuotaPolicy(ctx, name)
		if err != nil {
			return fmt.Errorf("team_member quota_policy %q not found: %w", name, err)
		}
		if err := v.checkBaseCurrency(qp); err != nil {
			return fmt.Errorf("team_member quota_policy %q: %w", name, err)
		}
	}
	return nil
}

func (v *Validator) ValidateVirtualKey(ctx context.Context, vk domain.VirtualKey) error {
	if vk.PriorityOverride != "" && parsePriority(vk.PriorityOverride) == aigwv1.TrafficPriority_PRIORITY_UNSPECIFIED {
		return fmt.Errorf("virtual_key: invalid priority_override %q", vk.PriorityOverride)
	}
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
		AllowedModels:        vk.AllowedModels,
		AllowedRoutes:        vk.AllowedRoutes,
		RateLimitPolicies:    vk.RateLimitPolicies,
		PriorityOverride:     parsePriority(vk.PriorityOverride),
		LifetimeBudgetMicros: vk.LifetimeBudgetMicros,
	}
	if err := aigwv1.ValidateVirtualKeyConfig(pb); err != nil {
		return err
	}
	team, err := v.store.GetTeam(ctx, vk.TeamID)
	if err != nil {
		return fmt.Errorf("team %q not found: %w", vk.TeamID, err)
	}
	// VirtualKey priority_override MUST NOT exceed its Team's priority (lower rank = higher priority: P0 < P1 < P2).
	if vk.PriorityOverride != "" {
		teamPrio := effectivePriorityRank(parsePriority(team.Priority))
		vkPrio := effectivePriorityRank(parsePriority(vk.PriorityOverride))
		if vkPrio < teamPrio {
			return fmt.Errorf("virtual_key: priority_override %q cannot exceed team priority %q", vk.PriorityOverride, team.Priority)
		}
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
	// Per-member max active VirtualKey cap (prevents key-spawning QPM bypass).
	if vk.Status == "STATUS_ACTIVE" && v.policy.MaxActiveKeysPerMember > 0 {
		if existingKeys, err := v.store.ListVirtualKeys(ctx, vk.TeamID); err == nil {
			activeCount := 0
			isExistingActive := false
			for _, ek := range existingKeys {
				if ek.MemberID != vk.MemberID || ek.Status != "STATUS_ACTIVE" {
					continue
				}
				if ek.KeyID == vk.KeyID {
					isExistingActive = true
				}
				activeCount++
			}
			if !isExistingActive && activeCount >= v.policy.MaxActiveKeysPerMember {
				return fmt.Errorf("virtual_key: member %s/%s already has %d active keys (max %d)", vk.TeamID, vk.MemberID, activeCount, v.policy.MaxActiveKeysPerMember)
			}
		}
	}
	sec, err := v.store.GetSecret(ctx, vk.VerifierSecretName)
	if err != nil {
		return fmt.Errorf("verifier_secret_name %q not found: %w", vk.VerifierSecretName, err)
	}
	if sec.Kind != domain.SecretKindGeneric {
		return fmt.Errorf("verifier_secret_name %q must have kind GENERIC", vk.VerifierSecretName)
	}
	for _, name := range vk.RateLimitPolicies {
		rl, err := v.store.GetRateLimitPolicy(ctx, name)
		if err != nil {
			return fmt.Errorf("virtual_key rate_limit_policy %q not found: %w", name, err)
		}
		// VK layer allows: qpm/burst, concurrency; and TPM ONLY with model_match.
		if rl.TPM != nil && (rl.ModelMatch == nil || (len(rl.ModelMatch.Models) == 0 && !rl.ModelMatch.PerModel)) {
			return fmt.Errorf("virtual_key rate_limit_policy %q: tpm on virtual_key layer requires model_match", name)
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
	if r.EnforcementMode != "" && parseEnforcementMode(r.EnforcementMode) == aigwv1.EnforcementMode_ENFORCEMENT_MODE_UNSPECIFIED {
		return fmt.Errorf("rate_limit_policy: invalid enforcement_mode %q", r.EnforcementMode)
	}
	pb := &aigwv1.RateLimitPolicy{
		Name:            r.Name,
		Qpm:             r.QPM,
		Burst:           r.Burst,
		Tpm:             r.TPM,
		Concurrency:     r.Concurrency,
		FailureMode:     parseFailureMode(r.FailureMode),
		Estimation:      parseEstimation(r.Estimation),
		Backend:         parseRLBackend(r.Backend),
		EnforcementMode: parseEnforcementMode(r.EnforcementMode),
	}
	if r.OperationTimeoutMs != nil {
		pb.OperationTimeout = durationpb.New(time.Duration(*r.OperationTimeoutMs) * time.Millisecond)
	}
	if r.ModelMatch != nil {
		pb.ModelMatch = &aigwv1.ModelMatch{
			Models:     r.ModelMatch.Models,
			BucketName: r.ModelMatch.BucketName,
			PerModel:   r.ModelMatch.PerModel,
		}
	}
	return aigwv1.ValidateRateLimitPolicy(pb)
}

func (v *Validator) ValidateQuotaPolicy(q domain.QuotaPolicy) error {
	if q.EnforcementMode != "" && parseEnforcementMode(q.EnforcementMode) == aigwv1.EnforcementMode_ENFORCEMENT_MODE_UNSPECIFIED {
		return fmt.Errorf("quota_policy: invalid enforcement_mode %q", q.EnforcementMode)
	}
	pb := &aigwv1.QuotaPolicy{
		Name:                           q.Name,
		Period:                         parseQuotaPeriod(q.Period),
		Timezone:                       q.Timezone,
		Unit:                           parseQuotaUnit(q.Unit),
		Currency:                       q.Currency,
		HardLimit:                      q.HardLimit,
		SoftLimit:                      q.SoftLimit,
		MaxReservation:                 q.MaxReservation,
		FailureMode:                    parseFailureMode(q.FailureMode),
		EnforcementMode:                parseEnforcementMode(q.EnforcementMode),
		AllowBoundedOverdraftOnFailure: q.AllowBoundedOverdraftOnFailure,
		TotalOverdraftBudget:           q.TotalOverdraftBudget,
	}
	if err := aigwv1.ValidateQuotaPolicy(pb); err != nil {
		return err
	}
	return v.checkBaseCurrency(&q)
}

func (v *Validator) checkBaseCurrency(q *domain.QuotaPolicy) error {
	if q == nil || parseQuotaUnit(q.Unit) != aigwv1.QuotaPolicy_UNIT_MICROS {
		return nil
	}
	base := strings.ToUpper(strings.TrimSpace(v.policy.BaseCurrency))
	if base == "" {
		base = aigw.DefaultBaseCurrency
	}
	if !strings.EqualFold(q.Currency, base) {
		return fmt.Errorf("quota_policy %q: currency %q must equal base currency %q", q.Name, q.Currency, base)
	}
	return nil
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
				ProviderPool:      r.AI.ProviderPool,
				FallbackPolicy:    r.AI.FallbackPolicy,
				RateLimitPolicies: r.AI.RateLimitPolicies,
				ModelRoutes:       mrs,
				UpstreamModel:     r.AI.UpstreamModel,
				AllowStreaming:    r.AI.AllowStreaming,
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
			for _, rlName := range r.AI.RateLimitPolicies {
				rl, err := v.store.GetRateLimitPolicy(ctx, rlName)
				if err != nil {
					return fmt.Errorf("route %q: rate_limit_policy %q not found", r.Name, rlName)
				}
				// Route layer allows ONLY qpm/burst and concurrency (no TPM, no model_match).
				if rl.TPM != nil || rl.ModelMatch != nil {
					return fmt.Errorf("route %q: rate_limit_policy %q: only qpm/burst and concurrency are allowed on route layer", r.Name, rlName)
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

func parseEnforcementMode(s string) aigwv1.EnforcementMode {
	if v, ok := aigwv1.EnforcementMode_value[s]; ok {
		return aigwv1.EnforcementMode(v)
	}
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "ENFORCE":
		return aigwv1.EnforcementMode_ENFORCEMENT_ENFORCE
	case "SHADOW":
		return aigwv1.EnforcementMode_ENFORCEMENT_SHADOW
	}
	return aigwv1.EnforcementMode_ENFORCEMENT_MODE_UNSPECIFIED
}

func parsePriority(s string) aigwv1.TrafficPriority {
	if v, ok := aigwv1.TrafficPriority_value[s]; ok {
		return aigwv1.TrafficPriority(v)
	}
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "P0", "P0_CRITICAL":
		return aigwv1.TrafficPriority_PRIORITY_P0_CRITICAL
	case "P1", "P1_NORMAL":
		return aigwv1.TrafficPriority_PRIORITY_P1_NORMAL
	case "P2", "P2_BATCH":
		return aigwv1.TrafficPriority_PRIORITY_P2_BATCH
	}
	return aigwv1.TrafficPriority_PRIORITY_UNSPECIFIED
}

func parseTeamStatus(s string) aigwv1.Status {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "ACTIVE", "STATUS_ACTIVE":
		return aigwv1.Status_STATUS_ACTIVE
	case "DISABLED", "STATUS_DISABLED":
		return aigwv1.Status_STATUS_DISABLED
	default:
		return aigwv1.Status_STATUS_UNSPECIFIED
	}
}

func effectivePriorityRank(p aigwv1.TrafficPriority) int {
	switch p {
	case aigwv1.TrafficPriority_PRIORITY_P0_CRITICAL:
		return 0
	case aigwv1.TrafficPriority_PRIORITY_P2_BATCH:
		return 2
	default:
		return 1
	}
}
