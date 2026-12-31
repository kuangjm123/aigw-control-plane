package adminapi

import (
	"context"
	"math"
	"net/http"
	"strings"
	"time"

	"go-voy/pkg/aigw"
	"go-voy/pkg/policy"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/validator"
)

// EffectiveLimitItem describes one resolved rate-limit or quota policy hitting a VirtualKey.
type EffectiveLimitItem struct {
	Layer           string `json:"layer"`            // team | team_member | virtual_key | route
	Subject         string `json:"subject"`
	ModelBucket     string `json:"model_bucket,omitempty"`
	PolicyName      string `json:"policy_name"`
	Kind            string `json:"kind"`             // qpm | concurrency | tpm | quota
	EnforcementMode string `json:"enforcement_mode"` // ENFORCE | SHADOW
	Limit           uint64 `json:"limit"`
	Burst           uint64 `json:"burst,omitempty"`
	SoftLimit       uint64 `json:"soft_limit,omitempty"`
	Unit            string `json:"unit,omitempty"`
	Currency        string `json:"currency,omitempty"`
	Period          string `json:"period,omitempty"`
	Timezone        string `json:"timezone,omitempty"`
	RedisKey        string `json:"redis_key"`
	CurrentUsage    *int64 `json:"current_usage,omitempty"`
	Remaining       *int64 `json:"remaining,omitempty"`
}

// EffectiveLimitsResponse is the payload of GET /admin/v1/virtual-keys/{key_id}/effective-limits.
type EffectiveLimitsResponse struct {
	KeyID               string                         `json:"key_id"`
	TeamID              string                         `json:"team_id"`
	MemberID            string                         `json:"member_id"`
	StableMemberID      string                         `json:"stable_member_id"`
	Model               string                         `json:"model,omitempty"`
	EffectivePriority   string                         `json:"effective_priority"`
	RedisLive           bool                           `json:"redis_live"`
	RedisError          string                         `json:"redis_error,omitempty"`
	Limits              []EffectiveLimitItem           `json:"limits"`
	ConsistencyWarnings []validator.ConsistencyWarning `json:"consistency_warnings,omitempty"`
}

func (s *Server) handleGetVirtualKeyEffectiveLimits(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("key_id")
	vk, err := s.opts.Store.GetVirtualKey(r.Context(), keyID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	p, ok := requireTeamAccess(w, r, vk.TeamID)
	if !ok {
		return
	}
	if !p.IsPlatformAdmin && p.TeamRoles[vk.TeamID] == "ROLE_MEMBER" && !s.isSelfMember(r.Context(), p, vk.TeamID, vk.MemberID) {
		writeErr(w, http.StatusForbidden, "forbidden", "ROLE_MEMBER can only inspect effective limits for their own virtual keys")
		return
	}

	model := strings.TrimSpace(r.URL.Query().Get("model"))
	now := time.Now()
	team, _ := s.opts.Store.GetTeam(r.Context(), vk.TeamID)
	members, _ := s.opts.Store.ListTeamMembers(r.Context(), vk.TeamID)
	var member *domain.TeamMember
	for i := range members {
		if members[i].MemberID == vk.MemberID {
			member = &members[i]
			break
		}
	}
	stableMemberID := vk.TeamID + "/" + vk.MemberID
	if member != nil && member.UserID != "" {
		stableMemberID = vk.TeamID + "/" + member.UserID
	}

	rlList, _ := s.opts.Store.ListRateLimitPolicies(r.Context())
	qList, _ := s.opts.Store.ListQuotaPolicies(r.Context())
	rlMap := make(map[string]domain.RateLimitPolicy, len(rlList))
	for _, rl := range rlList {
		rlMap[rl.Name] = rl
	}
	qMap := make(map[string]domain.QuotaPolicy, len(qList))
	for _, q := range qList {
		qMap[q.Name] = q
	}

	effPrio := "PRIORITY_P1_NORMAL"
	if team != nil && team.Priority != "" {
		effPrio = team.Priority
	}
	if vk.PriorityOverride != "" {
		effPrio = vk.PriorityOverride
	}

	resp := EffectiveLimitsResponse{
		KeyID:               vk.KeyID,
		TeamID:              vk.TeamID,
		MemberID:            vk.MemberID,
		StableMemberID:      stableMemberID,
		Model:               model,
		EffectivePriority:   effPrio,
		Limits:              []EffectiveLimitItem{},
		ConsistencyWarnings: s.opts.Validator.CheckConsistencyWarnings(r.Context(), vk.TeamID),
	}

	minuteBucket, _ := policy.MinuteBucket(now)
	nowMs := now.UnixMilli()
	redisOK := s.opts.RedisRO != nil
	var redisErr string

	readCounter := func(ctx context.Context, key string) (*int64, bool) {
		if !redisOK {
			return nil, false
		}
		v, _, err := s.opts.RedisRO.GetInt64(ctx, key)
		if err != nil {
			redisOK = false
			redisErr = err.Error()
			return nil, false
		}
		return &v, true
	}

	readZCard := func(ctx context.Context, key string) (*int64, bool) {
		if !redisOK {
			return nil, false
		}
		v, err := s.opts.RedisRO.ZCardActive(ctx, key, nowMs)
		if err != nil {
			redisOK = false
			redisErr = err.Error()
			return nil, false
		}
		return &v, true
	}

	appendRL := func(layerName string, pLayer policy.Layer, subject string, names []string) {
		for _, name := range names {
			rl, ok := rlMap[name]
			if !ok {
				continue
			}
			var mb string
			if rl.ModelMatch != nil && (len(rl.ModelMatch.Models) > 0 || rl.ModelMatch.PerModel) {
				mm := &aigw.ModelMatch{
					Models:     rl.ModelMatch.Models,
					BucketName: rl.ModelMatch.BucketName,
					PerModel:   rl.ModelMatch.PerModel,
				}
				matchedBucket, matched := mm.MatchBucket(model)
				if !matched {
					continue
				}
				mb = matchedBucket
			}
			mode := normalizeModeLabel(rl.EnforcementMode)
			if rl.QPM != nil {
				burst := (*rl.QPM + 5) / 6
				if rl.Burst != nil && *rl.Burst > 0 {
					burst = *rl.Burst
				}
				if burst < 1 {
					burst = 1
				}
				key := policy.GCRABucketKey(pLayer, subject, mb, rl.Name)
				item := EffectiveLimitItem{
					Layer:           layerName,
					Subject:         subject,
					ModelBucket:     mb,
					PolicyName:      rl.Name,
					Kind:            "qpm",
					EnforcementMode: mode,
					Limit:           *rl.QPM,
					Burst:           burst,
					RedisKey:        key,
				}
				if tatPtr, ok := readCounter(r.Context(), key); ok && tatPtr != nil {
					emission := 60000.0 / float64(*rl.QPM)
					limitAt := float64(nowMs) + float64(burst)*emission
					curTat := float64(*tatPtr)
					if curTat < float64(nowMs) {
						curTat = float64(nowMs)
					}
					rem := int64(math.Floor((limitAt - curTat) / emission))
					if rem < 0 {
						rem = 0
					}
					used := int64(burst) - rem
					if used < 0 {
						used = 0
					}
					item.CurrentUsage = &used
					item.Remaining = &rem
				}
				resp.Limits = append(resp.Limits, item)
			}
			if rl.Concurrency != nil {
				key := policy.ConcurrencyBucketKey(pLayer, subject, mb)
				item := EffectiveLimitItem{
					Layer:           layerName,
					Subject:         subject,
					ModelBucket:     mb,
					PolicyName:      rl.Name,
					Kind:            "concurrency",
					EnforcementMode: mode,
					Limit:           uint64(*rl.Concurrency),
					RedisKey:        key,
				}
				if curPtr, ok := readZCard(r.Context(), key); ok && curPtr != nil {
					rem := int64(*rl.Concurrency) - *curPtr
					if rem < 0 {
						rem = 0
					}
					item.CurrentUsage = curPtr
					item.Remaining = &rem
				}
				resp.Limits = append(resp.Limits, item)
			}
			if rl.TPM != nil {
				key := policy.TPMBucketKey(pLayer, subject, mb, minuteBucket)
				item := EffectiveLimitItem{
					Layer:           layerName,
					Subject:         subject,
					ModelBucket:     mb,
					PolicyName:      rl.Name,
					Kind:            "tpm",
					EnforcementMode: mode,
					Limit:           *rl.TPM,
					RedisKey:        key,
				}
				if curPtr, ok := readCounter(r.Context(), key); ok && curPtr != nil {
					rem := int64(*rl.TPM) - *curPtr
					if rem < 0 {
						rem = 0
					}
					item.CurrentUsage = curPtr
					item.Remaining = &rem
				}
				resp.Limits = append(resp.Limits, item)
			}
		}
	}

	appendQuota := func(layerName string, pLayer policy.Layer, stableID string, names []string) {
		for _, name := range names {
			q, ok := qMap[name]
			if !ok {
				continue
			}
			period := aigw.PeriodDaily
			if strings.EqualFold(q.Period, "PERIOD_MONTHLY") {
				period = aigw.PeriodMonthly
			} else if strings.EqualFold(q.Period, "PERIOD_LIFETIME") {
				period = aigw.PeriodLifetime
			}
			unit := aigw.UnitTokens
			if strings.EqualFold(q.Unit, "UNIT_MICROS") {
				unit = aigw.UnitMicros
			}
			tz := q.Timezone
			if tz == "" {
				tz = "UTC"
			}
			pk, _, err := policy.QuotaPeriodWindow(period, tz, now)
			if err != nil {
				continue
			}
			key := policy.QuotaLedgerKey(pLayer, stableID, unit, q.Currency, period, tz, pk)
			var soft uint64
			if q.SoftLimit != nil {
				soft = *q.SoftLimit
			}
			item := EffectiveLimitItem{
				Layer:           layerName,
				Subject:         stableID,
				PolicyName:      q.Name,
				Kind:            "quota",
				EnforcementMode: normalizeModeLabel(q.EnforcementMode),
				Limit:           q.HardLimit,
				SoftLimit:       soft,
				Unit:            q.Unit,
				Currency:        q.Currency,
				Period:          q.Period,
				Timezone:        tz,
				RedisKey:        key,
			}
			if curPtr, ok := readCounter(r.Context(), key); ok && curPtr != nil {
				rem := int64(q.HardLimit) - *curPtr
				if rem < 0 {
					rem = 0
				}
				item.CurrentUsage = curPtr
				item.Remaining = &rem
			}
			resp.Limits = append(resp.Limits, item)
		}
	}

	if team != nil {
		appendRL("team", policy.LayerTeam, team.TeamID, team.RateLimitPolicies)
		appendQuota("team", policy.LayerTeam, team.TeamID, team.QuotaPolicies)
	}
	if member != nil {
		appendRL("team_member", policy.LayerMember, stableMemberID, member.RateLimitPolicies)
		appendQuota("team_member", policy.LayerMember, stableMemberID, member.QuotaPolicies)
	}
	appendRL("virtual_key", policy.LayerKey, vk.KeyID, vk.RateLimitPolicies)
	if vk.LifetimeBudgetMicros != nil && *vk.LifetimeBudgetMicros > 0 {
		curr := s.activeBaseCurrency()
		key := policy.QuotaLedgerKey(policy.LayerKey, vk.KeyID, aigw.UnitMicros, curr, aigw.PeriodLifetime, "UTC", "lifetime")
		item := EffectiveLimitItem{
			Layer:           "virtual_key",
			Subject:         vk.KeyID,
			PolicyName:      "vk-lifetime/" + vk.KeyID,
			Kind:            "quota",
			EnforcementMode: "ENFORCE",
			Limit:           *vk.LifetimeBudgetMicros,
			Unit:            "UNIT_MICROS",
			Currency:        curr,
			Period:          "PERIOD_LIFETIME",
			Timezone:        "UTC",
			RedisKey:        key,
		}
		if curPtr, ok := readCounter(r.Context(), key); ok && curPtr != nil {
			rem := int64(*vk.LifetimeBudgetMicros) - *curPtr
			if rem < 0 {
				rem = 0
			}
			item.CurrentUsage = curPtr
			item.Remaining = &rem
		}
		resp.Limits = append(resp.Limits, item)
	}

	resp.RedisLive = redisOK
	resp.RedisError = redisErr
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) activeBaseCurrency() string {
	return aigw.DefaultBaseCurrency
}

func (s *Server) readVKLifetimeBudgetUsage(ctx context.Context, keyID string, limit *uint64) (used *int64, remaining *int64) {
	if limit == nil || *limit == 0 || s.opts.RedisRO == nil {
		return nil, nil
	}
	curr := s.activeBaseCurrency()
	key := policy.QuotaLedgerKey(policy.LayerKey, keyID, aigw.UnitMicros, curr, aigw.PeriodLifetime, "UTC", "lifetime")
	v, _, err := s.opts.RedisRO.GetInt64(ctx, key)
	if err != nil {
		return nil, nil
	}
	rem := int64(*limit) - v
	if rem < 0 {
		rem = 0
	}
	return &v, &rem
}

func (s *Server) enrichVirtualKeysBudget(ctx context.Context, items []domain.VirtualKey) {
	if s.opts.RedisRO == nil || len(items) == 0 {
		return
	}
	curr := s.activeBaseCurrency()
	for i := range items {
		lim := items[i].LifetimeBudgetMicros
		if lim == nil || *lim == 0 {
			continue
		}
		key := policy.QuotaLedgerKey(policy.LayerKey, items[i].KeyID, aigw.UnitMicros, curr, aigw.PeriodLifetime, "UTC", "lifetime")
		v, _, err := s.opts.RedisRO.GetInt64(ctx, key)
		if err != nil {
			return
		}
		rem := int64(*lim) - v
		if rem < 0 {
			rem = 0
		}
		items[i].UsedBudgetMicros = &v
		items[i].RemainingBudgetMicros = &rem
	}
}

func normalizeModeLabel(mode string) string {
	if strings.EqualFold(mode, "ENFORCEMENT_SHADOW") || strings.EqualFold(mode, "SHADOW") {
		return "SHADOW"
	}
	return "ENFORCE"
}

func (s *Server) attachConsistencyWarningHeader(w http.ResponseWriter, ctx context.Context, teamID string) {
	if s == nil || s.opts.Validator == nil || teamID == "" {
		return
	}
	warns := s.opts.Validator.CheckConsistencyWarnings(ctx, teamID)
	if len(warns) == 0 {
		return
	}
	msgs := make([]string, 0, len(warns))
	for _, wn := range warns {
		msgs = append(msgs, wn.Code+": "+wn.Message)
	}
	w.Header().Set("X-AIGW-Consistency-Warnings", strings.Join(msgs, "; "))
}
