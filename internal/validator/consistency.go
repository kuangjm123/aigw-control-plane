package validator

import (
	"context"
	"fmt"
	"strings"

	"aigw-control-plane/internal/domain"
)

// ConsistencyWarning represents a non-blocking cross-layer configuration alert.
type ConsistencyWarning struct {
	Code    string `json:"code"`
	Layer   string `json:"layer"`
	Message string `json:"message"`
}

// CheckConsistencyWarnings inspects hierarchical limits for a team (and its
// members & virtual keys) and emits non-blocking warnings when:
//   - a child layer's concurrency/TPM exceeds its parent layer's limit;
//   - a single member's quota exceeds the team's quota;
//   - the sum of member quotas significantly exceeds (>1.5x) the team's quota;
//   - multiple quotas on the same subject & period use different timezones.
func (v *Validator) CheckConsistencyWarnings(ctx context.Context, teamID string) []ConsistencyWarning {
	if v == nil || v.store == nil || teamID == "" {
		return nil
	}
	team, err := v.store.GetTeam(ctx, teamID)
	if err != nil {
		return nil
	}
	members, _ := v.store.ListTeamMembers(ctx, teamID)
	vks, _ := v.store.ListVirtualKeys(ctx, teamID)
	rlList, _ := v.store.ListRateLimitPolicies(ctx)
	qList, _ := v.store.ListQuotaPolicies(ctx)

	rlMap := make(map[string]domain.RateLimitPolicy, len(rlList))
	for _, r := range rlList {
		rlMap[r.Name] = r
	}
	qMap := make(map[string]domain.QuotaPolicy, len(qList))
	for _, q := range qList {
		qMap[q.Name] = q
	}

	var warns []ConsistencyWarning

	// Compute tightest ENFORCE Team concurrency & quotas by (unit, period).
	var teamMinConc uint32
	for _, name := range team.RateLimitPolicies {
		if r, ok := rlMap[name]; ok && !isShadowStr(r.EnforcementMode) && r.Concurrency != nil {
			if teamMinConc == 0 || *r.Concurrency < teamMinConc {
				teamMinConc = *r.Concurrency
			}
		}
	}

	type qpKey struct{ unit, period string }
	teamMinQuota := make(map[qpKey]uint64)
	teamTZByPeriod := make(map[string]string)
	for _, name := range team.QuotaPolicies {
		q, ok := qMap[name]
		if !ok {
			continue
		}
		tz := q.Timezone
		if tz == "" {
			tz = "UTC"
		}
		if prev, exists := teamTZByPeriod[q.Period]; exists && prev != tz {
			warns = append(warns, ConsistencyWarning{
				Code:    "mixed_quota_timezone",
				Layer:   "team",
				Message: fmt.Sprintf("team %s has %s quotas with different timezones (%s vs %s); separate Redis ledgers will be created", teamID, q.Period, prev, tz),
			})
		} else {
			teamTZByPeriod[q.Period] = tz
		}
		if isShadowStr(q.EnforcementMode) {
			continue
		}
		k := qpKey{q.Unit, q.Period}
		if cur, exists := teamMinQuota[k]; !exists || q.HardLimit < cur {
			teamMinQuota[k] = q.HardLimit
		}
	}

	// Inspect members against Team limits.
	memberQuotaSum := make(map[qpKey]uint64)
	memberMinConc := make(map[string]uint32)
	for _, m := range members {
		if m.Status != "STATUS_ACTIVE" {
			continue
		}
		var mConc uint32
		for _, name := range m.RateLimitPolicies {
			if r, ok := rlMap[name]; ok && !isShadowStr(r.EnforcementMode) && r.Concurrency != nil {
				if mConc == 0 || *r.Concurrency < mConc {
					mConc = *r.Concurrency
				}
			}
		}
		if mConc > 0 {
			memberMinConc[m.MemberID] = mConc
			if teamMinConc > 0 && mConc > teamMinConc {
				warns = append(warns, ConsistencyWarning{
					Code:    "child_exceeds_parent_concurrency",
					Layer:   "team_member",
					Message: fmt.Sprintf("member %s/%s concurrency (%d) exceeds team %s concurrency (%d)", teamID, m.MemberID, mConc, teamID, teamMinConc),
				})
			}
		}
		seenMemQP := make(map[qpKey]uint64)
		for _, name := range m.QuotaPolicies {
			q, ok := qMap[name]
			if !ok || isShadowStr(q.EnforcementMode) {
				continue
			}
			k := qpKey{q.Unit, q.Period}
			if cur, exists := seenMemQP[k]; !exists || q.HardLimit < cur {
				seenMemQP[k] = q.HardLimit
			}
		}
		for k, lim := range seenMemQP {
			memberQuotaSum[k] += lim
			if tLim, ok := teamMinQuota[k]; ok && lim > tLim {
				warns = append(warns, ConsistencyWarning{
					Code:    "child_exceeds_parent_quota",
					Layer:   "team_member",
					Message: fmt.Sprintf("member %s/%s %s %s quota (%d) exceeds team quota (%d)", teamID, m.MemberID, k.period, k.unit, lim, tLim),
				})
			}
		}
	}

	for k, sum := range memberQuotaSum {
		if tLim, ok := teamMinQuota[k]; ok && sum > tLim*3/2 {
			warns = append(warns, ConsistencyWarning{
				Code:    "member_quotas_oversubscribed",
				Layer:   "team",
				Message: fmt.Sprintf("sum of member %s %s quotas (%d) significantly exceeds team %s quota (%d)", k.period, k.unit, sum, teamID, tLim),
			})
		}
	}

	// Inspect VirtualKeys against Member and Team concurrency.
	for _, vk := range vks {
		if vk.Status != "STATUS_ACTIVE" {
			continue
		}
		for _, name := range vk.RateLimitPolicies {
			r, ok := rlMap[name]
			if !ok || isShadowStr(r.EnforcementMode) || r.Concurrency == nil {
				continue
			}
			if mConc := memberMinConc[vk.MemberID]; mConc > 0 && *r.Concurrency > mConc {
				warns = append(warns, ConsistencyWarning{
					Code:    "child_exceeds_parent_concurrency",
					Layer:   "virtual_key",
					Message: fmt.Sprintf("virtual_key %s concurrency (%d) exceeds member %s concurrency (%d)", vk.KeyID, *r.Concurrency, vk.MemberID, mConc),
				})
			} else if teamMinConc > 0 && *r.Concurrency > teamMinConc {
				warns = append(warns, ConsistencyWarning{
					Code:    "child_exceeds_parent_concurrency",
					Layer:   "virtual_key",
					Message: fmt.Sprintf("virtual_key %s concurrency (%d) exceeds team %s concurrency (%d)", vk.KeyID, *r.Concurrency, teamID, teamMinConc),
				})
			}
		}
	}

	return warns
}

func isShadowStr(mode string) bool {
	return strings.EqualFold(mode, "ENFORCEMENT_SHADOW") || strings.EqualFold(mode, "SHADOW")
}
