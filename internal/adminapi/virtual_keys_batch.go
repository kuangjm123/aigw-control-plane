package adminapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
)

func (s *Server) sealVirtualKeyToken(vk *domain.VirtualKey, rawToken string) error {
	if s.opts.Keys == nil || rawToken == "" {
		return nil
	}
	keyID, nonce, ct, _, err := s.opts.Keys.Encrypt(
		"vk-token:"+vk.KeyID,
		int(vk.VerifierVersion),
		vk.TeamID+"/"+vk.MemberID,
		[]byte(rawToken),
	)
	if err != nil {
		return err
	}
	vk.TokenKeyID = keyID
	vk.TokenNonce = nonce
	vk.TokenCiphertext = ct
	vk.HasTokenVault = true
	return nil
}

func (s *Server) unsealVirtualKeyToken(vk *domain.VirtualKey) (string, error) {
	if s.opts.Keys == nil {
		return "", errors.New("master key ring unavailable")
	}
	if len(vk.TokenCiphertext) == 0 || len(vk.TokenNonce) == 0 || vk.TokenKeyID == "" {
		return "", errors.New("token not stored in vault")
	}
	plain, err := s.opts.Keys.Decrypt(
		"vk-token:"+vk.KeyID,
		int(vk.VerifierVersion),
		vk.TeamID+"/"+vk.MemberID,
		vk.TokenKeyID,
		vk.TokenNonce,
		vk.TokenCiphertext,
	)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

type batchIssueVKRequest struct {
	ProviderPools      []string `json:"provider_pools"`
	DisplayNamePrefix  string   `json:"display_name_prefix"`
	AllowedModels        []string `json:"allowed_models"`
	AllowedRoutes        []string `json:"allowed_routes"`
	RateLimitPolicies    []string `json:"rate_limit_policies"`
	LifetimeBudgetMicros *uint64  `json:"lifetime_budget_micros"`
	VerifierSecretName   string   `json:"verifier_secret_name"`
	SkipExisting       *bool    `json:"skip_existing"`
	IncludeRoles       []string `json:"include_roles"`
}

type batchIssueSkippedItem struct {
	MemberID string `json:"member_id"`
	KeyID    string `json:"key_id,omitempty"`
	Reason   string `json:"reason"`
}

type batchIssueVKResponse struct {
	TeamID        string                  `json:"team_id"`
	ProviderPools []string                `json:"provider_pools,omitempty"`
	AllowedModels []string                `json:"allowed_models"`
	AllowedRoutes []string                `json:"allowed_routes"`
	BaseURLPath   string                  `json:"base_url_path"`
	TotalMembers  int                     `json:"total_members"`
	Issued        []domain.VirtualKey     `json:"issued"`
	Skipped       []batchIssueSkippedItem `json:"skipped"`
}

// handleBatchIssueVirtualKeys implements POST /api/v1/teams/{team_id}/virtual-keys/batch-issue.
// A team owner/admin (or platform admin) selects one or more providers backed by real
// encrypted upstream secrets and mints an isolated personal VirtualKey for every active
// member of the team in one click.
func (s *Server) handleBatchIssueVirtualKeys(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	var req batchIssueVKRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	ctx := r.Context()
	actor := actorName(r)

	// 1. Validate selected provider pools and derive models/routes from their real secrets.
	poolsByName, secretsByName, modelsByPool := s.loadProviderTopology(ctx)
	var (
		derivedModels  []string
		derivedLabels  []string
		hasTeamPool    bool
		hasPlatformPl  bool
		validPoolNames []string
	)
	for _, rawPool := range req.ProviderPools {
		poolName := strings.TrimSpace(rawPool)
		if poolName == "" {
			continue
		}
		pool, ok := poolsByName[poolName]
		if !ok || len(pool.Targets) == 0 {
			writeErr(w, http.StatusUnprocessableEntity, "invalid_provider_pool", fmt.Sprintf("provider pool %q not found", poolName))
			return
		}
		sec, secOK := secretsByName[pool.Targets[0].CredentialSecret]
		if !secOK {
			writeErr(w, http.StatusUnprocessableEntity, "missing_provider_secret", fmt.Sprintf("provider pool %q has no encrypted credential secret", poolName))
			return
		}
		if sec.OwnerTeamID != "" && sec.OwnerTeamID != teamID {
			writeErr(w, http.StatusForbidden, "forbidden", fmt.Sprintf("provider pool %q belongs to another team", poolName))
			return
		}
		validPoolNames = append(validPoolNames, poolName)
		label := strings.TrimPrefix(poolName, "pool/")
		if sec.OwnerTeamID == teamID {
			hasTeamPool = true
			label = strings.TrimPrefix(label, "team-"+teamID+"-")
		} else {
			hasPlatformPl = true
		}
		if label != "" && !slices.Contains(derivedLabels, label) {
			derivedLabels = append(derivedLabels, label)
		}
		for _, m := range modelsByPool[poolName] {
			if m != "" && !slices.Contains(derivedModels, m) {
				derivedModels = append(derivedModels, m)
			}
		}
		for _, t := range pool.Targets {
			for _, mm := range t.Models {
				if mm.RequestedModel != "" && !slices.Contains(derivedModels, mm.RequestedModel) {
					derivedModels = append(derivedModels, mm.RequestedModel)
				}
			}
		}
	}

	allowedModels := cleanNonEmpty(req.AllowedModels)
	if len(allowedModels) == 0 {
		if len(derivedModels) > 0 {
			allowedModels = derivedModels
		} else {
			allowedModels = []string{"*"}
		}
	}

	allowedRoutes := cleanNonEmpty(req.AllowedRoutes)
	if len(allowedRoutes) == 0 {
		switch {
		case hasTeamPool && !hasPlatformPl:
			allowedRoutes = []string{"team-" + teamID}
		case hasPlatformPl && !hasTeamPool:
			allowedRoutes = []string{"chat"}
		default:
			allowedRoutes = []string{"*"}
		}
	}

	prefix := strings.TrimSpace(req.DisplayNamePrefix)
	if prefix == "" && len(derivedLabels) > 0 {
		prefix = strings.Join(derivedLabels, "+")
	}

	skipExisting := true
	if req.SkipExisting != nil {
		skipExisting = *req.SkipExisting
	}

	// 2. Ensure VK HMAC verifier secret.
	if strings.TrimSpace(req.VerifierSecretName) == "" {
		defName, err := s.ensureDefaultVKHMACSecret(ctx, actor)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "hmac_init_failed", err.Error())
			return
		}
		req.VerifierSecretName = defName
	}
	hmacKey, err := s.decryptGenericSecret(ctx, req.VerifierSecretName)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid_verifier_secret", err.Error())
		return
	}

	// 3. Load team members & existing keys.
	members, err := s.opts.Store.ListTeamMembers(ctx, teamID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	existingVKs, err := s.opts.Store.ListVirtualKeys(ctx, teamID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}

	existingByMember := make(map[string][]domain.VirtualKey)
	for _, ev := range existingVKs {
		if ev.Status == "STATUS_ACTIVE" {
			existingByMember[ev.MemberID] = append(existingByMember[ev.MemberID], ev)
		}
	}

	roleFilter := make(map[string]struct{}, len(req.IncludeRoles))
	for _, rl := range req.IncludeRoles {
		if t := strings.TrimSpace(rl); t != "" {
			roleFilter[t] = struct{}{}
		}
	}

	issued := make([]domain.VirtualKey, 0)
	skipped := make([]batchIssueSkippedItem, 0)
	activeMembers := 0

	for _, m := range members {
		if m.Status != "STATUS_ACTIVE" {
			skipped = append(skipped, batchIssueSkippedItem{
				MemberID: m.MemberID,
				Reason:   "member is disabled",
			})
			continue
		}
		if len(roleFilter) > 0 {
			if _, ok := roleFilter[m.Role]; !ok {
				skipped = append(skipped, batchIssueSkippedItem{
					MemberID: m.MemberID,
					Reason:   "role excluded (" + m.Role + ")",
				})
				continue
			}
		}
		activeMembers++

		displayName := m.MemberID + " - 个人专属"
		if prefix != "" {
			displayName = prefix + " (" + m.MemberID + ")"
		}

		if skipExisting {
			if matchID := findExistingMatchingVK(existingByMember[m.MemberID], displayName, allowedRoutes, allowedModels); matchID != "" {
				skipped = append(skipped, batchIssueSkippedItem{
					MemberID: m.MemberID,
					KeyID:    matchID,
					Reason:   "already has active virtual key",
				})
				continue
			}
		}

		keyID, rawToken, err := crypto.GenerateVirtualKeyToken()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "token_gen_failed", err.Error())
			return
		}
		var batchBudget *uint64
		if req.LifetimeBudgetMicros != nil && *req.LifetimeBudgetMicros > 0 {
			v := *req.LifetimeBudgetMicros
			batchBudget = &v
		}
		vk := domain.VirtualKey{
			KeyID:                keyID,
			DisplayName:          displayName,
			TeamID:               teamID,
			MemberID:             m.MemberID,
			Status:               "STATUS_ACTIVE",
			VerifierAlgorithm:    "ALGORITHM_HMAC_SHA256",
			VerifierVersion:      1,
			VerifierSecretName:   req.VerifierSecretName,
			VerifierDigest:       crypto.ComputeVirtualKeyDigest(hmacKey, rawToken),
			AllowedModels:        append([]string(nil), allowedModels...),
			AllowedRoutes:        append([]string(nil), allowedRoutes...),
			RateLimitPolicies:    cleanNonEmpty(req.RateLimitPolicies),
			LifetimeBudgetMicros: batchBudget,
			Token:                rawToken,
		}
		if err := s.sealVirtualKeyToken(&vk, rawToken); err != nil {
			writeErr(w, http.StatusInternalServerError, "token_seal_failed", err.Error())
			return
		}
		if err := s.opts.Validator.ValidateVirtualKey(ctx, vk); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
			return
		}
		saved, err := s.opts.Store.UpsertVirtualKey(ctx, vk, actor)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		issued = append(issued, *saved)
	}

	s.recordAudit(r, teamID, "virtual_key.batch_issue", "team", teamID, "SUCCESS")
	basePath := "/v1"
	if hasTeamPool {
		basePath = "/teams/" + teamID + "/v1"
	}
	writeJSON(w, http.StatusCreated, batchIssueVKResponse{
		TeamID:        teamID,
		ProviderPools: validPoolNames,
		AllowedModels: allowedModels,
		AllowedRoutes: allowedRoutes,
		BaseURLPath:   basePath,
		TotalMembers:  activeMembers,
		Issued:        issued,
		Skipped:       skipped,
	})
}

func findExistingMatchingVK(keys []domain.VirtualKey, displayName string, routes, models []string) string {
	for _, k := range keys {
		if k.DisplayName == displayName {
			return k.KeyID
		}
		if sameStringSet(k.AllowedRoutes, routes) && sameStringSet(k.AllowedModels, models) {
			return k.KeyID
		}
	}
	return ""
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string(nil), a...)
	bc := append([]string(nil), b...)
	sort.Strings(ac)
	sort.Strings(bc)
	return slices.Equal(ac, bc)
}

func cleanNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) loadProviderTopology(ctx context.Context) (
	map[string]domain.ProviderPool,
	map[string]domain.SecretMeta,
	map[string][]string,
) {
	pools, _ := s.opts.Store.ListProviderPools(ctx)
	poolsByName := make(map[string]domain.ProviderPool, len(pools))
	for _, p := range pools {
		poolsByName[p.Name] = p
	}
	secrets, _ := s.opts.Store.ListSecrets(ctx)
	secretsByName := make(map[string]domain.SecretMeta, len(secrets))
	for _, sec := range secrets {
		secretsByName[sec.Name] = sec
	}
	modelsByPool := make(map[string][]string)
	if rc, err := s.opts.Store.GetRouteConfig(ctx, "ai_routes"); err == nil && rc != nil {
		for _, vh := range rc.VirtualHosts {
			for _, rt := range vh.Routes {
				if rt.AI == nil {
					continue
				}
				for _, mr := range rt.AI.ModelRoutes {
					if mr.Model != "" && mr.ProviderPool != "" && !slices.Contains(modelsByPool[mr.ProviderPool], mr.Model) {
						modelsByPool[mr.ProviderPool] = append(modelsByPool[mr.ProviderPool], mr.Model)
					}
				}
			}
		}
	}
	return poolsByName, secretsByName, modelsByPool
}

// MyVirtualKeyView is a member-facing enriched summary of one personal
// VirtualKey shown on the dedicated "My Virtual Keys" page.
type MyVirtualKeyView struct {
	KeyID            string    `json:"key_id"`
	DisplayName      string    `json:"display_name,omitempty"`
	TeamID           string    `json:"team_id"`
	TeamName         string    `json:"team_name"`
	MemberID         string    `json:"member_id"`
	Role             string    `json:"role"`
	Status           string    `json:"status"`
	MaskedToken      string    `json:"masked_token"`
	HasTokenVault    bool      `json:"has_token_vault"`
	CanRotate        bool      `json:"can_rotate"`
	AllowedModels    []string  `json:"allowed_models"`
	AllowedRoutes    []string  `json:"allowed_routes"`
	EffectiveModels  []string  `json:"effective_models"`
	BaseURLPath      string    `json:"base_url_path"`
	RecommendedModel      string    `json:"recommended_model"`
	RateLimitPolicies     []string  `json:"rate_limit_policies,omitempty"`
	LifetimeBudgetMicros  *uint64   `json:"lifetime_budget_micros,omitempty"`
	UsedBudgetMicros      *int64    `json:"used_budget_micros,omitempty"`
	RemainingBudgetMicros *int64    `json:"remaining_budget_micros,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func (s *Server) computeKeyAccessMeta(
	vk domain.VirtualKey,
	poolsByName map[string]domain.ProviderPool,
	secretsByName map[string]domain.SecretMeta,
	modelsByPool map[string][]string,
) (effectiveModels []string, baseURLPath string, recModel string) {
	teamRoute := "team-" + vk.TeamID
	allowsTeamRoute := routeAllowed(vk.AllowedRoutes, teamRoute)
	allowsPlatformRoute := routeAllowed(vk.AllowedRoutes, "chat")

	var teamModels, platformModels []string
	hasTeamProvider := false
	for poolName, pool := range poolsByName {
		if len(pool.Targets) == 0 {
			continue
		}
		sec, ok := secretsByName[pool.Targets[0].CredentialSecret]
		if !ok {
			continue
		}
		var poolModels []string
		poolModels = append(poolModels, modelsByPool[poolName]...)
		for _, t := range pool.Targets {
			for _, mm := range t.Models {
				if mm.RequestedModel != "" && !slices.Contains(poolModels, mm.RequestedModel) {
					poolModels = append(poolModels, mm.RequestedModel)
				}
			}
		}
		if sec.OwnerTeamID == vk.TeamID {
			hasTeamProvider = true
			if allowsTeamRoute {
				for _, m := range poolModels {
					if modelAllowed(vk.AllowedModels, m) && !slices.Contains(teamModels, m) {
						teamModels = append(teamModels, m)
					}
				}
			}
		} else if sec.OwnerTeamID == "" && allowsPlatformRoute {
			for _, m := range poolModels {
				if modelAllowed(vk.AllowedModels, m) && !slices.Contains(platformModels, m) {
					platformModels = append(platformModels, m)
				}
			}
		}
	}

	sort.Strings(teamModels)
	sort.Strings(platformModels)
	for _, m := range teamModels {
		effectiveModels = append(effectiveModels, m)
	}
	for _, m := range platformModels {
		if !slices.Contains(effectiveModels, m) {
			effectiveModels = append(effectiveModels, m)
		}
	}

	if hasTeamProvider && allowsTeamRoute && (len(teamModels) > 0 || !allowsPlatformRoute || len(platformModels) == 0) {
		baseURLPath = "/teams/" + vk.TeamID + "/v1"
	} else {
		baseURLPath = "/v1"
	}

	if len(effectiveModels) > 0 {
		recModel = effectiveModels[0]
		for _, m := range effectiveModels {
			if strings.Contains(strings.ToLower(m), "deepseek") {
				recModel = m
				break
			}
		}
	} else {
		for _, m := range vk.AllowedModels {
			if m != "" && m != "*" && !strings.HasSuffix(m, "*") {
				recModel = m
				break
			}
		}
		if recModel == "" {
			recModel = "deepseek-chat"
		}
	}
	return effectiveModels, baseURLPath, recModel
}

func routeAllowed(allowed []string, routeName string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, pattern := range allowed {
		if pattern == "*" || pattern == routeName {
			return true
		}
	}
	return false
}

func modelAllowed(allowed []string, model string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, pattern := range allowed {
		if pattern == "*" || pattern == model {
			return true
		}
		if strings.HasSuffix(pattern, "*") && strings.HasPrefix(model, strings.TrimSuffix(pattern, "*")) {
			return true
		}
	}
	return false
}

// handleListMyVirtualKeys implements GET /api/v1/me/virtual-keys.
// It returns all personal VirtualKeys bound to the currently authenticated user
// across every team they belong to, without exposing plaintext secrets.
func (s *Server) handleListMyVirtualKeys(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	ctx := r.Context()
	teams, err := s.opts.Store.ListTeams(ctx)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	poolsByName, secretsByName, modelsByPool := s.loadProviderTopology(ctx)

	out := make([]MyVirtualKeyView, 0)
	for _, team := range teams {
		members, err := s.opts.Store.ListTeamMembers(ctx, team.TeamID)
		if err != nil {
			continue
		}
		myMembers := make(map[string]domain.TeamMember)
		for _, m := range members {
			if m.UserID == p.UserID || m.MemberID == p.Username {
				myMembers[m.MemberID] = m
			}
		}
		if len(myMembers) == 0 {
			continue
		}
		vks, err := s.opts.Store.ListVirtualKeys(ctx, team.TeamID)
		if err != nil {
			continue
		}
		for _, vk := range vks {
			mem, mine := myMembers[vk.MemberID]
			if !mine {
				continue
			}
			effModels, basePath, recModel := s.computeKeyAccessMeta(vk, poolsByName, secretsByName, modelsByPool)
			canRotate := p.IsPlatformAdmin || mem.Role == "ROLE_OWNER" || mem.Role == "ROLE_ADMIN" || mem.Role == "ROLE_MEMBER"
			teamName := team.DisplayName
			if teamName == "" {
				teamName = team.TeamID
			}
			usedPtr, remPtr := s.readVKLifetimeBudgetUsage(ctx, vk.KeyID, vk.LifetimeBudgetMicros)
			out = append(out, MyVirtualKeyView{
				KeyID:                 vk.KeyID,
				DisplayName:           vk.DisplayName,
				TeamID:                vk.TeamID,
				TeamName:              teamName,
				MemberID:              vk.MemberID,
				Role:                  mem.Role,
				Status:                vk.Status,
				MaskedToken:           vk.KeyID + ".••••••••••••",
				HasTokenVault:         vk.HasTokenVault,
				CanRotate:             canRotate,
				AllowedModels:         vk.AllowedModels,
				AllowedRoutes:         vk.AllowedRoutes,
				EffectiveModels:       effModels,
				BaseURLPath:           basePath,
				RecommendedModel:      recModel,
				RateLimitPolicies:     vk.RateLimitPolicies,
				LifetimeBudgetMicros:  vk.LifetimeBudgetMicros,
				UsedBudgetMicros:      usedPtr,
				RemainingBudgetMicros: remPtr,
				CreatedAt:             vk.CreatedAt,
				UpdatedAt:             vk.UpdatedAt,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			return out[i].Status == "STATUS_ACTIVE"
		}
		if out[i].TeamID != out[j].TeamID {
			return out[i].TeamID < out[j].TeamID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	writeJSON(w, http.StatusOK, out)
}

// handleRevealMyVirtualKey implements POST /api/v1/me/virtual-keys/{key_id}/reveal.
// Strictly allows ONLY the VirtualKey's owning team member to decrypt and view
// their personal VirtualKey from the AES-256-GCM vault.
func (s *Server) handleRevealMyVirtualKey(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	ctx := r.Context()
	vk, err := s.opts.Store.GetVirtualKey(ctx, r.PathValue("key_id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if !s.isSelfMember(ctx, p, vk.TeamID, vk.MemberID) {
		writeErr(w, http.StatusForbidden, "forbidden", "only the VirtualKey owner can reveal this key")
		return
	}
	if vk.Status != "STATUS_ACTIVE" {
		writeErr(w, http.StatusConflict, "key_disabled", "cannot reveal a disabled VirtualKey")
		return
	}
	rawToken, err := s.unsealVirtualKeyToken(vk)
	if err != nil {
		writeErr(w, http.StatusConflict, "token_unavailable", "this legacy VirtualKey has no encrypted vault entry; please rotate it to generate a retrievable key")
		return
	}

	poolsByName, secretsByName, modelsByPool := s.loadProviderTopology(ctx)
	effModels, basePath, recModel := s.computeKeyAccessMeta(*vk, poolsByName, secretsByName, modelsByPool)

	s.recordAudit(r, vk.TeamID, "virtual_key.reveal", "virtual_key", vk.KeyID, "SUCCESS")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"key_id":            vk.KeyID,
		"token":             rawToken,
		"display_name":      vk.DisplayName,
		"team_id":           vk.TeamID,
		"member_id":         vk.MemberID,
		"base_url_path":     basePath,
		"recommended_model": recModel,
		"effective_models":  effModels,
	})
}
