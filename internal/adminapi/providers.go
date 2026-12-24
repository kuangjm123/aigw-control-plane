package adminapi

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/providerprobe"
	"aigw-control-plane/internal/store"
)

// ProviderView is the unified, redacted representation of an upstream AI model
// provider (Cluster + ProviderPool + Secret + Route bindings) exposed to the
// Web Console and API clients.
type ProviderView struct {
	ID            string   `json:"id"`
	Scope         string   `json:"scope"` // PLATFORM | TEAM
	OwnerTeamID   string   `json:"owner_team_id,omitempty"`
	ProviderType  string   `json:"provider_type"`
	BaseURL       string   `json:"base_url"`
	APIStyle      string   `json:"api_style"`
	ClusterName   string   `json:"cluster_name"`
	PoolName      string   `json:"pool_name"`
	SecretName    string   `json:"secret_name"`
	SecretVersion int      `json:"secret_version"`
	SecretSHA256  string   `json:"secret_sha256,omitempty"`
	Models           []string                   `json:"models"`
	LiveModels       []providerprobe.ModelEntry `json:"live_models,omitempty"`
	RetrievalCount   int                        `json:"retrieval_count,omitempty"`
	ModelsFetchedAt  *time.Time                 `json:"models_fetched_at,omitempty"`
	ModelsFetchError string                     `json:"models_fetch_error,omitempty"`
	DroppedModels    []string                   `json:"dropped_models,omitempty"`
	IsDefault        bool                       `json:"is_default"`
	CanEdit          bool                       `json:"can_edit"`
	TeamBasePath     string                     `json:"team_base_path,omitempty"`
}

type upsertProviderRequest struct {
	ID                 string            `json:"id"`
	ProviderType       string            `json:"provider_type"`
	BaseURL            string            `json:"base_url"`
	APIStyle           string            `json:"api_style"`
	ModelsURL          string            `json:"models_url,omitempty"`
	APIKey             string            `json:"api_key,omitempty"`
	ExistingSecretName string            `json:"existing_secret_name,omitempty"`
	Headers            map[string]string `json:"headers,omitempty"`
	InsecureTLS        bool              `json:"insecure_tls,omitempty"`
	Models             []string          `json:"models"`
	SetDefault         bool              `json:"set_default"`
}

func (s *Server) ensureDefaultVKHMACSecret(ctx context.Context, actor string) (string, error) {
	secrets, err := s.opts.Store.ListSecrets(ctx)
	if err != nil {
		return "", err
	}
	var fallback string
	for _, sec := range secrets {
		if sec.Purpose == domain.PurposeVKHMAC && sec.Kind == domain.SecretKindGeneric {
			if sec.Name == "sds/vk-hmac-v1" {
				return sec.Name, nil
			}
			if fallback == "" {
				fallback = sec.Name
			}
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate default vk hmac key: %w", err)
	}
	const defaultName = "sds/vk-hmac-v1"
	keyID, nonce, ct, shaHex, err := s.opts.Keys.Encrypt(defaultName, 1, string(domain.SecretKindGeneric), raw)
	if err != nil {
		return "", err
	}
	meta := domain.SecretMeta{
		Name:        defaultName,
		Kind:        domain.SecretKindGeneric,
		Purpose:     domain.PurposeVKHMAC,
		Description: "Auto-generated platform HMAC secret for VirtualKey verification",
	}
	ver := domain.SecretVersion{
		KeyID:         keyID,
		Nonce:         nonce,
		Ciphertext:    ct,
		PayloadSHA256: shaHex,
	}
	if _, err := s.opts.Store.PutSecret(ctx, meta, ver, actor); err != nil {
		return "", err
	}
	return defaultName, nil
}

func (s *Server) handleListProviders(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	ctx := r.Context()
	pools, err := s.opts.Store.ListProviderPools(ctx)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	clusters, _ := s.opts.Store.ListClusters(ctx)
	clusterByName := make(map[string]domain.Cluster, len(clusters))
	for _, cl := range clusters {
		clusterByName[cl.Name] = cl
	}
	secrets, _ := s.opts.Store.ListSecrets(ctx)
	secretByName := make(map[string]domain.SecretMeta, len(secrets))
	for _, sec := range secrets {
		secretByName[sec.Name] = sec
	}

	defaultPoolByRoute := make(map[string]string)
	modelsByPool := make(map[string][]string)
	if rc, err := s.opts.Store.GetRouteConfig(ctx, "ai_routes"); err == nil && rc != nil {
		for _, vh := range rc.VirtualHosts {
			for _, rt := range vh.Routes {
				if rt.AI == nil {
					continue
				}
				if rt.AI.ProviderPool != "" {
					defaultPoolByRoute[rt.Name] = rt.AI.ProviderPool
				}
				for _, mr := range rt.AI.ModelRoutes {
					if mr.Model != "" && mr.ProviderPool != "" && !slices.Contains(modelsByPool[mr.ProviderPool], mr.Model) {
						modelsByPool[mr.ProviderPool] = append(modelsByPool[mr.ProviderPool], mr.Model)
					}
				}
			}
		}
	}

	out := make([]ProviderView, 0, len(pools))
	for _, pool := range pools {
		if len(pool.Targets) == 0 {
			continue
		}
		t := pool.Targets[0]
		cl := clusterByName[t.Cluster]
		sec := secretByName[t.CredentialSecret]

		scope := "PLATFORM"
		if sec.OwnerTeamID != "" {
			scope = "TEAM"
			if !p.IsPlatformAdmin && p.TeamRoles[sec.OwnerTeamID] == "" {
				continue
			}
		}

		canEdit := p.IsPlatformAdmin
		if scope == "TEAM" && !canEdit {
			role := p.TeamRoles[sec.OwnerTeamID]
			canEdit = role == "ROLE_OWNER" || role == "ROLE_ADMIN"
		}

		id := strings.TrimPrefix(pool.Name, "pool/")
		var teamBasePath string
		if scope == "TEAM" {
			id = strings.TrimPrefix(id, "team-"+sec.OwnerTeamID+"-")
			teamBasePath = "/teams/" + sec.OwnerTeamID + "/v1"
		}
		models := append([]string(nil), modelsByPool[pool.Name]...)
		for _, mm := range t.Models {
			if mm.RequestedModel != "" && !slices.Contains(models, mm.RequestedModel) {
				models = append(models, mm.RequestedModel)
			}
		}

		routeKey := "chat"
		if scope == "TEAM" {
			routeKey = "team-" + sec.OwnerTeamID
		}
		out = append(out, ProviderView{
			ID:            id,
			Scope:         scope,
			OwnerTeamID:   sec.OwnerTeamID,
			ProviderType:  cl.AIProvider,
			BaseURL:       cl.AIBaseURL,
			APIStyle:      cl.AIAPIStyle,
			ClusterName:   t.Cluster,
			PoolName:      pool.Name,
			SecretName:    t.CredentialSecret,
			SecretVersion: sec.ActiveVersion,
			SecretSHA256:  sec.PayloadSHA256,
			Models:        models,
			IsDefault:     pool.Name == defaultPoolByRoute[routeKey],
			CanEdit:       canEdit,
			TeamBasePath:  teamBasePath,
		})
	}

	if s.prober != nil {
		if tasks := s.buildBackgroundFetchTasks(ctx, out); len(tasks) > 0 {
			if r.URL.Query().Get("wait") == "1" {
				s.prober.FetchNewSync(ctx, providerprobe.SaveFetchTimeout, tasks)
			} else {
				s.prober.FetchNewBehind(tasks)
			}
		}
		for i := range out {
			if snap, ok := s.prober.Cache().Get(out[i].PoolName); ok {
				out[i].LiveModels = snap.Models
				out[i].RetrievalCount = snap.Retrieval
				if !snap.FetchedAt.IsZero() {
					ts := snap.FetchedAt
					out[i].ModelsFetchedAt = &ts
				}
				out[i].ModelsFetchError = snap.LastError
			}
		}
	}

	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUpsertPlatformProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.upsertProvider(w, r, "")
}

func (s *Server) handleUpsertTeamProvider(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.upsertProvider(w, r, teamID)
}

func (s *Server) upsertProvider(w http.ResponseWriter, r *http.Request, ownerTeamID string) {
	var req upsertProviderRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.ID = strings.ToLower(strings.TrimSpace(req.ID))
	if req.ID == "" || strings.ContainsAny(req.ID, "/ \\") {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "provider id must be non-empty and contain no slashes or spaces")
		return
	}
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	u, err := url.Parse(req.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "valid http/https base_url is required")
		return
	}
	port := uint32(443)
	if u.Scheme == "http" {
		port = 80
	}
	if u.Port() != "" {
		pNum, err := strconv.Atoi(u.Port())
		if err != nil || pNum <= 0 || pNum > 65535 {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", "invalid port in base_url")
			return
		}
		port = uint32(pNum)
	}
	if req.ProviderType == "" {
		req.ProviderType = req.ID
	}
	if req.APIStyle == "" {
		req.APIStyle = "API_STYLE_OPENAI_CHAT_COMPLETIONS"
	}

	ctx := r.Context()
	actor := actorName(r)

	var clName, poolName, defaultSecretName string
	if ownerTeamID == "" {
		clName = req.ID + "-prod"
		poolName = "pool/" + req.ID
		defaultSecretName = "sds/" + req.ID + "-k1"
	} else {
		clName = "team-" + ownerTeamID + "-" + req.ID
		poolName = "pool/team-" + ownerTeamID + "-" + req.ID
		defaultSecretName = "sds/team-" + ownerTeamID + "-" + req.ID
	}

	existingPool, existingPoolErr := s.opts.Store.GetProviderPool(ctx, poolName)
	wasNew := existingPoolErr != nil || existingPool == nil || len(existingPool.Targets) == 0
	keyChanged := strings.TrimSpace(req.APIKey) != ""
	baseChanged := false
	if !wasNew {
		if oldCl, err := s.opts.Store.GetCluster(ctx, existingPool.Targets[0].Cluster); err == nil && oldCl != nil {
			baseChanged = oldCl.AIBaseURL != req.BaseURL || oldCl.AIAPIStyle != req.APIStyle
		}
	}

	secretName := strings.TrimSpace(req.ExistingSecretName)
	if secretName != "" {
		existing, err := s.opts.Store.GetSecret(ctx, secretName)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", fmt.Sprintf("secret %q not found", secretName))
			return
		}
		if existing.OwnerTeamID != ownerTeamID {
			writeErr(w, http.StatusForbidden, "forbidden", "cannot bind a secret owned by platform or another team")
			return
		}
		if existing.Kind != domain.SecretKindGeneric {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", "credential secret must have kind GENERIC")
			return
		}
	} else if !wasNew {
		secretName = existingPool.Targets[0].CredentialSecret
		if sec, sErr := s.opts.Store.GetSecret(ctx, secretName); sErr == nil && sec.OwnerTeamID != ownerTeamID {
			writeErr(w, http.StatusForbidden, "forbidden", "existing pool secret belongs to another owner")
			return
		}
	} else {
		secretName = defaultSecretName
	}

	cl := domain.Cluster{
		Name:                clName,
		DiscoveryType:       "STRICT_DNS",
		LBPolicy:            "ROUND_ROBIN",
		ConnectTimeoutMs:    5000,
		MaxConnections:      1024,
		TLSEnabled:          u.Scheme == "https",
		TLSSNI:              u.Hostname(),
		AIProvider:          req.ProviderType,
		AIBaseURL:           req.BaseURL,
		AIAPIStyle:          req.APIStyle,
		AISupportsStreaming: true,
		Endpoints: []domain.Endpoint{{
			Address: u.Hostname(),
			Port:    port,
			Weight:  1,
			Enabled: true,
		}},
		Source: "UI_API",
	}
	// Validate cluster (SSRF / domain allowlist / style) before persisting any secret
	// so invalid provider submissions never leave orphaned secrets behind.
	if err := s.opts.Validator.ValidateCluster(ctx, cl); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	var savedSecret *domain.SecretMeta
	if strings.TrimSpace(req.APIKey) != "" {
		nextVer := 1
		if existing, err := s.opts.Store.GetSecret(ctx, secretName); err == nil {
			if existing.OwnerTeamID != ownerTeamID {
				writeErr(w, http.StatusForbidden, "forbidden", "secret name is already owned by platform or another team")
				return
			}
			nextVer = existing.ActiveVersion + 1
		}
		keyID, nonce, ct, shaHex, err := s.opts.Keys.Encrypt(secretName, nextVer, string(domain.SecretKindGeneric), []byte(strings.TrimSpace(req.APIKey)))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "encrypt_failed", err.Error())
			return
		}
		meta := domain.SecretMeta{
			Name:        secretName,
			Kind:        domain.SecretKindGeneric,
			Purpose:     domain.PurposeProviderCredential,
			OwnerTeamID: ownerTeamID,
			Description: fmt.Sprintf("API key for %s (%s)", req.ID, req.BaseURL),
		}
		ver := domain.SecretVersion{
			KeyID:         keyID,
			Nonce:         nonce,
			Ciphertext:    ct,
			PayloadSHA256: shaHex,
		}
		savedSecret, err = s.opts.Store.PutSecret(ctx, meta, ver, actor)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
	} else {
		existing, err := s.opts.Store.GetSecret(ctx, secretName)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", "api_key is required when creating a new provider")
			return
		}
		if existing.OwnerTeamID != ownerTeamID {
			writeErr(w, http.StatusForbidden, "forbidden", "secret belongs to platform or another team")
			return
		}
		savedSecret = existing
	}

	if _, err := s.opts.Store.UpsertCluster(ctx, cl, actor); err != nil {
		writeStoreErr(w, err)
		return
	}

	cleanModels := make([]string, 0, len(req.Models))
	for _, m := range req.Models {
		m = strings.TrimSpace(m)
		if m != "" && !slices.Contains(cleanModels, m) {
			cleanModels = append(cleanModels, m)
		}
	}
	pool := domain.ProviderPool{
		Name:      poolName,
		Selection: "TARGET_SELECTION_WEIGHTED_ROUND_ROBIN",
		Targets: []domain.ProviderTarget{{
			Name:             "k1",
			Cluster:          clName,
			CredentialSecret: secretName,
			Weight:           100,
			Enabled:          true,
		}},
		Source: "UI_API",
	}
	if err := s.opts.Validator.ValidateProviderPool(ctx, pool); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	if _, err := s.opts.Store.UpsertProviderPool(ctx, pool, actor); err != nil {
		writeStoreErr(w, err)
		return
	}

	isDefault, err := s.mergeProviderIntoRoutes(ctx, ownerTeamID, req.ID, poolName, cleanModels, req.SetDefault, actor)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	// Flow 3: Post-save short-timeout (8s) synchronous auto-fetch on create or
	// key/base change. Errors never fail or block the save response.
	var (
		liveModels       []providerprobe.ModelEntry
		retrievalCount   int
		modelsFetchedAt  *time.Time
		modelsFetchError string
		droppedModels    []string
	)
	if s.prober != nil {
		if wasNew || keyChanged || baseChanged {
			plainKey := providerprobe.FirstKey(req.APIKey)
			if plainKey == "" {
				if dec, _, _, dErr := s.decryptOwnedSecret(ctx, ownerTeamID, secretName); dErr == nil {
					plainKey = providerprobe.FirstKey(dec)
				}
			}
			fetchCtx, fetchCancel := context.WithTimeout(ctx, providerprobe.SaveFetchTimeout)
			listRes, fetchErr := s.prober.ListModels(fetchCtx, providerprobe.Draft{
				ID:           req.ID,
				ProviderType: cl.AIProvider,
				BaseURL:      cl.AIBaseURL,
				APIStyle:     cl.AIAPIStyle,
				ModelsURL:    strings.TrimSpace(req.ModelsURL),
				APIKey:       plainKey,
				Headers:      req.Headers,
				InsecureTLS:  req.InsecureTLS,
			})
			fetchCancel()
			if fetchErr != nil {
				s.prober.Cache().RecordFailure(poolName, fetchErr)
				modelsFetchError = fetchErr.Error()
			} else {
				before, snap := s.prober.Cache().SaveLiveSides(poolName, listRes)
				s.ingestUpstreamModelPricing(req.ID, snap.Models)
				liveModels = snap.Models
				retrievalCount = snap.Retrieval
				if !snap.FetchedAt.IsZero() {
					ts := snap.FetchedAt
					modelsFetchedAt = &ts
				}
				hadEmpty := len(cleanModels) == 0
				updatedModels, dropped := providerprobe.DropGonePicks(before, snap.Models, cleanModels)
				droppedModels = dropped
				if len(updatedModels) == 0 && len(snap.Models) > 0 {
					for _, m := range snap.Models {
						updatedModels = append(updatedModels, m.ID)
					}
				}
				if len(dropped) > 0 || (hadEmpty && len(updatedModels) > 0) {
					cleanModels = updatedModels
					if def, mErr := s.mergeProviderIntoRoutes(ctx, ownerTeamID, req.ID, poolName, cleanModels, req.SetDefault, actor); mErr == nil {
						isDefault = def
					}
				}
			}
		} else if snap, ok := s.prober.Cache().Get(poolName); ok {
			liveModels = snap.Models
			retrievalCount = snap.Retrieval
			if !snap.FetchedAt.IsZero() {
				ts := snap.FetchedAt
				modelsFetchedAt = &ts
			}
			modelsFetchError = snap.LastError
		}
	}

	s.recordAudit(r, ownerTeamID, "provider.upsert", "provider", poolName, "SUCCESS")
	scope := "PLATFORM"
	var teamBasePath string
	if ownerTeamID != "" {
		scope = "TEAM"
		teamBasePath = "/teams/" + ownerTeamID + "/v1"
	}
	writeJSON(w, http.StatusOK, ProviderView{
		ID:               req.ID,
		Scope:            scope,
		OwnerTeamID:      ownerTeamID,
		ProviderType:     cl.AIProvider,
		BaseURL:          cl.AIBaseURL,
		APIStyle:         cl.AIAPIStyle,
		ClusterName:      clName,
		PoolName:         poolName,
		SecretName:       secretName,
		SecretVersion:    savedSecret.ActiveVersion,
		SecretSHA256:     savedSecret.PayloadSHA256,
		Models:           cleanModels,
		LiveModels:       liveModels,
		RetrievalCount:   retrievalCount,
		ModelsFetchedAt:  modelsFetchedAt,
		ModelsFetchError: modelsFetchError,
		DroppedModels:    droppedModels,
		IsDefault:        isDefault,
		CanEdit:          true,
		TeamBasePath:     teamBasePath,
	})
}

func (s *Server) mergeProviderIntoRoutes(ctx context.Context, ownerTeamID, id, poolName string, models []string, setDefault bool, actor string) (bool, error) {
	rc, err := s.opts.Store.GetRouteConfig(ctx, "ai_routes")
	var routeCfg domain.RouteConfig
	if err != nil || rc == nil {
		routeCfg = domain.RouteConfig{
			Name: "ai_routes",
			VirtualHosts: []domain.VirtualHost{{
				Name:    "default",
				Domains: []string{"*"},
			}},
			Source: "UI_API",
		}
	} else {
		routeCfg = *rc
		if len(routeCfg.VirtualHosts) == 0 {
			routeCfg.VirtualHosts = []domain.VirtualHost{{Name: "default", Domains: []string{"*"}}}
		}
	}

	vh := &routeCfg.VirtualHosts[0]

	if ownerTeamID == "" {
		// Platform-scoped provider: maintain shared /v1 "chat" route.
		chatIdx := -1
		for i := range vh.Routes {
			if vh.Routes[i].Name == "chat" {
				chatIdx = i
				break
			}
		}
		if chatIdx < 0 {
			vh.Routes = append(vh.Routes, domain.Route{
				Name:  "chat",
				Match: domain.RouteMatch{Prefix: "/v1"},
				AI: &domain.AIRouteExtension{
					ProviderPool:   poolName,
					AllowStreaming: true,
				},
			})
			chatIdx = len(vh.Routes) - 1
		}

		chatRt := &vh.Routes[chatIdx]
		if chatRt.Match.Prefix == "" || chatRt.Match.Prefix == "/v1/chat/completions" {
			chatRt.Match.Prefix = "/v1"
		}
		if chatRt.AI == nil {
			chatRt.AI = &domain.AIRouteExtension{AllowStreaming: true}
		}
		chatRt.AI.AllowStreaming = true
		if setDefault || chatRt.AI.ProviderPool == "" {
			chatRt.AI.ProviderPool = poolName
		}

		kept := make([]domain.ModelRoute, 0, len(chatRt.AI.ModelRoutes)+len(models))
		for _, mr := range chatRt.AI.ModelRoutes {
			if mr.ProviderPool == poolName || slices.Contains(models, mr.Model) {
				continue
			}
			kept = append(kept, mr)
		}
		for _, m := range models {
			kept = append(kept, domain.ModelRoute{Model: m, ProviderPool: poolName})
		}
		chatRt.AI.ModelRoutes = kept
	} else {
		// Team-scoped BYOK provider: strictly isolated on dedicated /teams/<team>/v1
		// route. Never merge into global /v1 "chat" route so other teams cannot
		// consume this team's private API key.
		teamRouteName := "team-" + ownerTeamID
		teamPrefix := "/teams/" + ownerTeamID + "/v1"
		teamIdx := -1
		for i := range vh.Routes {
			if vh.Routes[i].Name == teamRouteName {
				teamIdx = i
				break
			}
		}
		if teamIdx < 0 {
			teamRt := domain.Route{
				Name:          teamRouteName,
				Match:         domain.RouteMatch{Prefix: teamPrefix},
				PrefixRewrite: "/v1",
				AI: &domain.AIRouteExtension{
					ProviderPool:   poolName,
					AllowStreaming: true,
				},
			}
			// Insert before catch-all "chat" route so specific prefix wins cleanly.
			idx := 0
			for i := range vh.Routes {
				if vh.Routes[i].Name == "chat" {
					idx = i
					break
				}
				idx = i + 1
			}
			vh.Routes = slices.Insert(vh.Routes, idx, teamRt)
			teamIdx = idx
		}
		teamRt := &vh.Routes[teamIdx]
		if teamRt.AI == nil {
			teamRt.AI = &domain.AIRouteExtension{AllowStreaming: true}
		}
		teamRt.AI.AllowStreaming = true
		if setDefault || teamRt.AI.ProviderPool == "" {
			teamRt.AI.ProviderPool = poolName
		}
		kept := make([]domain.ModelRoute, 0, len(teamRt.AI.ModelRoutes)+len(models))
		for _, mr := range teamRt.AI.ModelRoutes {
			if mr.ProviderPool == poolName || slices.Contains(models, mr.Model) {
				continue
			}
			kept = append(kept, mr)
		}
		for _, m := range models {
			kept = append(kept, domain.ModelRoute{Model: m, ProviderPool: poolName})
		}
		teamRt.AI.ModelRoutes = kept
	}

	if err := s.opts.Validator.ValidateRouteConfig(ctx, routeCfg); err != nil {
		return false, err
	}
	if _, err := s.opts.Store.UpsertRouteConfig(ctx, routeCfg, actor); err != nil {
		return false, err
	}
	isDefault := false
	targetRouteName := "chat"
	if ownerTeamID != "" {
		targetRouteName = "team-" + ownerTeamID
	}
	for _, r := range vh.Routes {
		if r.Name == targetRouteName && r.AI != nil && r.AI.ProviderPool == poolName {
			isDefault = true
			break
		}
	}
	return isDefault, nil
}

func (s *Server) handleDeletePlatformProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.deleteProvider(w, r, "", r.PathValue("id"))
}

func (s *Server) handleDeleteTeamProvider(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.deleteProvider(w, r, teamID, r.PathValue("id"))
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request, ownerTeamID, id string) {
	ctx := r.Context()
	actor := actorName(r)

	poolName := "pool/" + id
	if ownerTeamID != "" {
		poolName = "pool/team-" + ownerTeamID + "-" + id
	}
	pool, err := s.opts.Store.GetProviderPool(ctx, poolName)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	var clName, secName string
	if len(pool.Targets) > 0 {
		clName = pool.Targets[0].Cluster
		secName = pool.Targets[0].CredentialSecret
	}
	if secName != "" {
		if sec, err := s.opts.Store.GetSecret(ctx, secName); err == nil && sec.OwnerTeamID != ownerTeamID {
			writeErr(w, http.StatusForbidden, "forbidden", "cannot delete provider owned by platform or another team")
			return
		}
	}

	if rc, err := s.opts.Store.GetRouteConfig(ctx, "ai_routes"); err == nil && rc != nil && len(rc.VirtualHosts) > 0 {
		vh := &rc.VirtualHosts[0]
		legacyTeamRoute := ""
		if ownerTeamID != "" {
			legacyTeamRoute = "team-" + ownerTeamID + "-" + id
		}
		var nextRoutes []domain.Route
		for _, rt := range vh.Routes {
			if legacyTeamRoute != "" && rt.Name == legacyTeamRoute {
				continue
			}
			if rt.AI != nil {
				var nextMR []domain.ModelRoute
				for _, mr := range rt.AI.ModelRoutes {
					if mr.ProviderPool != poolName {
						nextMR = append(nextMR, mr)
					}
				}
				rt.AI.ModelRoutes = nextMR
				if rt.AI.ProviderPool == poolName {
					otherPool := ""
					if allPools, pErr := s.opts.Store.ListProviderPools(ctx); pErr == nil {
						for _, ap := range allPools {
							if ap.Name == poolName {
								continue
							}
							// Preserve tenant isolation when picking replacement default pool.
							if ownerTeamID == "" && strings.HasPrefix(ap.Name, "pool/team-") {
								continue
							}
							if ownerTeamID != "" && !strings.HasPrefix(ap.Name, "pool/team-"+ownerTeamID+"-") {
								continue
							}
							otherPool = ap.Name
							break
						}
					}
					if otherPool != "" {
						rt.AI.ProviderPool = otherPool
						nextRoutes = append(nextRoutes, rt)
					}
					continue
				}
			}
			nextRoutes = append(nextRoutes, rt)
		}
		vh.Routes = nextRoutes
		if len(vh.Routes) == 0 {
			_ = s.opts.Store.DeleteRouteConfig(ctx, "ai_routes", actor)
		} else {
			_, _ = s.opts.Store.UpsertRouteConfig(ctx, *rc, actor)
		}
	}

	if err := s.opts.Store.DeleteProviderPool(ctx, poolName, actor); err != nil && err != store.ErrNotFound {
		writeStoreErr(w, err)
		return
	}
	if clName != "" {
		if err := s.opts.Validator.CheckDeleteCluster(ctx, clName); err == nil {
			_ = s.opts.Store.DeleteCluster(ctx, clName, actor)
		}
	}
	if secName != "" {
		if err := s.opts.Validator.CheckDeleteSecret(ctx, secName); err == nil {
			_ = s.opts.Store.DeleteSecret(ctx, secName, actor)
		}
	}
	if s.prober != nil {
		s.prober.Cache().Delete(poolName)
	}
	s.recordAudit(r, ownerTeamID, "provider.delete", "provider", poolName, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}
