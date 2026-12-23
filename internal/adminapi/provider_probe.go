package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/providerprobe"
)

type providerListModelsRequest struct {
	ID                 string            `json:"id,omitempty"`
	ProviderType       string            `json:"provider_type,omitempty"`
	BaseURL            string            `json:"base_url,omitempty"`
	APIStyle           string            `json:"api_style,omitempty"`
	ModelsURL          string            `json:"models_url,omitempty"`
	ChatURL            string            `json:"chat_url,omitempty"`
	ResponsesURL       string            `json:"responses_url,omitempty"`
	AnthropicURL       string            `json:"anthropic_url,omitempty"`
	GeminiURL          string            `json:"gemini_url,omitempty"`
	OllamaURL          string            `json:"ollama_url,omitempty"`
	APIKey             string            `json:"api_key,omitempty"`
	ExistingSecretName string            `json:"existing_secret_name,omitempty"`
	Headers            map[string]string `json:"headers,omitempty"`
	InsecureTLS        bool              `json:"insecure_tls,omitempty"`
}

type providerDetectRequest struct {
	providerListModelsRequest
	Model        string   `json:"model,omitempty"`
	Picked       []string `json:"picked,omitempty"`
	DetectModels []string `json:"detect_models,omitempty"`
}

func (s *Server) handleListPlatformProviderModels(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.handleProviderListModels(w, r, "")
}

func (s *Server) handleListTeamProviderModels(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.handleProviderListModels(w, r, teamID)
}

func (s *Server) handleDetectPlatformProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.handleProviderDetect(w, r, "")
}

func (s *Server) handleDetectTeamProvider(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.handleProviderDetect(w, r, teamID)
}

func (s *Server) handleRefreshPlatformProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.handleProviderRefresh(w, r, "", r.PathValue("id"))
}

func (s *Server) handleRefreshTeamProvider(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.handleProviderRefresh(w, r, teamID, r.PathValue("id"))
}

// buildEphemeralDraft merges an unsaved form payload with any already-stored
// provider/secret in the caller's scope (never writing config or cache).
func (s *Server) buildEphemeralDraft(ctx context.Context, ownerTeamID string, req providerListModelsRequest) (providerprobe.Draft, string, int, string, error) {
	draft := providerprobe.Draft{
		ID:           strings.ToLower(strings.TrimSpace(req.ID)),
		ProviderType: strings.TrimSpace(req.ProviderType),
		BaseURL:      strings.TrimSpace(req.BaseURL),
		APIStyle:     strings.TrimSpace(req.APIStyle),
		ModelsURL:    strings.TrimSpace(req.ModelsURL),
		ChatURL:      strings.TrimSpace(req.ChatURL),
		ResponsesURL: strings.TrimSpace(req.ResponsesURL),
		AnthropicURL: strings.TrimSpace(req.AnthropicURL),
		GeminiURL:    strings.TrimSpace(req.GeminiURL),
		OllamaURL:    strings.TrimSpace(req.OllamaURL),
		APIKey:       providerprobe.FirstKey(req.APIKey),
		Headers:      req.Headers,
		InsecureTLS:  req.InsecureTLS,
	}

	var poolName string
	if draft.ID != "" {
		if ownerTeamID == "" {
			poolName = "pool/" + draft.ID
		} else {
			poolName = "pool/team-" + ownerTeamID + "-" + draft.ID
		}
	}

	// If editing an existing provider, fill missing BaseURL/APIStyle/Secret from stored record.
	secretName := strings.TrimSpace(req.ExistingSecretName)
	if poolName != "" {
		if pool, err := s.opts.Store.GetProviderPool(ctx, poolName); err == nil && len(pool.Targets) > 0 {
			t := pool.Targets[0]
			if secretName == "" {
				secretName = t.CredentialSecret
			}
			if cl, err := s.opts.Store.GetCluster(ctx, t.Cluster); err == nil && cl != nil {
				if draft.BaseURL == "" {
					draft.BaseURL = cl.AIBaseURL
				}
				if draft.APIStyle == "" {
					draft.APIStyle = cl.AIAPIStyle
				}
				if draft.ProviderType == "" {
					draft.ProviderType = cl.AIProvider
				}
			}
		}
	}

	// Reuse stored encrypted key only if caller did not type a fresh key and owns the secret.
	if draft.APIKey == "" && secretName != "" {
		plain, code, errCode, err := s.decryptOwnedSecret(ctx, ownerTeamID, secretName)
		if err != nil {
			return draft, poolName, code, errCode, err
		}
		draft.APIKey = providerprobe.FirstKey(plain)
	}

	return draft, poolName, 0, "", nil
}

func (s *Server) decryptOwnedSecret(ctx context.Context, ownerTeamID, secretName string) (string, int, string, error) {
	meta, err := s.opts.Store.GetSecret(ctx, secretName)
	if err != nil {
		return "", http.StatusUnprocessableEntity, "validation_error", fmt.Errorf("secret %q not found", secretName)
	}
	if meta.OwnerTeamID != ownerTeamID {
		return "", http.StatusForbidden, "forbidden", fmt.Errorf("cannot access secret %q outside your scope", secretName)
	}
	if meta.Kind != domain.SecretKindGeneric {
		return "", http.StatusUnprocessableEntity, "validation_error", fmt.Errorf("secret %q must be GENERIC", secretName)
	}
	if s.opts.Keys == nil {
		return "", http.StatusServiceUnavailable, "kms_unavailable", fmt.Errorf("master key ring unavailable")
	}
	bundle, err := s.opts.Store.LoadFullBundle(ctx)
	if err != nil {
		return "", http.StatusInternalServerError, "store_error", err
	}
	ver, ok := bundle.SecretVersions[secretName]
	if !ok {
		return "", http.StatusUnprocessableEntity, "validation_error", fmt.Errorf("active version for secret %q not found", secretName)
	}
	plain, err := s.opts.Keys.Decrypt(meta.Name, ver.Version, string(meta.Kind), ver.KeyID, ver.Nonce, ver.Ciphertext)
	if err != nil {
		return "", http.StatusInternalServerError, "decrypt_failed", fmt.Errorf("decrypt secret %q: %w", secretName, err)
	}
	return strings.TrimSpace(string(plain)), 0, "", nil
}

// handleProviderListModels implements Flow 1: POST .../providers/list (side-effect-free).
func (s *Server) handleProviderListModels(w http.ResponseWriter, r *http.Request, ownerTeamID string) {
	var req providerListModelsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	draft, _, code, errCode, err := s.buildEphemeralDraft(r.Context(), ownerTeamID, req)
	if err != nil {
		writeErr(w, code, errCode, err.Error())
		return
	}
	if !draft.HasAnyURL() {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "at least one base_url, protocol URL, or models_url is required")
		return
	}
	res, err := s.prober.ListModels(r.Context(), draft)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "upstream_fetch_failed", err.Error())
		return
	}
	if res.Models == nil {
		res.Models = []providerprobe.ModelEntry{}
	}
	writeJSON(w, http.StatusOK, res)
}

// handleProviderDetect implements Flow 2: POST .../providers/detect (Mode A & Mode B).
func (s *Server) handleProviderDetect(w http.ResponseWriter, r *http.Request, ownerTeamID string) {
	var req providerDetectRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	draft, poolName, code, errCode, err := s.buildEphemeralDraft(r.Context(), ownerTeamID, req.providerListModelsRequest)
	if err != nil {
		writeErr(w, code, errCode, err.Error())
		return
	}
	if !draft.HasAnyURL() {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "at least one base_url or protocol URL is required")
		return
	}

	var cachedModels []string
	if poolName != "" {
		if snap, ok := s.prober.Cache().Get(poolName); ok {
			for _, m := range snap.Models {
				cachedModels = append(cachedModels, m.ID)
			}
		}
	}

	res, err := s.prober.Detect(r.Context(), draft, providerprobe.DetectRequest{
		Model:        req.Model,
		Picked:       req.Picked,
		DetectModels: req.DetectModels,
		CachedModels: cachedModels,
	})
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "detect_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleProviderRefresh implements manual Refresh for a persisted provider
// (Refetch + SaveLiveSides + DropGonePicks + route sync).
func (s *Server) handleProviderRefresh(w http.ResponseWriter, r *http.Request, ownerTeamID, id string) {
	ctx := r.Context()
	id = strings.ToLower(strings.TrimSpace(id))
	poolName := "pool/" + id
	if ownerTeamID != "" {
		poolName = "pool/team-" + ownerTeamID + "-" + id
	}
	pool, err := s.opts.Store.GetProviderPool(ctx, poolName)
	if err != nil || len(pool.Targets) == 0 {
		writeStoreErr(w, err)
		return
	}
	t := pool.Targets[0]
	cl, err := s.opts.Store.GetCluster(ctx, t.Cluster)
	if err != nil || cl == nil {
		writeStoreErr(w, err)
		return
	}
	plainKey, code, errCode, err := s.decryptOwnedSecret(ctx, ownerTeamID, t.CredentialSecret)
	if err != nil {
		writeErr(w, code, errCode, err.Error())
		return
	}

	var refreshReq struct {
		ModelsURL   string            `json:"models_url,omitempty"`
		Headers     map[string]string `json:"headers,omitempty"`
		InsecureTLS bool              `json:"insecure_tls,omitempty"`
	}
	_ = decodeJSON(r, &refreshReq)

	draft := providerprobe.Draft{
		ID:           id,
		ProviderType: cl.AIProvider,
		BaseURL:      cl.AIBaseURL,
		APIStyle:     cl.AIAPIStyle,
		ModelsURL:    strings.TrimSpace(refreshReq.ModelsURL),
		Headers:      refreshReq.Headers,
		InsecureTLS:  refreshReq.InsecureTLS,
		APIKey:       providerprobe.FirstKey(plainKey),
	}

	fCtx, cancel := context.WithTimeout(ctx, providerprobe.SaveFetchTimeout)
	defer cancel()
	res, err := s.prober.ListModels(fCtx, draft)
	if err != nil {
		s.prober.Cache().RecordFailure(poolName, err)
		writeErr(w, http.StatusBadGateway, "upstream_fetch_failed", err.Error())
		return
	}

	before, snap := s.prober.Cache().SaveLiveSides(poolName, res)
	s.ingestUpstreamModelPricing(id, snap.Models)
	currentModels := s.currentPoolRouteModels(ctx, poolName)
	updatedModels, dropped := providerprobe.DropGonePicks(before, snap.Models, currentModels)
	if len(updatedModels) == 0 && len(snap.Models) > 0 {
		for _, m := range snap.Models {
			updatedModels = append(updatedModels, m.ID)
		}
	}
	if len(dropped) > 0 || (len(currentModels) == 0 && len(updatedModels) > 0) {
		_, _ = s.mergeProviderIntoRoutes(ctx, ownerTeamID, id, poolName, updatedModels, false, actorName(r))
	}

	s.recordAudit(r, ownerTeamID, "provider.refresh_models", "provider", poolName, "SUCCESS")
	writeJSON(w, http.StatusOK, map[string]any{
		"pool_name":       poolName,
		"models":          snap.Models,
		"retrieval":       snap.Retrieval,
		"dropped_models":  dropped,
		"active_models":   updatedModels,
		"fetched_at":      snap.FetchedAt,
	})
}

func (s *Server) currentPoolRouteModels(ctx context.Context, poolName string) []string {
	rc, err := s.opts.Store.GetRouteConfig(ctx, "ai_routes")
	if err != nil || rc == nil {
		return nil
	}
	var out []string
	for _, vh := range rc.VirtualHosts {
		for _, rt := range vh.Routes {
			if rt.AI == nil {
				continue
			}
			for _, mr := range rt.AI.ModelRoutes {
				if mr.ProviderPool == poolName && mr.Model != "" {
					out = append(out, mr.Model)
				}
			}
		}
	}
	return providerprobe.DedupeStrings(out)
}

func (s *Server) buildBackgroundFetchTasks(ctx context.Context, views []ProviderView) []providerprobe.FetchTask {
	if s.prober == nil || s.opts.Keys == nil || len(views) == 0 {
		return nil
	}
	now := time.Now().UTC()
	var needKeys []ProviderView
	for _, pv := range views {
		if pv.BaseURL != "" && pv.SecretName != "" && s.prober.Cache().NeedsBackgroundFetch(pv.PoolName, now) {
			needKeys = append(needKeys, pv)
		}
	}
	if len(needKeys) == 0 {
		return nil
	}
	bundle, err := s.opts.Store.LoadFullBundle(ctx)
	if err != nil {
		return nil
	}
	metaByName := make(map[string]domain.SecretMeta, len(bundle.Secrets))
	for _, m := range bundle.Secrets {
		metaByName[m.Name] = m
	}

	tasks := make([]providerprobe.FetchTask, 0, len(needKeys))
	for _, pv := range needKeys {
		meta, ok := metaByName[pv.SecretName]
		if !ok || meta.Kind != domain.SecretKindGeneric {
			continue
		}
		ver, ok := bundle.SecretVersions[pv.SecretName]
		if !ok {
			continue
		}
		plain, err := s.opts.Keys.Decrypt(meta.Name, ver.Version, string(meta.Kind), ver.KeyID, ver.Nonce, ver.Ciphertext)
		if err != nil {
			continue
		}
		pvCopy := pv
		tasks = append(tasks, providerprobe.FetchTask{
			Key: pvCopy.PoolName,
			Draft: providerprobe.Draft{
				ID:           pvCopy.ID,
				ProviderType: pvCopy.ProviderType,
				BaseURL:      pvCopy.BaseURL,
				APIStyle:     pvCopy.APIStyle,
				APIKey:       providerprobe.FirstKey(string(plain)),
			},
			OnFetched: func(fCtx context.Context, before map[string]struct{}, snap providerprobe.LiveSnapshot) {
				s.ingestUpstreamModelPricing(pvCopy.ID, snap.Models)
				cur := s.currentPoolRouteModels(fCtx, pvCopy.PoolName)
				updated, dropped := providerprobe.DropGonePicks(before, snap.Models, cur)
				if len(updated) == 0 && len(snap.Models) > 0 {
					for _, m := range snap.Models {
						updated = append(updated, m.ID)
					}
				}
				if len(dropped) > 0 || (len(cur) == 0 && len(updated) > 0) {
					_, _ = s.mergeProviderIntoRoutes(fCtx, pvCopy.OwnerTeamID, pvCopy.ID, pvCopy.PoolName, updated, false, "auto-fetch")
				}
			},
		})
	}
	return tasks
}
