package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-voy/pkg/routegroup"
	rgruntime "go-voy/pkg/routegroup/runtime"
	"go-voy/pkg/routes"

	"aigw-control-plane/internal/store"
)

func (s *Server) handleListRouteStrategies(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, routes.List())
}

func (s *Server) handleListRouteGroupTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, routegroup.BuiltInTemplates())
}

func (s *Server) handleDraftRouteGroup(w http.ResponseWriter, r *http.Request) {
	var req routegroup.DraftRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Prompt) == "" {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "prompt is required")
		return
	}
	if len(req.AvailableModels) == 0 {
		sources, _ := s.collectRouteGroupSources(r.Context(), req.TeamID)
		seen := make(map[string]struct{}, len(sources))
		for _, src := range sources {
			if src.Provider == "" || src.Model == "" || src.Model == "*" {
				continue
			}
			ref := src.Provider + "/" + src.Model
			if _, dup := seen[ref]; !dup {
				seen[ref] = struct{}{}
				req.AvailableModels = append(req.AvailableModels, ref)
			}
		}
		sort.Strings(req.AvailableModels)
	}
	writeJSON(w, http.StatusOK, routegroup.DraftFromNaturalLanguage(req))
}

func (s *Server) handleListRouteGroups(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	teamFilter := strings.TrimSpace(r.URL.Query().Get("team_id"))
	if teamFilter != "" && (p == nil || !p.CanAccessTeam(teamFilter)) {
		writeErr(w, http.StatusForbidden, "forbidden", "no access to team route groups")
		return
	}
	all, err := s.opts.Store.ListRouteGroups(r.Context(), teamFilter)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	var visible []routegroup.Group
	for _, g := range all {
		if g.TeamID == "" || (p != nil && p.CanAccessTeam(g.TeamID)) {
			visible = append(visible, g)
		}
	}
	if visible == nil {
		visible = []routegroup.Group{}
	}
	writeJSON(w, http.StatusOK, visible)
}

func (s *Server) handleListTeamRouteGroups(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID); !ok {
		return
	}
	items, err := s.opts.Store.ListRouteGroups(r.Context(), teamID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if items == nil {
		items = []routegroup.Group{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGetPlatformRouteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	teamID := strings.TrimSpace(r.URL.Query().Get("team_id"))
	if teamID != "" {
		if _, ok := requireTeamAccess(w, r, teamID); !ok {
			return
		}
	}
	g, err := s.opts.Store.GetRouteGroup(r.Context(), teamID, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleUpsertPlatformRouteGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.upsertRouteGroup(w, r, "", r.PathValue("id"))
}

func (s *Server) handleUpsertTeamRouteGroup(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.upsertRouteGroup(w, r, teamID, r.PathValue("id"))
}

func (s *Server) upsertRouteGroup(w http.ResponseWriter, r *http.Request, teamID, pathID string) {
	var payload struct {
		routegroup.Group
		Summary string `json:"summary,omitempty"`
	}
	if err := decodeJSON(r, &payload); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	g := payload.Group
	if pathID != "" {
		g.ID = pathID
	}
	if teamID != "" {
		g.TeamID = teamID
	}
	if err := routegroup.ValidateGroup(&g); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertRouteGroup(r.Context(), g, actorName(r), payload.Summary)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "route_group_save_failed", err.Error())
		return
	}
	if s.opts.XDS != nil {
		_ = s.opts.XDS.Reload(r.Context())
	}
	s.recordAudit(r, g.TeamID, "route_group.upsert", "route_group", g.ID, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeletePlatformRouteGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	teamID := strings.TrimSpace(r.URL.Query().Get("team_id"))
	s.deleteRouteGroup(w, r, teamID, r.PathValue("id"))
}

func (s *Server) handleDeleteTeamRouteGroup(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.deleteRouteGroup(w, r, teamID, r.PathValue("id"))
}

func (s *Server) deleteRouteGroup(w http.ResponseWriter, r *http.Request, teamID, id string) {
	if err := s.opts.Store.DeleteRouteGroup(r.Context(), teamID, id, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	if s.opts.XDS != nil {
		_ = s.opts.XDS.Reload(r.Context())
	}
	s.recordAudit(r, teamID, "route_group.delete", "route_group", id, "SUCCESS")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleQuickUpdatePlatformRouteGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.quickUpdateRouteGroup(w, r, strings.TrimSpace(r.URL.Query().Get("team_id")), r.PathValue("id"))
}

func (s *Server) handleQuickUpdateTeamRouteGroup(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.quickUpdateRouteGroup(w, r, teamID, r.PathValue("id"))
}

// quickUpdateRouteGroup updates runtime-only toggles (disabled/pinned/pick/first)
// without polluting Git-style configuration history (thanks to SameVersion).
func (s *Server) quickUpdateRouteGroup(w http.ResponseWriter, r *http.Request, teamID, id string) {
	g, err := s.opts.Store.GetRouteGroup(r.Context(), teamID, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	var patch struct {
		Disabled *bool   `json:"disabled,omitempty"`
		Pinned   *bool   `json:"pinned,omitempty"`
		Pick     *string `json:"pick,omitempty"`
		First    *string `json:"first,omitempty"`
	}
	if err := decodeJSON(r, &patch); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if patch.Disabled != nil {
		g.Disabled = *patch.Disabled
	}
	if patch.Pinned != nil {
		g.Pinned = *patch.Pinned
	}
	if patch.Pick != nil {
		g.Pick = strings.TrimSpace(*patch.Pick)
	}
	if patch.First != nil {
		g.First = strings.TrimSpace(*patch.First)
	}
	saved, err := s.opts.Store.UpsertRouteGroup(r.Context(), *g, actorName(r), "quick update")
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if s.opts.XDS != nil {
		_ = s.opts.XDS.Reload(r.Context())
	}
	s.recordAudit(r, teamID, "route_group.quick", "route_group", id, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

// handlePlanRouteGroup executes side-effect-free Dry-Run preview via routes.Peek.
func (s *Server) handlePlanRouteGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Draft        *routegroup.Group `json:"draft,omitempty"`
		GroupID      string            `json:"group_id,omitempty"`
		TeamID       string            `json:"team_id,omitempty"`
		OccurredAt   string            `json:"occurred_at,omitempty"`
		Agent        string            `json:"agent,omitempty"`
		Folder       string            `json:"folder,omitempty"`
		PromptTokens int64             `json:"prompt_tokens,omitempty"`
		HasImage     bool              `json:"has_image,omitempty"`
		HasTools     bool              `json:"has_tools,omitempty"`
		Compact      bool              `json:"compact,omitempty"`
		UserText     string            `json:"user_text,omitempty"`
		Intent       string            `json:"intent,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	var target *routegroup.Group
	if req.Draft != nil {
		cp := req.Draft.Clone()
		if cp.ID == "" {
			cp.ID = "preview"
		}
		target = &cp
	} else if req.GroupID != "" {
		loaded, err := s.opts.Store.GetRouteGroup(r.Context(), req.TeamID, req.GroupID)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		target = loaded
	} else {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "draft or group_id is required")
		return
	}
	if err := routegroup.ValidateGroup(target); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	now := time.Now().UTC()
	if ts := strings.TrimSpace(req.OccurredAt); ts != "" {
		parsed, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", "occurred_at must be RFC3339")
			return
		}
		now = parsed
	}

	teamScope := target.TeamID
	if teamScope == "" {
		teamScope = req.TeamID
	}
	allGroups, _ := s.loadRouteGroupMap(r.Context(), teamScope)
	allGroups[target.ID] = target
	sources, _ := s.collectRouteGroupSources(r.Context(), teamScope)

	eng := rgruntime.NewEngine(rgruntime.Options{Pricing: s.opts.Pricing})
	res := eng.DryRun(r.Context(), target, allGroups, sources, routegroup.MatchInput{
		Now:          now,
		Agent:        req.Agent,
		Folder:       req.Folder,
		PromptTokens: req.PromptTokens,
		HasImage:     req.HasImage,
		HasTools:     req.HasTools,
		Compact:      req.Compact,
		UserText:     req.UserText,
		Intent:       req.Intent,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListRouteTraces(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	teamID := strings.TrimSpace(r.URL.Query().Get("team_id"))
	groupID := strings.TrimSpace(r.URL.Query().Get("group_id"))
	afterSeq, _ := strconv.ParseUint(strings.TrimSpace(r.URL.Query().Get("after_seq")), 10, 64)
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	if teamID != "" && (p == nil || !p.CanAccessTeam(teamID)) {
		writeErr(w, http.StatusForbidden, "forbidden", "no access to team traces")
		return
	}

	// Prefer live TraceHub ring for incremental polling; fall back to ConfigStore history when after_seq == 0.
	items := s.opts.TraceHub.Snapshot(teamID, groupID, afterSeq)
	if len(items) == 0 && afterSeq == 0 {
		stored, err := s.opts.Store.ListRouteTraces(r.Context(), teamID, groupID, time.Now().UTC().Add(-7*24*time.Hour), limit)
		if err == nil {
			items = stored
		}
	}
	if items == nil {
		items = []routegroup.RouteTrace{}
	}
	writeJSON(w, http.StatusOK, items)
}

// handleStreamRouteTraces streams Live Trace events over Server-Sent Events (SSE).
func (s *Server) handleStreamRouteTraces(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	teamID := strings.TrimSpace(r.URL.Query().Get("team_id"))
	groupID := strings.TrimSpace(r.URL.Query().Get("group_id"))
	afterSeq, _ := strconv.ParseUint(strings.TrimSpace(r.URL.Query().Get("after_seq")), 10, 64)
	if teamID != "" && (p == nil || !p.CanAccessTeam(teamID)) {
		writeErr(w, http.StatusForbidden, "forbidden", "no access to team traces")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support SSE flushing")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	ch, unsub := s.opts.TraceHub.Subscribe()
	defer unsub()

	sendEvent := func(tr routegroup.RouteTrace) {
		raw, err := json.Marshal(tr)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "id: %d\nevent: trace\ndata: %s\n\n", tr.Seq, string(raw))
		flusher.Flush()
	}

	// Send initial backlog after afterSeq
	for _, tr := range s.opts.TraceHub.Snapshot(teamID, groupID, afterSeq) {
		sendEvent(tr)
	}

	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepAlive.C:
			_, _ = fmt.Fprint(w, ": keep-alive\n\n")
			flusher.Flush()
		case tr, open := <-ch:
			if !open {
				return
			}
			if teamID != "" && tr.TeamID != "" && tr.TeamID != teamID {
				continue
			}
			if groupID != "" && tr.GroupID != groupID {
				continue
			}
			sendEvent(tr)
		}
	}
}

func (s *Server) handleReplayPlatformRouteGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.replayRouteGroup(w, r, strings.TrimSpace(r.URL.Query().Get("team_id")), r.PathValue("id"))
}

func (s *Server) handleReplayTeamRouteGroup(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.replayRouteGroup(w, r, teamID, r.PathValue("id"))
}

func (s *Server) replayRouteGroup(w http.ResponseWriter, r *http.Request, teamID, id string) {
	var body struct {
		Draft *routegroup.Group `json:"draft,omitempty"`
		Days  int               `json:"days,omitempty"`
		Limit int               `json:"limit,omitempty"`
	}
	_ = decodeJSON(r, &body)

	var draft *routegroup.Group
	if body.Draft != nil {
		cp := body.Draft.Clone()
		if cp.ID == "" {
			cp.ID = id
		}
		draft = &cp
	} else {
		loaded, err := s.opts.Store.GetRouteGroup(r.Context(), teamID, id)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		draft = loaded
	}
	if err := routegroup.ValidateGroup(draft); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}

	days := body.Days
	if days <= 0 || days > 7 {
		days = 7
	}
	limit := body.Limit
	if limit <= 0 || limit > 300 {
		limit = 300
	}

	since := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
	traces, err := s.opts.Store.ListRouteTraces(r.Context(), teamID, id, since, limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	allGroups, _ := s.loadRouteGroupMap(r.Context(), teamID)
	allGroups[draft.ID] = draft
	sources, _ := s.collectRouteGroupSources(r.Context(), teamID)

	eng := rgruntime.NewEngine(rgruntime.Options{Pricing: s.opts.Pricing})
	result := eng.Replay(r.Context(), draft, allGroups, sources, traces)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleListPlatformRouteGroupHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.listRouteGroupHistory(w, r, strings.TrimSpace(r.URL.Query().Get("team_id")), r.PathValue("id"))
}

func (s *Server) handleListTeamRouteGroupHistory(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID); !ok {
		return
	}
	s.listRouteGroupHistory(w, r, teamID, r.PathValue("id"))
}

func (s *Server) listRouteGroupHistory(w http.ResponseWriter, r *http.Request, teamID, id string) {
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	if limit <= 0 || limit > routegroup.MaxVersionsPerGroup {
		limit = routegroup.MaxVersionsPerGroup
	}
	items, err := s.opts.Store.ListRouteGroupHistory(r.Context(), teamID, id, limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if items == nil {
		items = []routegroup.GroupVersion{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleDiffPlatformRouteGroupHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.diffRouteGroupHistory(w, r, strings.TrimSpace(r.URL.Query().Get("team_id")), r.PathValue("id"))
}

func (s *Server) handleDiffTeamRouteGroupHistory(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID); !ok {
		return
	}
	s.diffRouteGroupHistory(w, r, teamID, r.PathValue("id"))
}

func (s *Server) diffRouteGroupHistory(w http.ResponseWriter, r *http.Request, teamID, id string) {
	fromVer, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("from")), 10, 64)
	toVer, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("to")), 10, 64)
	hist, err := s.opts.Store.ListRouteGroupHistory(r.Context(), teamID, id, routegroup.MaxVersionsPerGroup)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	byVer := make(map[int64]routegroup.Group, len(hist))
	for _, h := range hist {
		byVer[h.Version] = h.Snapshot
	}
	oldG, okOld := byVer[fromVer]
	if !okOld {
		writeErr(w, http.StatusNotFound, "not_found", fmt.Sprintf("version %d not found", fromVer))
		return
	}
	var newG routegroup.Group
	if toVer > 0 {
		var okNew bool
		newG, okNew = byVer[toVer]
		if !okNew {
			writeErr(w, http.StatusNotFound, "not_found", fmt.Sprintf("version %d not found", toVer))
			return
		}
	} else {
		cur, err := s.opts.Store.GetRouteGroup(r.Context(), teamID, id)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		newG = *cur
		toVer = cur.Version
	}
	diffs := routegroup.DiffGroup(oldG, newG)
	if diffs == nil {
		diffs = []routegroup.FieldDiff{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"group_id": id,
		"from":     fromVer,
		"to":       toVer,
		"diffs":    diffs,
	})
}

func (s *Server) handleRollbackPlatformRouteGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	s.rollbackRouteGroup(w, r, strings.TrimSpace(r.URL.Query().Get("team_id")), r.PathValue("id"), r.PathValue("version"))
}

func (s *Server) handleRollbackTeamRouteGroup(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	s.rollbackRouteGroup(w, r, teamID, r.PathValue("id"), r.PathValue("version"))
}

func (s *Server) rollbackRouteGroup(w http.ResponseWriter, r *http.Request, teamID, id, verStr string) {
	ver, err := strconv.ParseInt(verStr, 10, 64)
	if err != nil || ver <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid_version", "version must be a positive integer")
		return
	}
	saved, err := s.opts.Store.RollbackRouteGroup(r.Context(), teamID, id, ver, actorName(r))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeStoreErr(w, err)
		return
	}
	if s.opts.XDS != nil {
		_ = s.opts.XDS.Reload(r.Context())
	}
	s.recordAudit(r, teamID, "route_group.rollback", "route_group", fmt.Sprintf("%s@v%d", id, ver), "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) loadRouteGroupMap(ctx context.Context, teamID string) (map[string]*routegroup.Group, error) {
	list, err := s.opts.Store.ListRouteGroups(ctx, teamID)
	if err != nil {
		return map[string]*routegroup.Group{}, err
	}
	out := make(map[string]*routegroup.Group, len(list))
	for i := range list {
		cp := list[i].Clone()
		out[cp.ID] = &cp
	}
	return out, nil
}

// collectRouteGroupSources projects configured Clusters & ProviderPools into CandidateSources
// so Dry-Run preview and Replay use the exact same provider/model topology as go-voy.
func (s *Server) collectRouteGroupSources(ctx context.Context, teamID string) ([]rgruntime.CandidateSource, error) {
	clusters, err := s.opts.Store.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	pools, err := s.opts.Store.ListProviderPools(ctx)
	if err != nil {
		return nil, err
	}
	clMap := make(map[string]struct {
		provider string
		baseURL  string
		apiStyle string
		stream   bool
	}, len(clusters))
	for _, c := range clusters {
		if c.AIProvider == "" {
			continue
		}
		clMap[c.Name] = struct {
			provider string
			baseURL  string
			apiStyle string
			stream   bool
		}{
			provider: c.AIProvider,
			baseURL:  c.AIBaseURL,
			apiStyle: c.AIAPIStyle,
			stream:   c.AISupportsStreaming,
		}
	}

	var out []rgruntime.CandidateSource
	for _, p := range pools {
		// Respect team isolation for team-scoped pools ("pool/team_<id>_...").
		if strings.HasPrefix(p.Name, "pool/team_") {
			if teamID == "" || !strings.HasPrefix(p.Name, "pool/team_"+teamID+"_") {
				continue
			}
		}
		for _, t := range p.Targets {
			if !t.Enabled {
				continue
			}
			ci, ok := clMap[t.Cluster]
			if !ok {
				continue
			}
			w := float64(t.Weight)
			if w <= 0 {
				w = 1
			}
			if len(t.Models) == 0 {
				out = append(out, rgruntime.CandidateSource{
					Pool:              p.Name,
					Target:            t.Name,
					Cluster:           t.Cluster,
					Provider:          ci.provider,
					BaseURL:           ci.baseURL,
					APIStyle:          ci.apiStyle,
					CredentialSecret:  t.CredentialSecret,
					Model:             "*",
					UpstreamModel:     "*",
					SupportsStreaming: ci.stream,
					Weight:            w,
				})
				continue
			}
			for _, mm := range t.Models {
				out = append(out, rgruntime.CandidateSource{
					Pool:              p.Name,
					Target:            t.Name,
					Cluster:           t.Cluster,
					Provider:          ci.provider,
					BaseURL:           ci.baseURL,
					APIStyle:          ci.apiStyle,
					CredentialSecret:  t.CredentialSecret,
					Model:             mm.RequestedModel,
					UpstreamModel:     mm.UpstreamModel,
					SupportsStreaming: ci.stream,
					Weight:            w,
				})
			}
		}
	}
	return out, nil
}
