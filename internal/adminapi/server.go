// Package adminapi exposes the control-plane REST management API, health
// probes, and Prometheus metrics.
package adminapi

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/controlplane/pricing"
	rgruntime "go-voy/pkg/routegroup/runtime"
	"go-voy/pkg/stats"

	"aigw-control-plane/internal/auth"
	"aigw-control-plane/internal/crd"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/providerprobe"
	"aigw-control-plane/internal/redisro"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/validator"
	"aigw-control-plane/internal/xds"
)

// Options configures the Admin API HTTP handler.
type Options struct {
	Store             store.ConfigStore
	Ledger            ledger.LedgerStore
	Pricing           *pricing.Engine
	TraceHub          *rgruntime.TraceRing
	Stats             *stats.Registry
	Validator         *validator.Validator
	Keys              *crypto.MasterKeyRing
	XDS               *xds.Server
	JWT               *auth.JWTManager
	OIDC              auth.OIDCProvider
	GitOps            *gitops.Engine
	UIHandler         http.Handler
	ChatHandler       http.Handler
	DB                 *sql.DB // optional; checked in /readyz when non-nil
	RedisRO            redisro.Reader // optional read-only Redis client for effective-limits API
	KafkaHealthCheck   func() bool // optional; checked in /readyz when non-nil
	AdminToken        string
	AllowInsecureDev  bool
	AllowRegistration *bool
	K8sMode            bool
	GatewayPods        *crd.GatewayPodStore // non-nil only in k8s mode
	DataPlaneURL       string
	PublicDataPlaneURL string
}

// Server serves REST management endpoints and operational probes.
type Server struct {
	opts   Options
	mux    *http.ServeMux
	prober *providerprobe.Prober
}

// NewServer constructs and wires all Admin API routes.
func NewServer(opts Options) *Server {
	if opts.Pricing == nil {
		opts.Pricing = pricing.NewEngine(nil)
	}
	if opts.TraceHub == nil {
		opts.TraceHub = rgruntime.NewTraceRing(rgruntime.TraceKeep)
	}
	s := &Server{
		opts:   opts,
		mux:    http.NewServeMux(),
		prober: providerprobe.NewProber(opts.Validator.BaseURLPolicy()),
	}
	s.registerRoutes()
	return s
}

// Handler returns the root http.Handler wrapped with auth middleware.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	// System endpoints (unauthenticated)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)

	// Authenticated /api/v1 endpoints
	s.mux.HandleFunc("GET /api/v1/system/config", s.auth(s.handleSystemConfig))
	s.mux.HandleFunc("GET /api/v1/teams", s.auth(s.handleListTeams))
	s.mux.HandleFunc("PUT /api/v1/teams/{team_id}", s.auth(s.handlePutTeam))
	s.mux.HandleFunc("DELETE /api/v1/teams/{team_id}", s.auth(s.handleDeleteTeam))

	s.mux.HandleFunc("GET /api/v1/teams/{team_id}/members", s.auth(s.handleListMembers))
	s.mux.HandleFunc("PUT /api/v1/teams/{team_id}/members/{member_id}", s.auth(s.handlePutMember))
	s.mux.HandleFunc("DELETE /api/v1/teams/{team_id}/members/{member_id}", s.auth(s.handleDeleteMember))

	s.mux.HandleFunc("GET /api/v1/teams/{team_id}/virtual-keys", s.auth(s.handleListVirtualKeys))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/virtual-keys", s.auth(s.handleCreateVirtualKey))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/virtual-keys/batch-issue", s.auth(s.handleBatchIssueVirtualKeys))
	s.mux.HandleFunc("PATCH /api/v1/teams/{team_id}/virtual-keys/{key_id}", s.auth(s.handlePatchVirtualKey))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/virtual-keys/{key_id}/rotate", s.auth(s.handleRotateVirtualKey))
	s.mux.HandleFunc("DELETE /api/v1/teams/{team_id}/virtual-keys/{key_id}", s.auth(s.handleDeleteVirtualKey))
	s.mux.HandleFunc("GET /admin/v1/virtual-keys/{key_id}/effective-limits", s.auth(s.handleGetVirtualKeyEffectiveLimits))
	s.mux.HandleFunc("GET /api/v1/virtual-keys/{key_id}/effective-limits", s.auth(s.handleGetVirtualKeyEffectiveLimits))

	s.mux.HandleFunc("GET /api/v1/me/virtual-keys", s.auth(s.handleListMyVirtualKeys))
	s.mux.HandleFunc("POST /api/v1/me/virtual-keys/{key_id}/reveal", s.auth(s.handleRevealMyVirtualKey))

	s.mux.HandleFunc("GET /api/v1/secrets", s.auth(s.handleListSecrets))
	s.mux.HandleFunc("POST /api/v1/secrets", s.auth(s.handlePutSecret))
	s.mux.HandleFunc("DELETE /api/v1/secrets/{name...}", s.auth(s.handleDeleteSecret))

	s.mux.HandleFunc("GET /api/v1/teams/{team_id}/secrets", s.auth(s.handleListTeamSecrets))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/secrets", s.auth(s.handlePutTeamSecret))
	s.mux.HandleFunc("DELETE /api/v1/teams/{team_id}/secrets/{name...}", s.auth(s.handleDeleteTeamSecret))

	s.mux.HandleFunc("GET /api/v1/providers", s.auth(s.handleListProviders))
	s.mux.HandleFunc("POST /api/v1/providers", s.auth(s.handleUpsertPlatformProvider))
	s.mux.HandleFunc("POST /api/v1/providers/list", s.auth(s.handleListPlatformProviderModels))
	s.mux.HandleFunc("POST /api/v1/providers/detect", s.auth(s.handleDetectPlatformProvider))
	s.mux.HandleFunc("POST /api/v1/providers/{id}/refresh", s.auth(s.handleRefreshPlatformProvider))
	s.mux.HandleFunc("DELETE /api/v1/providers/{id}", s.auth(s.handleDeletePlatformProvider))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/providers", s.auth(s.handleUpsertTeamProvider))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/providers/list", s.auth(s.handleListTeamProviderModels))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/providers/detect", s.auth(s.handleDetectTeamProvider))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/providers/{id}/refresh", s.auth(s.handleRefreshTeamProvider))
	s.mux.HandleFunc("DELETE /api/v1/teams/{team_id}/providers/{id}", s.auth(s.handleDeleteTeamProvider))

	s.mux.HandleFunc("GET /api/v1/clusters", s.auth(s.handleListClusters))
	s.mux.HandleFunc("PUT /api/v1/clusters/{name}", s.auth(s.handlePutCluster))
	s.mux.HandleFunc("DELETE /api/v1/clusters/{name}", s.auth(s.handleDeleteCluster))

	s.mux.HandleFunc("GET /api/v1/provider-pools", s.auth(s.handleListPools))
	s.mux.HandleFunc("PUT /api/v1/provider-pools/{name...}", s.auth(s.handlePutPool))
	s.mux.HandleFunc("DELETE /api/v1/provider-pools/{name...}", s.auth(s.handleDeletePool))

	s.mux.HandleFunc("GET /api/v1/fallback-policies", s.auth(s.handleListFallbacks))
	s.mux.HandleFunc("PUT /api/v1/fallback-policies/{name...}", s.auth(s.handlePutFallback))
	s.mux.HandleFunc("DELETE /api/v1/fallback-policies/{name...}", s.auth(s.handleDeleteFallback))

	s.mux.HandleFunc("GET /api/v1/rate-limit-policies", s.auth(s.handleListRateLimits))
	s.mux.HandleFunc("PUT /api/v1/rate-limit-policies/{name...}", s.auth(s.handlePutRateLimit))
	s.mux.HandleFunc("DELETE /api/v1/rate-limit-policies/{name...}", s.auth(s.handleDeleteRateLimit))

	s.mux.HandleFunc("GET /api/v1/quota-policies", s.auth(s.handleListQuotas))
	s.mux.HandleFunc("PUT /api/v1/quota-policies/{name...}", s.auth(s.handlePutQuota))
	s.mux.HandleFunc("DELETE /api/v1/quota-policies/{name...}", s.auth(s.handleDeleteQuota))

	s.mux.HandleFunc("GET /api/v1/routes", s.auth(s.handleListRoutes))
	s.mux.HandleFunc("PUT /api/v1/routes/{name}", s.auth(s.handlePutRoute))
	s.mux.HandleFunc("DELETE /api/v1/routes/{name}", s.auth(s.handleDeleteRoute))

	s.mux.HandleFunc("GET /api/v1/listeners", s.auth(s.handleListListeners))
	s.mux.HandleFunc("PUT /api/v1/listeners/{name}", s.auth(s.handlePutListener))
	s.mux.HandleFunc("DELETE /api/v1/listeners/{name}", s.auth(s.handleDeleteListener))

	s.mux.HandleFunc("GET /api/v1/node-grants", s.auth(s.handleListNodeGrants))
	s.mux.HandleFunc("PUT /api/v1/node-grants/{grant_id}", s.auth(s.handlePutNodeGrant))
	s.mux.HandleFunc("DELETE /api/v1/node-grants/{grant_id}", s.auth(s.handleDeleteNodeGrant))

	s.mux.HandleFunc("GET /api/v1/nodes", s.auth(s.handleListNodes))
	s.mux.HandleFunc("GET /api/v1/dataplanes", s.auth(s.handleListDataPlanes))
	s.mux.HandleFunc("GET /api/v1/revisions", s.auth(s.handleListRevisions))
	s.mux.HandleFunc("POST /api/v1/revisions/{rev}/rollback", s.auth(s.handleRollbackRevision))

	// AuthN, Users, Tokens, OIDC/SSO & Audit (C3 + M9.4)
	s.mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/refresh", s.handleRefreshToken)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("POST /api/v1/admin/rotate-master-key", s.auth(s.handleRotateMasterKey))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.auth(s.handleMe))
	s.mux.HandleFunc("GET /api/v1/auth/tokens", s.auth(s.handleListTokens))
	s.mux.HandleFunc("POST /api/v1/auth/tokens", s.auth(s.handleCreateToken))
	s.mux.HandleFunc("DELETE /api/v1/auth/tokens/{token_id}", s.auth(s.handleRevokeToken))
	s.mux.HandleFunc("GET /api/v1/users", s.auth(s.handleListUsers))
	s.mux.HandleFunc("POST /api/v1/users", s.auth(s.handleCreateUser))
	s.mux.HandleFunc("GET /api/v1/audit-logs", s.auth(s.handleListAuditLogs))

	// Telemetry, Billing & Pricing (M8)
	s.mux.HandleFunc("GET /api/v1/usage/logs", s.auth(s.handleListUsageLogs))
	s.mux.HandleFunc("GET /api/v1/usage/summary", s.auth(s.handleUsageSummary))
	s.mux.HandleFunc("GET /api/v1/billing/ledger", s.auth(s.handleListLedgerEntries))
	s.mux.HandleFunc("GET /api/v1/pricing", s.auth(s.handleListPricing))
	s.mux.HandleFunc("PUT /api/v1/pricing", s.auth(s.handleUpsertPricing))
	s.mux.HandleFunc("GET /api/v1/pricing/catalog/status", s.auth(s.handlePricingCatalogStatus))
	s.mux.HandleFunc("POST /api/v1/pricing/catalog/sync", s.auth(s.handlePricingCatalogSync))
	s.mux.HandleFunc("GET /api/v1/pricing/catalog/models", s.auth(s.handlePricingCatalogModels))
	s.mux.HandleFunc("POST /api/v1/pricing/resolve", s.auth(s.handlePricingResolve))
	s.mux.HandleFunc("GET /api/v1/pricing/overrides", s.auth(s.handleGetPricingOverrides))
	s.mux.HandleFunc("PUT /api/v1/pricing/overrides", s.auth(s.handlePutPricingOverrides))

	// Intelligent RouteGroups, Dry-Run, Live Trace SSE, Replay & Git History
	s.mux.HandleFunc("GET /api/v1/route-groups/strategies", s.auth(s.handleListRouteStrategies))
	s.mux.HandleFunc("GET /api/v1/route-groups/templates", s.auth(s.handleListRouteGroupTemplates))
	s.mux.HandleFunc("POST /api/v1/route-groups/draft", s.auth(s.handleDraftRouteGroup))
	s.mux.HandleFunc("POST /api/v1/route-groups/plan", s.auth(s.handlePlanRouteGroup))
	s.mux.HandleFunc("GET /api/v1/route-groups/traces", s.auth(s.handleListRouteTraces))
	s.mux.HandleFunc("GET /api/v1/route-groups/traces/stream", s.auth(s.handleStreamRouteTraces))
	s.mux.HandleFunc("GET /api/v1/route-groups", s.auth(s.handleListRouteGroups))
	s.mux.HandleFunc("POST /api/v1/route-groups", s.auth(s.handleUpsertPlatformRouteGroup))
	s.mux.HandleFunc("GET /api/v1/route-groups/{id}", s.auth(s.handleGetPlatformRouteGroup))
	s.mux.HandleFunc("PUT /api/v1/route-groups/{id}", s.auth(s.handleUpsertPlatformRouteGroup))
	s.mux.HandleFunc("DELETE /api/v1/route-groups/{id}", s.auth(s.handleDeletePlatformRouteGroup))
	s.mux.HandleFunc("POST /api/v1/route-groups/{id}/quick", s.auth(s.handleQuickUpdatePlatformRouteGroup))
	s.mux.HandleFunc("POST /api/v1/route-groups/{id}/replay", s.auth(s.handleReplayPlatformRouteGroup))
	s.mux.HandleFunc("GET /api/v1/route-groups/{id}/history", s.auth(s.handleListPlatformRouteGroupHistory))
	s.mux.HandleFunc("GET /api/v1/route-groups/{id}/history/diff", s.auth(s.handleDiffPlatformRouteGroupHistory))
	s.mux.HandleFunc("POST /api/v1/route-groups/{id}/history/{version}/rollback", s.auth(s.handleRollbackPlatformRouteGroup))

	s.mux.HandleFunc("GET /api/v1/teams/{team_id}/route-groups", s.auth(s.handleListTeamRouteGroups))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/route-groups", s.auth(s.handleUpsertTeamRouteGroup))
	s.mux.HandleFunc("PUT /api/v1/teams/{team_id}/route-groups/{id}", s.auth(s.handleUpsertTeamRouteGroup))
	s.mux.HandleFunc("DELETE /api/v1/teams/{team_id}/route-groups/{id}", s.auth(s.handleDeleteTeamRouteGroup))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/route-groups/{id}/quick", s.auth(s.handleQuickUpdateTeamRouteGroup))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/route-groups/{id}/replay", s.auth(s.handleReplayTeamRouteGroup))
	s.mux.HandleFunc("GET /api/v1/teams/{team_id}/route-groups/{id}/history", s.auth(s.handleListTeamRouteGroupHistory))
	s.mux.HandleFunc("GET /api/v1/teams/{team_id}/route-groups/{id}/history/diff", s.auth(s.handleDiffTeamRouteGroupHistory))
	s.mux.HandleFunc("POST /api/v1/teams/{team_id}/route-groups/{id}/history/{version}/rollback", s.auth(s.handleRollbackTeamRouteGroup))

	// GitOps (C4)
	s.mux.HandleFunc("POST /api/v1/gitops/plan", s.auth(s.handleGitOpsPlan))
	s.mux.HandleFunc("POST /api/v1/gitops/apply", s.auth(s.handleGitOpsApply))
	s.mux.HandleFunc("GET /api/v1/gitops/export", s.auth(s.handleGitOpsExport))

	// Embedded AI Web Chat (/deepseek-chat/ and /chat redirect).
	// API calls under /deepseek-chat/ authenticate directly with issued VirtualKeys (vk_...).
	if s.opts.ChatHandler != nil {
		s.mux.Handle("/deepseek-chat", s.opts.ChatHandler)
		s.mux.Handle("/deepseek-chat/", s.opts.ChatHandler)
		redirectChat := func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/deepseek-chat/", http.StatusMovedPermanently)
		}
		s.mux.HandleFunc("GET /chat", redirectChat)
		s.mux.HandleFunc("GET /chat/", redirectChat)
	}

	// Embedded Web Console (C4)
	if s.opts.UIHandler != nil {
		s.mux.Handle("/", s.opts.UIHandler)
	}
}

type ctxKeyPrincipal struct{}

func principalFromReq(r *http.Request) *auth.Principal {
	if p, ok := r.Context().Value(ctxKeyPrincipal{}).(*auth.Principal); ok {
		return p
	}
	return nil
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if hdr == "" {
			if s.opts.AllowInsecureDev && s.opts.AdminToken == "" {
				p := &auth.Principal{UserID: "dev-admin", Username: "dev-admin", ActorType: "SYSTEM", IsPlatformAdmin: true}
				next(w, r.WithContext(context.WithValue(r.Context(), ctxKeyPrincipal{}, p)))
				return
			}
			writeErr(w, http.StatusUnauthorized, "unauthorized", "missing Authorization Bearer token")
			return
		}
		parts := strings.SplitN(strings.TrimSpace(hdr), " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid Authorization header")
			return
		}
		tok := strings.TrimSpace(parts[1])

		// 1. Static bootstrap AdminToken
		if s.opts.AdminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.opts.AdminToken)) == 1 {
			p := &auth.Principal{UserID: "system-admin", Username: "system-admin", ActorType: "SYSTEM", IsPlatformAdmin: true}
			next(w, r.WithContext(context.WithValue(r.Context(), ctxKeyPrincipal{}, p)))
			return
		}

		// 2. API Token (cpk_*)
		if strings.HasPrefix(tok, "cpk_") {
			apiTok, err := s.opts.Store.GetAPITokenByHash(r.Context(), auth.HashAPIToken(tok))
			if err != nil || apiTok.RevokedAt != nil || (apiTok.ExpiresAt != nil && time.Now().UTC().After(*apiTok.ExpiresAt)) {
				writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid or revoked API token")
				return
			}
			u, err := s.opts.Store.GetUserByID(r.Context(), apiTok.UserID)
			if err != nil || u.Status != "ACTIVE" {
				writeErr(w, http.StatusUnauthorized, "unauthorized", "token user disabled")
				return
			}
			roles, _ := s.opts.Store.ListUserTeamRoles(r.Context(), u.UserID)
			p := &auth.Principal{UserID: u.UserID, Username: u.Username, ActorType: "API_TOKEN", IsPlatformAdmin: u.IsPlatformAdmin, TeamRoles: roles, Scopes: apiTok.Scopes}
			if !apiTokenScopeAllows(p.Scopes, r.Method) {
				writeErr(w, http.StatusForbidden, "forbidden", "API token scope does not allow this operation")
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), ctxKeyPrincipal{}, p)))
			return
		}

		// 3. JWT Access Token
		if s.opts.JWT != nil {
			uid, uname, isAdm, err := s.opts.JWT.Verify(tok)
			if err == nil {
				roles, _ := s.opts.Store.ListUserTeamRoles(r.Context(), uid)
				p := &auth.Principal{UserID: uid, Username: uname, ActorType: "USER", IsPlatformAdmin: isAdm, TeamRoles: roles}
				next(w, r.WithContext(context.WithValue(r.Context(), ctxKeyPrincipal{}, p)))
				return
			}
		}

		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid bearer token")
	}
}

func requirePlatformAdmin(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	p := principalFromReq(r)
	if p == nil || !p.IsPlatformAdmin {
		writeErr(w, http.StatusForbidden, "forbidden", "platform admin role required")
		return nil, false
	}
	return p, true
}

func requireTeamAccess(w http.ResponseWriter, r *http.Request, teamID string, roles ...string) (*auth.Principal, bool) {
	p := principalFromReq(r)
	if p == nil || !p.CanAccessTeam(teamID, roles...) {
		writeErr(w, http.StatusForbidden, "forbidden", "insufficient team permissions")
		return nil, false
	}
	return p, true
}

func (s *Server) recordAudit(r *http.Request, teamID, action, resType, resID, result string) {
	p := principalFromReq(r)
	actorID := "anonymous"
	actorType := "SYSTEM"
	if p != nil {
		actorID = p.UserID
		actorType = p.ActorType
	}
	_ = s.opts.Store.AppendAuditLog(r.Context(), domain.AuditLog{
		ActorUserID:  actorID,
		ActorType:    actorType,
		TeamID:       teamID,
		Action:       action,
		ResourceType: resType,
		ResourceID:   resID,
		SourceIP:     r.RemoteAddr,
		Result:       result,
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.opts.DB != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.opts.DB.PingContext(ctx); err != nil {
			http.Error(w, "postgres not ready", http.StatusServiceUnavailable)
			return
		}
	}
	if s.opts.KafkaHealthCheck != nil && !s.opts.KafkaHealthCheck() {
		http.Error(w, "kafka ingest not ready", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if s.opts.XDS != nil {
		m := s.opts.XDS.Metrics()
		_, _ = fmt.Fprintf(w, "# TYPE cp_xds_connected_nodes gauge\ncp_xds_connected_nodes %d\n", m.ConnectedNodes.Load())
		_, _ = fmt.Fprintf(w, "# TYPE cp_xds_push_total counter\ncp_xds_push_total %d\n", m.PushTotal.Load())
		_, _ = fmt.Fprintf(w, "# TYPE cp_xds_ack_total counter\ncp_xds_ack_total %d\n", m.ACKTotal.Load())
		_, _ = fmt.Fprintf(w, "# TYPE cp_xds_nack_total counter\ncp_xds_nack_total %d\n", m.NACKTotal.Load())
		_, _ = fmt.Fprintf(w, "# TYPE cp_compiler_total counter\ncp_compiler_total %d\n", m.CompileCount.Load())
	}
	if s.opts.Stats != nil {
		s.opts.Stats.WritePrometheus(w)
	}
}

// --- Teams & Members ---

func (s *Server) handleListTeams(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	items, err := s.opts.Store.ListTeams(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if p.IsPlatformAdmin {
		writeJSON(w, http.StatusOK, items)
		return
	}
	var filtered []domain.Team
	for _, t := range items {
		if _, ok := p.TeamRoles[t.TeamID]; ok {
			filtered = append(filtered, t)
		}
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) handlePutTeam(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	var p *auth.Principal
	var ok bool
	if _, err := s.opts.Store.GetTeam(r.Context(), teamID); err == nil {
		p, ok = requireTeamAccess(w, r, teamID, "ROLE_OWNER")
		if !ok {
			return
		}
	} else {
		p, ok = requirePlatformAdmin(w, r)
		if !ok {
			return
		}
	}
	var t domain.Team
	if err := decodeJSON(r, &t); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	t.TeamID = teamID
	if t.Status == "" {
		t.Status = "ACTIVE"
	}
	// Only platform administrators may grant PRIORITY_P0_CRITICAL.
	if !p.IsPlatformAdmin && (strings.EqualFold(t.Priority, "PRIORITY_P0_CRITICAL") || strings.EqualFold(t.Priority, "P0")) {
		writeErr(w, http.StatusForbidden, "forbidden", "only platform administrators may grant PRIORITY_P0_CRITICAL")
		return
	}
	if err := s.opts.Validator.ValidateTeamCtx(r.Context(), t); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertTeam(r.Context(), t, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "team.upsert", "team", teamID, "SUCCESS")
	s.attachConsistencyWarningHeader(w, r.Context(), teamID)
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteTeam(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	teamID := r.PathValue("team_id")
	if err := s.opts.Store.DeleteTeam(r.Context(), teamID, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "team.delete", "team", teamID, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID); !ok {
		return
	}
	items, err := s.opts.Store.ListTeamMembers(r.Context(), teamID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutMember(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	p, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN")
	if !ok {
		return
	}
	var m domain.TeamMember
	if err := decodeJSON(r, &m); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	m.TeamID = teamID
	m.MemberID = r.PathValue("member_id")
	if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_ADMIN" {
		if m.Role == "ROLE_OWNER" {
			writeErr(w, http.StatusForbidden, "forbidden", "team admin cannot grant ROLE_OWNER")
			return
		}
		if mems, err := s.opts.Store.ListTeamMembers(r.Context(), teamID); err == nil {
			for _, existing := range mems {
				if existing.MemberID == m.MemberID && existing.Role == "ROLE_OWNER" {
					writeErr(w, http.StatusForbidden, "forbidden", "team admin cannot modify ROLE_OWNER")
					return
				}
			}
		}
	}
	if m.Status == "" {
		m.Status = "STATUS_ACTIVE"
	}
	if err := s.opts.Validator.ValidateTeamMember(r.Context(), m); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertTeamMember(r.Context(), m, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "team_member.upsert", "team_member", m.MemberID, "SUCCESS")
	s.attachConsistencyWarningHeader(w, r.Context(), teamID)
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteMember(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	p, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN")
	if !ok {
		return
	}
	memberID := r.PathValue("member_id")
	if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_ADMIN" {
		if mems, err := s.opts.Store.ListTeamMembers(r.Context(), teamID); err == nil {
			for _, existing := range mems {
				if existing.MemberID == memberID && existing.Role == "ROLE_OWNER" {
					writeErr(w, http.StatusForbidden, "forbidden", "team admin cannot delete ROLE_OWNER")
					return
				}
			}
		}
	}
	if err := s.opts.Store.DeleteTeamMember(r.Context(), teamID, memberID, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "team_member.delete", "team_member", memberID, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- VirtualKeys ---

type createVKRequest struct {
	DisplayName          string   `json:"display_name"`
	MemberID             string   `json:"member_id"`
	VerifierSecretName   string   `json:"verifier_secret_name"`
	AllowedModels        []string `json:"allowed_models"`
	AllowedRoutes        []string `json:"allowed_routes"`
	RateLimitPolicies    []string `json:"rate_limit_policies"`
	PriorityOverride     string   `json:"priority_override"`
	LifetimeBudgetMicros *uint64  `json:"lifetime_budget_micros"`
}

func (s *Server) isSelfMember(ctx context.Context, p *auth.Principal, teamID, memberID string) bool {
	if p == nil {
		return false
	}
	members, err := s.opts.Store.ListTeamMembers(ctx, teamID)
	if err != nil {
		return false
	}
	for _, m := range members {
		if m.MemberID == memberID && (m.UserID == p.UserID || m.MemberID == p.Username) {
			return true
		}
	}
	return false
}

func (s *Server) handleListVirtualKeys(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	p, ok := requireTeamAccess(w, r, teamID)
	if !ok {
		return
	}
	items, err := s.opts.Store.ListVirtualKeys(r.Context(), teamID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_MEMBER" {
		var mine []domain.VirtualKey
		for _, vk := range items {
			if s.isSelfMember(r.Context(), p, teamID, vk.MemberID) {
				mine = append(mine, vk)
			}
		}
		s.enrichVirtualKeysBudget(r.Context(), mine)
		writeJSON(w, http.StatusOK, mine)
		return
	}
	s.enrichVirtualKeysBudget(r.Context(), items)
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleCreateVirtualKey(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	p, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN", "ROLE_MEMBER")
	if !ok {
		return
	}
	var req createVKRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_MEMBER" && !s.isSelfMember(r.Context(), p, teamID, req.MemberID) {
		writeErr(w, http.StatusForbidden, "forbidden", "ROLE_MEMBER can only create virtual keys for themselves")
		return
	}
	if req.LifetimeBudgetMicros != nil && !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_MEMBER" {
		writeErr(w, http.StatusForbidden, "forbidden", "only platform admin or team owner/admin can set lifetime_budget_micros")
		return
	}
	var lifetimeBudget *uint64
	if req.LifetimeBudgetMicros != nil && *req.LifetimeBudgetMicros > 0 {
		v := *req.LifetimeBudgetMicros
		lifetimeBudget = &v
	}
	if strings.TrimSpace(req.VerifierSecretName) == "" {
		defName, err := s.ensureDefaultVKHMACSecret(r.Context(), actorName(r))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "hmac_init_failed", err.Error())
			return
		}
		req.VerifierSecretName = defName
	}
	if len(req.AllowedModels) == 0 {
		req.AllowedModels = []string{"*"}
	}
	if len(req.AllowedRoutes) == 0 {
		req.AllowedRoutes = []string{"*"}
	}
	hmacKey, err := s.decryptGenericSecret(r.Context(), req.VerifierSecretName)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid_verifier_secret", err.Error())
		return
	}
	keyID, rawToken, err := crypto.GenerateVirtualKeyToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token_gen_failed", err.Error())
		return
	}
	vk := domain.VirtualKey{
		KeyID:              keyID,
		DisplayName:        req.DisplayName,
		TeamID:             teamID,
		MemberID:           req.MemberID,
		Status:             "STATUS_ACTIVE",
		VerifierAlgorithm:  "ALGORITHM_HMAC_SHA256",
		VerifierVersion:    1,
		VerifierSecretName: req.VerifierSecretName,
		VerifierDigest:     crypto.ComputeVirtualKeyDigest(hmacKey, rawToken),
		AllowedModels:        req.AllowedModels,
		AllowedRoutes:        req.AllowedRoutes,
		RateLimitPolicies:    req.RateLimitPolicies,
		PriorityOverride:     req.PriorityOverride,
		LifetimeBudgetMicros: lifetimeBudget,
		Token:                rawToken,
	}
	if err := s.sealVirtualKeyToken(&vk, rawToken); err != nil {
		writeErr(w, http.StatusInternalServerError, "token_seal_failed", err.Error())
		return
	}
	if err := s.opts.Validator.ValidateVirtualKey(r.Context(), vk); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertVirtualKey(r.Context(), vk, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, vk.TeamID, "virtual_key.create", "virtual_key", vk.KeyID, "SUCCESS")
	writeJSON(w, http.StatusCreated, saved)
}

type patchVKRequest struct {
	DisplayName          *string  `json:"display_name"`
	Status               *string  `json:"status"`
	AllowedModels        []string `json:"allowed_models"`
	AllowedRoutes        []string `json:"allowed_routes"`
	RateLimitPolicies    []string `json:"rate_limit_policies"`
	PriorityOverride     *string  `json:"priority_override"`
	LifetimeBudgetMicros *uint64  `json:"lifetime_budget_micros"`
}

func (s *Server) handlePatchVirtualKey(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	p, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN", "ROLE_MEMBER")
	if !ok {
		return
	}
	vk, err := s.opts.Store.GetVirtualKey(r.Context(), r.PathValue("key_id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if vk.TeamID != teamID {
		writeErr(w, http.StatusNotFound, "not_found", "virtual key not found in team")
		return
	}
	if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_MEMBER" && !s.isSelfMember(r.Context(), p, teamID, vk.MemberID) {
		writeErr(w, http.StatusForbidden, "forbidden", "ROLE_MEMBER can only modify their own virtual keys")
		return
	}
	var req patchVKRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.DisplayName != nil {
		vk.DisplayName = *req.DisplayName
	}
	if req.Status != nil {
		vk.Status = *req.Status
	}
	if req.AllowedModels != nil {
		vk.AllowedModels = req.AllowedModels
	}
	if req.AllowedRoutes != nil {
		vk.AllowedRoutes = req.AllowedRoutes
	}
	if req.RateLimitPolicies != nil {
		vk.RateLimitPolicies = req.RateLimitPolicies
	}
	if req.PriorityOverride != nil {
		vk.PriorityOverride = *req.PriorityOverride
	}
	if req.LifetimeBudgetMicros != nil {
		if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_MEMBER" {
			writeErr(w, http.StatusForbidden, "forbidden", "only platform admin or team owner/admin can modify lifetime_budget_micros")
			return
		}
		if *req.LifetimeBudgetMicros == 0 {
			vk.LifetimeBudgetMicros = nil
		} else {
			v := *req.LifetimeBudgetMicros
			vk.LifetimeBudgetMicros = &v
		}
	}
	if err := s.opts.Validator.ValidateVirtualKey(r.Context(), *vk); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertVirtualKey(r.Context(), *vk, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "virtual_key.patch", "virtual_key", vk.KeyID, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleRotateVirtualKey(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	p, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN", "ROLE_MEMBER")
	if !ok {
		return
	}
	vk, err := s.opts.Store.GetVirtualKey(r.Context(), r.PathValue("key_id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if vk.TeamID != teamID {
		writeErr(w, http.StatusNotFound, "not_found", "virtual key not found in team")
		return
	}
	if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_MEMBER" && !s.isSelfMember(r.Context(), p, teamID, vk.MemberID) {
		writeErr(w, http.StatusForbidden, "forbidden", "ROLE_MEMBER can only rotate their own virtual keys")
		return
	}
	hmacKey, err := s.decryptGenericSecret(r.Context(), vk.VerifierSecretName)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "verifier_secret_error", err.Error())
		return
	}
	rawToken, err := crypto.GenerateVirtualKeySecret(vk.KeyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token_gen_failed", err.Error())
		return
	}
	vk.VerifierVersion++
	vk.VerifierDigest = crypto.ComputeVirtualKeyDigest(hmacKey, rawToken)
	vk.Token = rawToken
	if err := s.sealVirtualKeyToken(vk, rawToken); err != nil {
		writeErr(w, http.StatusInternalServerError, "token_seal_failed", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertVirtualKey(r.Context(), *vk, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "virtual_key.rotate", "virtual_key", vk.KeyID, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteVirtualKey(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	p, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN", "ROLE_MEMBER")
	if !ok {
		return
	}
	vk, err := s.opts.Store.GetVirtualKey(r.Context(), r.PathValue("key_id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if vk.TeamID != teamID {
		writeErr(w, http.StatusNotFound, "not_found", "virtual key not found in team")
		return
	}
	if !p.IsPlatformAdmin && p.TeamRoles[teamID] == "ROLE_MEMBER" && !s.isSelfMember(r.Context(), p, teamID, vk.MemberID) {
		writeErr(w, http.StatusForbidden, "forbidden", "ROLE_MEMBER can only delete their own virtual keys")
		return
	}
	if err := s.opts.Store.DeleteVirtualKey(r.Context(), vk.KeyID, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "virtual_key.delete", "virtual_key", vk.KeyID, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- Secrets ---

type putSecretRequest struct {
	Name        string               `json:"name"`
	Kind        domain.SecretKind    `json:"kind"`
	Purpose     domain.SecretPurpose `json:"purpose"`
	OwnerTeamID string               `json:"owner_team_id"`
	Description string               `json:"description"`
	Value       string               `json:"value"`    // for GENERIC
	CertPEM     string               `json:"cert_pem"` // for TLS_CERTIFICATE
	KeyPEM      string               `json:"key_pem"`  // for TLS_CERTIFICATE
	CAPEM       string               `json:"ca_pem"`   // for VALIDATION_CONTEXT
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListSecrets(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutSecret(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var req putSecretRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	s.saveSecret(w, r, req)
}

func (s *Server) handleListTeamSecrets(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	items, err := s.opts.Store.ListSecrets(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	filtered := make([]domain.SecretMeta, 0)
	for _, item := range items {
		if item.OwnerTeamID == teamID {
			filtered = append(filtered, item)
		}
	}
	writeJSON(w, http.StatusOK, filtered)
}

func (s *Server) handlePutTeamSecret(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	var req putSecretRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "secret name is required")
		return
	}
	if req.Kind != "" && req.Kind != domain.SecretKindGeneric {
		writeErr(w, http.StatusForbidden, "forbidden", "team admins can only manage GENERIC provider credential secrets")
		return
	}
	req.Kind = domain.SecretKindGeneric
	if req.Purpose != "" && req.Purpose != domain.PurposeProviderCredential {
		writeErr(w, http.StatusForbidden, "forbidden", "team admins can only set purpose PROVIDER_CREDENTIAL")
		return
	}
	req.Purpose = domain.PurposeProviderCredential
	req.OwnerTeamID = teamID

	// Prevent team admin from overwriting a platform secret or another team's secret.
	if existing, err := s.opts.Store.GetSecret(r.Context(), req.Name); err == nil {
		if existing.OwnerTeamID != teamID {
			writeErr(w, http.StatusForbidden, "forbidden", "secret is owned by platform or another team")
			return
		}
	}
	s.saveSecret(w, r, req)
}

func (s *Server) handleDeleteTeamSecret(w http.ResponseWriter, r *http.Request) {
	teamID := r.PathValue("team_id")
	if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN"); !ok {
		return
	}
	name := r.PathValue("name")
	existing, err := s.opts.Store.GetSecret(r.Context(), name)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if existing.OwnerTeamID != teamID {
		writeErr(w, http.StatusForbidden, "forbidden", "cannot delete secret owned by platform or another team")
		return
	}
	if err := s.opts.Validator.CheckDeleteSecret(r.Context(), name); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := s.opts.Store.DeleteSecret(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, teamID, "secret.delete", "secret", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) saveSecret(w http.ResponseWriter, r *http.Request, req putSecretRequest) {
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "secret name is required")
		return
	}

	var (
		plainPayload []byte
		subject      string
		nb, na       time.Time
		err          error
	)
	switch req.Kind {
	case domain.SecretKindGeneric:
		if req.Value == "" {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", "value is required for GENERIC secret")
			return
		}
		plainPayload = []byte(req.Value)
	case domain.SecretKindTLSCertificate:
		plainPayload, subject, nb, na, err = crypto.EncodeTLSCertPayload([]byte(req.CertPEM), []byte(req.KeyPEM))
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
			return
		}
	case domain.SecretKindValidationContext:
		subject, nb, na, err = crypto.ValidateValidationContextPayload([]byte(req.CAPEM))
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
			return
		}
		plainPayload = []byte(req.CAPEM)
	default:
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", fmt.Sprintf("unsupported secret kind %q", req.Kind))
		return
	}

	nextVersion := 1
	if existing, err := s.opts.Store.GetSecret(r.Context(), req.Name); err == nil {
		if existing.Kind != req.Kind {
			writeErr(w, http.StatusConflict, "kind_mismatch", "cannot change kind of an existing secret")
			return
		}
		nextVersion = existing.ActiveVersion + 1
	}

	keyID, nonce, ciphertext, sha256Hex, err := s.opts.Keys.Encrypt(req.Name, nextVersion, string(req.Kind), plainPayload)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "encrypt_failed", err.Error())
		return
	}

	meta := domain.SecretMeta{
		Name:        req.Name,
		Kind:        req.Kind,
		Purpose:     req.Purpose,
		OwnerTeamID: req.OwnerTeamID,
		Description: req.Description,
	}
	ver := domain.SecretVersion{
		KeyID:         keyID,
		Nonce:         nonce,
		Ciphertext:    ciphertext,
		PayloadSHA256: sha256Hex,
		CertSubject:   subject,
	}
	if !nb.IsZero() {
		ver.CertNotBefore = &nb
	}
	if !na.IsZero() {
		ver.CertNotAfter = &na
	}

	saved, err := s.opts.Store.PutSecret(r.Context(), meta, ver, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, meta.OwnerTeamID, "secret.put", "secret", meta.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Validator.CheckDeleteSecret(r.Context(), name); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := s.opts.Store.DeleteSecret(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "secret.delete", "secret", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- Clusters ---

func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListClusters(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutCluster(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var c domain.Cluster
	if err := decodeJSON(r, &c); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	c.Name = r.PathValue("name")
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 3000
	}
	if c.MaxConnections <= 0 {
		c.MaxConnections = 1024
	}
	if err := s.opts.Validator.ValidateCluster(r.Context(), c); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertCluster(r.Context(), c, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "cluster.upsert", "cluster", c.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteCluster(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Validator.CheckDeleteCluster(r.Context(), name); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := s.opts.Store.DeleteCluster(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "cluster.delete", "cluster", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- ProviderPools ---

func (s *Server) handleListPools(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListProviderPools(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutPool(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var p domain.ProviderPool
	if err := decodeJSON(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	p.Name = r.PathValue("name")
	if err := s.opts.Validator.ValidateProviderPool(r.Context(), p); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertProviderPool(r.Context(), p, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "pool.upsert", "provider_pool", p.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeletePool(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Validator.CheckDeletePool(r.Context(), name); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := s.opts.Store.DeleteProviderPool(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "pool.delete", "provider_pool", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- FallbackPolicies ---

func (s *Server) handleListFallbacks(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListFallbackPolicies(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutFallback(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var f domain.FallbackPolicy
	if err := decodeJSON(r, &f); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	f.Name = r.PathValue("name")
	if err := s.opts.Validator.ValidateFallbackPolicy(r.Context(), f); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertFallbackPolicy(r.Context(), f, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "fallback.upsert", "fallback_policy", f.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteFallback(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Store.DeleteFallbackPolicy(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "fallback.delete", "fallback_policy", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- RateLimitPolicies & QuotaPolicies ---

func (s *Server) handleListRateLimits(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListRateLimitPolicies(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutRateLimit(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var rl domain.RateLimitPolicy
	if err := decodeJSON(r, &rl); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	rl.Name = r.PathValue("name")
	if err := s.opts.Validator.ValidateRateLimitPolicy(rl); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertRateLimitPolicy(r.Context(), rl, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "ratelimit.upsert", "rate_limit_policy", rl.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteRateLimit(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Store.DeleteRateLimitPolicy(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "ratelimit.delete", "rate_limit_policy", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListQuotas(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListQuotaPolicies(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutQuota(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var qp domain.QuotaPolicy
	if err := decodeJSON(r, &qp); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	qp.Name = r.PathValue("name")
	if err := s.opts.Validator.ValidateQuotaPolicy(qp); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertQuotaPolicy(r.Context(), qp, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "quota.upsert", "quota_policy", qp.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteQuota(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Store.DeleteQuotaPolicy(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "quota.delete", "quota_policy", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- RouteConfigs ---

func (s *Server) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListRouteConfigs(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutRoute(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var rc domain.RouteConfig
	if err := decodeJSON(r, &rc); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	rc.Name = r.PathValue("name")
	if err := s.opts.Validator.ValidateRouteConfig(r.Context(), rc); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertRouteConfig(r.Context(), rc, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "route.upsert", "route_config", rc.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Store.DeleteRouteConfig(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "route.delete", "route_config", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- Listeners (dynamic LDS) ---

func (s *Server) handleListListeners(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListListeners(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutListener(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var l domain.Listener
	if err := decodeJSON(r, &l); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	l.Name = r.PathValue("name")
	if l.Address == "" {
		l.Address = "0.0.0.0"
	}
	if l.Protocol == "" {
		l.Protocol = "HTTP"
	} else {
		l.Protocol = strings.ToUpper(strings.TrimSpace(l.Protocol))
	}
	if err := s.opts.Validator.ValidateListener(r.Context(), l); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	saved, err := s.opts.Store.UpsertListener(r.Context(), l, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "listener.upsert", "listener", l.Name, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteListener(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := s.opts.Store.DeleteListener(r.Context(), name, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "listener.delete", "listener", name, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

// --- NodeGrants, Nodes & Revisions ---

func (s *Server) handleListNodeGrants(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListNodeGrants(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePutNodeGrant(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var g domain.NodeGrant
	if err := decodeJSON(r, &g); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	g.GrantID = r.PathValue("grant_id")
	if strings.TrimSpace(g.PeerIdentity) == "" {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "peer_identity is required")
		return
	}
	saved, err := s.opts.Store.UpsertNodeGrant(r.Context(), g, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "node_grant.upsert", "node_grant", g.GrantID, "SUCCESS")
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteNodeGrant(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	grantID := r.PathValue("grant_id")
	if err := s.opts.Store.DeleteNodeGrant(r.Context(), grantID, actorName(r)); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "node_grant.delete", "node_grant", grantID, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListNodeSyncStatus(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

type dataPlaneView struct {
	NodeID           string                 `json:"node_id"`
	DiscoverySources []string               `json:"discovery_sources"`
	XDS              *domain.NodeSyncStatus `json:"xds,omitempty"`
	K8sPod           *crd.GatewayPod        `json:"k8s_pod,omitempty"`
}

func (s *Server) handleListDataPlanes(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	xdsNodes, err := s.opts.Store.ListNodeSyncStatus(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	merged := make(map[string]*dataPlaneView, len(xdsNodes))
	for i := range xdsNodes {
		n := xdsNodes[i]
		merged[n.NodeID] = &dataPlaneView{
			NodeID:           n.NodeID,
			DiscoverySources: []string{"xds"},
			XDS:              &n,
		}
	}
	if s.opts.K8sMode && s.opts.GatewayPods != nil {
		for _, pod := range s.opts.GatewayPods.List() {
			p := pod
			if existing, ok := merged[p.Name]; ok {
				existing.DiscoverySources = append(existing.DiscoverySources, "k8s_api")
				existing.K8sPod = &p
			} else {
				merged[p.Name] = &dataPlaneView{
					NodeID:           p.Name,
					DiscoverySources: []string{"k8s_api"},
					K8sPod:           &p,
				}
			}
		}
	}
	out := make([]dataPlaneView, 0, len(merged))
	for _, v := range merged {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	writeJSON(w, http.StatusOK, map[string]any{
		"k8s_mode":   s.opts.K8sMode,
		"dataplanes": out,
	})
}

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	items, err := s.opts.Store.ListRevisions(r.Context(), limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleRollbackRevision(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	rev, err := strconv.ParseInt(r.PathValue("rev"), 10, 64)
	if err != nil || rev <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid_revision", "invalid revision number")
		return
	}
	newRev, err := s.opts.Store.RollbackToRevision(r.Context(), rev, actorName(r))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "revision.rollback", "config_revision", strconv.FormatInt(rev, 10), "SUCCESS")
	writeJSON(w, http.StatusOK, map[string]any{"rolled_back_to": rev, "new_revision": newRev})
}

// --- C3 AuthN / Users / Tokens / Audit ---

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.opts.AllowRegistration != nil && !*s.opts.AllowRegistration {
		writeErr(w, http.StatusForbidden, "registration_disabled", "self-registration is disabled by platform administrator")
		return
	}
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	if len(req.Username) < 3 || len(req.Username) > 48 || !strings.Contains(req.Email, "@") {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "valid username (3..48 chars) and email are required")
		return
	}
	if _, err := s.opts.Store.GetUserByUsername(r.Context(), req.Username); err == nil {
		writeErr(w, http.StatusConflict, "user_exists", "username is already registered")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	u, err := s.opts.Store.UpsertUser(r.Context(), domain.CPUser{
		UserID:          "usr_" + req.Username,
		Username:        req.Username,
		Email:           req.Email,
		PasswordHash:    hash,
		IsPlatformAdmin: false, // Self-registered users are never platform admins
		Status:          "ACTIVE",
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.opts.Store.AppendAuditLog(r.Context(), domain.AuditLog{
		ActorUserID:  u.UserID,
		ActorType:    "USER",
		Action:       "user.register",
		ResourceType: "cp_user",
		ResourceID:   u.UserID,
		SourceIP:     r.RemoteAddr,
		Result:       "SUCCESS",
	})
	if s.opts.JWT == nil {
		writeJSON(w, http.StatusCreated, map[string]any{"user": u})
		return
	}
	tok, exp, err := s.opts.JWT.Issue(*u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "jwt_issue_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"access_token": tok,
		"expires_at":   exp,
		"user":         u,
		"team_roles":   map[string]string{},
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	u, err := s.opts.Store.GetUserByUsername(r.Context(), req.Username)
	if err != nil || u.Status != "ACTIVE" || !auth.VerifyPassword(req.Password, u.PasswordHash) {
		writeErr(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if s.opts.JWT == nil {
		writeErr(w, http.StatusInternalServerError, "jwt_unconfigured", "JWT manager is not configured")
		return
	}
	tok, exp, err := s.opts.JWT.Issue(*u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "jwt_issue_failed", err.Error())
		return
	}
	refreshTok, _, _ := s.opts.JWT.IssueRefresh(*u)
	roles, _ := s.opts.Store.ListUserTeamRoles(r.Context(), u.UserID)
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  tok,
		"refresh_token": refreshTok,
		"expires_at":    exp,
		"user":          u,
		"team_roles":    roles,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, principalFromReq(r))
}

func (s *Server) handleSystemConfig(w http.ResponseWriter, r *http.Request) {
	pubURL := strings.TrimRight(strings.TrimSpace(s.opts.PublicDataPlaneURL), "/")
	var listeners []domain.Listener
	if s.opts.Store != nil {
		if items, err := s.opts.Store.ListListeners(r.Context()); err == nil {
			listeners = items
		}
	}
	dpPort := extractURLPort(pubURL)
	if dpPort == 0 {
		for _, l := range listeners {
			if strings.EqualFold(l.Protocol, "HTTP") && l.Port > 0 {
				dpPort = int(l.Port)
				break
			}
		}
	}
	if dpPort == 0 {
		dpPort = extractURLPort(s.opts.DataPlaneURL)
	}
	if dpPort == 0 {
		dpPort = 10080
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"public_data_plane_url": pubURL,
		"data_plane_port":       dpPort,
		"k8s_mode":              s.opts.K8sMode,
		"listeners":             listeners,
	})
}

func extractURLPort(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	u, err := url.Parse(raw)
	if err != nil {
		return 0
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	items, err := s.opts.Store.ListUsers(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var req struct {
		UserID          string `json:"user_id"`
		Username        string `json:"username"`
		Email           string `json:"email"`
		Password        string `json:"password"`
		IsPlatformAdmin bool   `json:"is_platform_admin"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.UserID == "" {
		req.UserID = "usr_" + req.Username
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	u, err := s.opts.Store.UpsertUser(r.Context(), domain.CPUser{
		UserID:          req.UserID,
		Username:        req.Username,
		Email:           req.Email,
		PasswordHash:    hash,
		IsPlatformAdmin: req.IsPlatformAdmin,
		Status:          "ACTIVE",
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "user.upsert", "cp_user", u.UserID, "SUCCESS")
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	uid := ""
	if p != nil && !p.IsPlatformAdmin {
		uid = p.UserID
	}
	items, err := s.opts.Store.ListAPITokens(r.Context(), uid)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if p.UserID == "system-admin" || p.UserID == "dev-admin" {
		writeErr(w, http.StatusBadRequest, "ephemeral_principal", "cannot create personal API token for static admin/dev principal; sign in with a user account first")
		return
	}
	var req struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	id, raw, hash, err := auth.GenerateAPIToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token_gen_failed", err.Error())
		return
	}
	saved, err := s.opts.Store.CreateAPIToken(r.Context(), domain.APIToken{
		TokenID:   id,
		UserID:    p.UserID,
		Name:      req.Name,
		TokenHash: hash,
		Scopes:    req.Scopes,
		Token:     raw,
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "api_token.create", "cp_api_token", id, "SUCCESS")
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	uid := ""
	if p != nil && !p.IsPlatformAdmin {
		uid = p.UserID
	}
	tokenID := r.PathValue("token_id")
	if err := s.opts.Store.RevokeAPIToken(r.Context(), tokenID, uid); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.recordAudit(r, "", "api_token.revoke", "cp_api_token", tokenID, "SUCCESS")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	p := principalFromReq(r)
	teamID := r.URL.Query().Get("team_id")
	if p != nil && !p.IsPlatformAdmin {
		if teamID == "" {
			writeErr(w, http.StatusForbidden, "forbidden", "team_id filter required for non-admin")
			return
		}
		if _, ok := requireTeamAccess(w, r, teamID, "ROLE_OWNER", "ROLE_ADMIN", "ROLE_VIEWER"); !ok {
			return
		}
	}
	items, err := s.opts.Store.ListAuditLogs(r.Context(), teamID, 100)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

// --- C4 GitOps ---

func (s *Server) handleGitOpsPlan(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	if s.opts.GitOps == nil {
		writeErr(w, http.StatusNotImplemented, "gitops_disabled", "gitops engine not configured")
		return
	}
	var req struct {
		YAML      string `json:"yaml"`
		Prune     bool   `json:"prune"`
		SourceRef string `json:"source_ref"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	res, err := s.opts.GitOps.Plan(r.Context(), []byte(req.YAML), req.Prune, req.SourceRef)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "gitops_plan_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGitOpsApply(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	if s.opts.GitOps == nil {
		writeErr(w, http.StatusNotImplemented, "gitops_disabled", "gitops engine not configured")
		return
	}
	var req struct {
		YAML      string `json:"yaml"`
		Prune     bool   `json:"prune"`
		SourceRef string `json:"source_ref"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	res, err := s.opts.GitOps.Apply(r.Context(), []byte(req.YAML), req.Prune, req.SourceRef, actorName(r))
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "gitops_apply_error", err.Error())
		return
	}
	s.recordAudit(r, "", "gitops.apply", "gitops_bundle", req.SourceRef, "SUCCESS")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGitOpsExport(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	if s.opts.GitOps == nil {
		writeErr(w, http.StatusNotImplemented, "gitops_disabled", "gitops engine not configured")
		return
	}
	raw, err := s.opts.GitOps.Export(r.Context())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func actorName(r *http.Request) string {
	if p := principalFromReq(r); p != nil {
		return p.Username
	}
	return "admin"
}

// --- Helpers ---

func (s *Server) decryptGenericSecret(ctx context.Context, secretName string) ([]byte, error) {
	if secretName == "" {
		return nil, errors.New("secret name is required")
	}
	b, err := s.opts.Store.LoadFullBundle(ctx)
	if err != nil {
		return nil, err
	}
	var kind domain.SecretKind
	for _, meta := range b.Secrets {
		if meta.Name == secretName {
			kind = meta.Kind
			break
		}
	}
	if kind != domain.SecretKindGeneric {
		return nil, fmt.Errorf("secret %q not found or not GENERIC", secretName)
	}
	sv, ok := b.SecretVersions[secretName]
	if !ok {
		return nil, fmt.Errorf("secret %q has no active version", secretName)
	}
	return s.opts.Keys.Decrypt(secretName, sv.Version, string(kind), sv.KeyID, sv.Nonce, sv.Ciphertext)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"code":    code,
		"message": msg,
	})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, store.ErrReferenced):
		writeErr(w, http.StatusConflict, "resource_referenced", err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}
