package adminapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"go-voy/pkg/controlplane/ledger"
)

func apiTokenScopeAllows(scopes []string, method string) bool {
	if len(scopes) == 0 {
		return true
	}
	isRead := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	for _, sc := range scopes {
		s := strings.ToLower(strings.TrimSpace(sc))
		if s == "*" || s == "admin" || s == "read_write" {
			return true
		}
		if isRead && (s == "read" || s == "readonly" || s == "write") {
			return true
		}
		if !isRead && s == "write" {
			return true
		}
	}
	return false
}

func (s *Server) resolveTelemetryTeamScope(w http.ResponseWriter, r *http.Request) (string, bool) {
	p := principalFromReq(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return "", false
	}
	teamID := strings.TrimSpace(r.URL.Query().Get("team_id"))
	if p.IsPlatformAdmin {
		return teamID, true
	}
	if teamID == "" {
		writeErr(w, http.StatusForbidden, "forbidden", "non-admin users must specify team_id")
		return "", false
	}
	if !p.CanAccessTeam(teamID, "ROLE_OWNER", "ROLE_ADMIN", "ROLE_MEMBER", "ROLE_VIEWER") {
		writeErr(w, http.StatusForbidden, "forbidden", "insufficient team permissions")
		return "", false
	}
	return teamID, true
}

func (s *Server) handleListUsageLogs(w http.ResponseWriter, r *http.Request) {
	teamID, ok := s.resolveTelemetryTeamScope(w, r)
	if !ok {
		return
	}
	if s.opts.Ledger == nil {
		writeJSON(w, http.StatusOK, []ledger.UsageLogRecord{})
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	items, err := s.opts.Ledger.ListUsageReports(r.Context(), teamID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ledger_error", err.Error())
		return
	}
	if items == nil {
		items = []ledger.UsageLogRecord{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleUsageSummary(w http.ResponseWriter, r *http.Request) {
	teamID, ok := s.resolveTelemetryTeamScope(w, r)
	if !ok {
		return
	}
	if s.opts.Ledger == nil {
		writeJSON(w, http.StatusOK, ledger.UsageSummary{ByModel: []ledger.ModelUsageStats{}})
		return
	}
	var since time.Time
	if rawHours := r.URL.Query().Get("hours"); rawHours != "" {
		if h, err := strconv.Atoi(rawHours); err == nil && h > 0 && h <= 24*365 {
			since = time.Now().UTC().Add(-time.Duration(h) * time.Hour)
		}
	}
	sum, err := s.opts.Ledger.GetUsageSummary(r.Context(), teamID, since)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ledger_error", err.Error())
		return
	}
	if sum.ByModel == nil {
		sum.ByModel = []ledger.ModelUsageStats{}
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleListLedgerEntries(w http.ResponseWriter, r *http.Request) {
	teamID, ok := s.resolveTelemetryTeamScope(w, r)
	if !ok {
		return
	}
	if s.opts.Ledger == nil {
		writeJSON(w, http.StatusOK, []ledger.LedgerEntry{})
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	items, err := s.opts.Ledger.ListRecentLedgerEntries(r.Context(), teamID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ledger_error", err.Error())
		return
	}
	if items == nil {
		items = []ledger.LedgerEntry{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleListPricing(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	if s.opts.Ledger == nil {
		writeJSON(w, http.StatusOK, []ledger.PricingRule{})
		return
	}
	items, err := s.opts.Ledger.ListPricingRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ledger_error", err.Error())
		return
	}
	if items == nil {
		items = []ledger.PricingRule{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleUpsertPricing(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	if s.opts.Ledger == nil {
		writeErr(w, http.StatusServiceUnavailable, "ledger_unavailable", "ledger store is not configured")
		return
	}
	var rule ledger.PricingRule
	if err := decodeJSON(r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	rule.PricingVersion = strings.TrimSpace(rule.PricingVersion)
	rule.Provider = strings.TrimSpace(rule.Provider)
	rule.UpstreamModel = strings.TrimSpace(rule.UpstreamModel)
	rule.Currency = strings.ToUpper(strings.TrimSpace(rule.Currency))
	if rule.PricingVersion == "" || rule.Provider == "" || rule.UpstreamModel == "" || len(rule.Currency) != 3 {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "pricing_version, provider, upstream_model, and 3-letter currency are required")
		return
	}
	if rule.InputMicrosPer1K < 0 || rule.OutputMicrosPer1K < 0 || rule.CachedInputMicrosPer1K < 0 || rule.CacheCreationMicrosPer1K < 0 || rule.ReasoningMicrosPer1K < 0 {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "pricing rates must be >= 0")
		return
	}
	if err := s.opts.Ledger.UpsertPricingRule(r.Context(), rule); err != nil {
		writeErr(w, http.StatusInternalServerError, "ledger_error", err.Error())
		return
	}
	s.recordAudit(r, "", "pricing.upsert", "pricing_rule", rule.PricingVersion+"/"+rule.Provider+"/"+rule.UpstreamModel, "SUCCESS")
	writeJSON(w, http.StatusOK, rule)
}
