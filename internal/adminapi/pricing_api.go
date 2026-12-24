package adminapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go-voy/pkg/controlplane/pricing"

	"aigw-control-plane/internal/providerprobe"
)

func (s *Server) ingestUpstreamModelPricing(providerID string, models []providerprobe.ModelEntry) {
	if s.opts.Pricing == nil || strings.TrimSpace(providerID) == "" || len(models) == 0 {
		return
	}
	prices := make(map[string]pricing.Price)
	for _, m := range models {
		if m.Pricing != nil {
			prices[m.ID] = m.Pricing.Clone()
		}
	}
	if len(prices) > 0 {
		s.opts.Pricing.SetUpstreamModelPrices(providerID, prices)
	}
}

func (s *Server) handlePricingCatalogStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.opts.Pricing.Catalog().Status())
}

func (s *Server) handlePricingCatalogSync(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	syncCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.opts.Pricing.Sync(syncCtx); err != nil {
		s.recordAudit(r, "", "pricing.catalog.sync", "pricing_catalog", "models.dev", "ERROR")
		writeErr(w, http.StatusBadGateway, "catalog_sync_failed", err.Error())
		return
	}
	st := s.opts.Pricing.Catalog().Status()
	s.recordAudit(r, "", "pricing.catalog.sync", "pricing_catalog", "models.dev", "SUCCESS")
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePricingCatalogModels(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	provider := strings.TrimSpace(r.URL.Query().Get("provider"))
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	items := s.opts.Pricing.Catalog().SearchModels(provider, query, limit)
	if items == nil {
		items = []pricing.CatalogModelSummary{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePricingResolve(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var req struct {
		Provider     string `json:"provider"`
		BaseURL      string `json:"base_url"`
		KeyID        string `json:"key_id"`
		Model        string `json:"model"`
		Served       string `json:"served"`
		OccurredAt   string `json:"occurred_at"`
		Input        int64  `json:"input"`
		Output       int64  `json:"output"`
		CacheRead    int64  `json:"cache_read"`
		CacheWrite   int64  `json:"cache_write"`
		CacheWrite1h int64  `json:"cache_write_1h"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Model) == "" && strings.TrimSpace(req.Served) == "" {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "model or served is required")
		return
	}
	var occ time.Time
	if ts := strings.TrimSpace(req.OccurredAt); ts != "" {
		parsed, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", "occurred_at must be RFC3339 timestamp")
			return
		}
		occ = parsed
	}
	tariff, cost := s.opts.Pricing.ComputeCost(pricing.ResolveRequest{
		Provider:   req.Provider,
		BaseURL:    req.BaseURL,
		KeyID:      req.KeyID,
		Model:      req.Model,
		Served:     req.Served,
		OccurredAt: occ,
	}, pricing.NormalizedUsage{
		Input:        req.Input,
		Output:       req.Output,
		CacheRead:    req.CacheRead,
		CacheWrite:   req.CacheWrite,
		CacheWrite1h: req.CacheWrite1h,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"tariff": tariff,
		"cost":   cost,
	})
}

func (s *Server) handleGetPricingOverrides(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.opts.Pricing.GetOverrides())
}

func (s *Server) handlePutPricingOverrides(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	var ov pricing.OverridesConfig
	if err := decodeJSON(r, &ov); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := s.opts.Pricing.SetOverrides(ov); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", err.Error())
		return
	}
	s.recordAudit(r, "", "pricing.overrides.update", "pricing_overrides", "global", "SUCCESS")
	writeJSON(w, http.StatusOK, s.opts.Pricing.GetOverrides())
}
