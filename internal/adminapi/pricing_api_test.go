package adminapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/controlplane/pricing"

	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestPricingCatalogSyncResolveAndOverridesAPI(t *testing.T) {
	// Mock models.dev catalog server
	mockCatalogSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"openai": {
				"id": "openai",
				"api": "https://api.openai.com/v1",
				"models": {
					"gpt-5-turbo": {"id": "gpt-5-turbo", "name": "GPT-5 Turbo", "canonical_model_id": "openai/gpt-5-turbo", "cost": {"input": 4.0, "output": 12.0, "cache_read": 0.4}}
				}
			}
		}`))
	}))
	defer mockCatalogSrv.Close()

	cat := pricing.NewCatalog(pricing.CatalogOptions{
		CatalogURL: mockCatalogSrv.URL,
		CacheDir:   t.TempDir(),
	})
	eng := pricing.NewEngine(cat)
	memLedger := ledger.NewMemoryStore()
	memLedger.SetPricingEngine(eng)

	memCfg := memory.New()
	srv := NewServer(Options{
		Store:      memCfg,
		Ledger:     memLedger,
		Pricing:    eng,
		Validator:  validator.New(memCfg, validator.Policy{}),
		AdminToken: "test-admin-token",
	})
	h := srv.Handler()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer test-admin-token")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Initial status comes from bundled_snapshot
	rec := doReq(http.MethodGet, "/api/v1/pricing/catalog/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var st pricing.CatalogStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.Source != "bundled_snapshot" || st.ModelCount < 15 {
		t.Fatalf("unexpected initial catalog status: %+v err=%v", st, err)
	}

	// 2. Manual sync pulls gpt-5-turbo from mock models.dev
	rec = doReq(http.MethodPost, "/api/v1/pricing/catalog/sync", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync HTTP %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodGet, "/api/v1/pricing/catalog/models?q=gpt-5-turbo", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("models HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var models []pricing.CatalogModelSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &models); err != nil || len(models) != 1 || models[0].Price.Input != 4.0 {
		t.Fatalf("expected synced gpt-5-turbo in catalog search, got %+v", models)
	}

	// 3. Put overrides (0.5x discount on openai) & verify interactive /resolve simulator
	rec = doReq(http.MethodPut, "/api/v1/pricing/overrides", map[string]any{
		"providers": map[string]any{
			"openai": map[string]any{
				"price_rate": 0.5,
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put overrides HTTP %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(http.MethodPost, "/api/v1/pricing/resolve", map[string]any{
		"provider": "openai",
		"model":    "gpt-5-turbo",
		"input":    1000000,
		"output":   500000,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resolved struct {
		Tariff pricing.ResolvedTariff `json:"tariff"`
		Cost   pricing.CostResult     `json:"cost"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resolved); err != nil {
		t.Fatalf("decode resolve: %v", err)
	}
	// With 0.5x rate: input=$2/1M, output=$6/1M => 1M*2 + 0.5M*6 = $5.0 = 5,000,000 micros
	if !resolved.Tariff.Found || resolved.Cost.CostMicros != 5_000_000 {
		t.Fatalf("unexpected resolved cost: %+v", resolved)
	}
}
