package adminapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestSystemConfigEndpoint(t *testing.T) {
	st := memory.New()
	srv := NewServer(Options{
		Store:              st,
		Validator:          validator.New(st, validator.Policy{}),
		AllowInsecureDev:   true,
		K8sMode:            true,
		DataPlaneURL:       "http://aigw-gateway.aigw-system.svc.cluster.local:8080",
		PublicDataPlaneURL: "https://ai.example.com/",
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/config", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got struct {
		PublicDataPlaneURL string `json:"public_data_plane_url"`
		DataPlanePort      int    `json:"data_plane_port"`
		K8sMode            bool   `json:"k8s_mode"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.PublicDataPlaneURL != "https://ai.example.com" {
		t.Fatalf("public_data_plane_url = %q, want https://ai.example.com", got.PublicDataPlaneURL)
	}
	if got.DataPlanePort != 443 {
		t.Fatalf("data_plane_port = %d, want 443", got.DataPlanePort)
	}
	if !got.K8sMode {
		t.Fatalf("expected k8s_mode=true")
	}

	// Fallback to internal DataPlaneURL port when PublicDataPlaneURL is empty.
	srv2 := NewServer(Options{
		Store:            st,
		Validator:        validator.New(st, validator.Policy{}),
		AllowInsecureDev: true,
		DataPlaneURL:     "http://govoy:8088",
	})
	rec2 := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/system/config", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("status2 = %d", rec2.Code)
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode2: %v", err)
	}
	if got.PublicDataPlaneURL != "" || got.DataPlanePort != 8088 {
		t.Fatalf("got %+v, want empty public url and port 8088", got)
	}
}
