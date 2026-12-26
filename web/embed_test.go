package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerIndexAndSecurityHeaders(t *testing.T) {
	h := Handler()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("GET / Content-Type=%q, want text/html", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("GET / CSP=%q, want script-src 'self'", csp)
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("GET / X-Content-Type-Options=%q, want nosniff", nosniff)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("GET / Cache-Control=%q, want no-cache", cc)
	}

	body := rec.Body.String()
	if !strings.Contains(body, `<script type="module" src="/js/main.js"></script>`) {
		t.Fatalf("index.html missing ES module entrypoint /js/main.js")
	}
	for _, forbidden := range []string{"onclick=", "onchange=", "onsubmit=", "<style>"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Fatalf("index.html must not contain inline handler/style %q under strict CSP", forbidden)
		}
	}
}

func TestHandlerEmbeddedAssetsAndMIMETypes(t *testing.T) {
	h := Handler()

	cases := []struct {
		path     string
		wantType string
	}{
		{"/css/tokens.css", "text/css"},
		{"/css/base.css", "text/css"},
		{"/css/layout.css", "text/css"},
		{"/css/components.css", "text/css"},
		{"/css/views.css", "text/css"},
		{"/js/main.js", "application/javascript"},
		{"/js/core/api.js", "application/javascript"},
		{"/js/core/store.js", "application/javascript"},
		{"/js/core/router.js", "application/javascript"},
		{"/js/core/format.js", "application/javascript"},
		{"/js/ui/icons.js", "application/javascript"},
		{"/js/ui/toast.js", "application/javascript"},
		{"/js/ui/modal.js", "application/javascript"},
		{"/js/ui/charts.js", "application/javascript"},
		{"/js/ui/cmdk.js", "application/javascript"},
		{"/js/tabs/auth.js", "application/javascript"},
		{"/js/tabs/overview.js", "application/javascript"},
		{"/js/tabs/mykeys.js", "application/javascript"},
		{"/js/tabs/webchat.js", "application/javascript"},
		{"/js/tabs/playground.js", "application/javascript"},
		{"/js/tabs/providers.js", "application/javascript"},
		{"/js/tabs/providers-probe.js", "application/javascript"},
		{"/js/tabs/routing.js", "application/javascript"},
		{"/js/tabs/routing-observability.js", "application/javascript"},
		{"/js/tabs/teams.js", "application/javascript"},
		{"/js/tabs/teams-batch.js", "application/javascript"},
		{"/js/tabs/usage.js", "application/javascript"},
		{"/js/tabs/audit.js", "application/javascript"},
		{"/js/tabs/pricing.js", "application/javascript"},
		{"/js/tabs/pricing-catalog.js", "application/javascript"},
		{"/js/tabs/nodes.js", "application/javascript"},
		{"/js/tabs/users.js", "application/javascript"},
		{"/js/tabs/advanced.js", "application/javascript"},
		{"/js/tabs/gitops.js", "application/javascript"},
	}

	for _, tc := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status=%d, want 200", tc.path, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, tc.wantType) {
			t.Errorf("GET %s Content-Type=%q, want %q", tc.path, ct, tc.wantType)
		}
	}
}

func TestHandlerNotFound(t *testing.T) {
	h := Handler()

	req := httptest.NewRequest(http.MethodGet, "/does-not-exist.js", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /does-not-exist.js status=%d, want 404", rec.Code)
	}
}
