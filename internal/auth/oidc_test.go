package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aigw-control-plane/internal/domain"
)

func TestGenericOIDCProviderAndRefreshToken(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 srvURL,
				"authorization_endpoint": srvURL + "/authorize",
				"token_endpoint":         srvURL + "/token",
				"userinfo_endpoint":      srvURL + "/userinfo",
			})
		case "/token":
			hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
			payload, _ := json.Marshal(map[string]any{
				"iss":   srvURL,
				"sub":   "oidc-sub-42",
				"aud":   "aigw-client",
				"exp":   time.Now().Add(time.Hour).Unix(),
				"email": "sso@example.com",
				"name":  "SSO Alice",
			})
			idTok := hdr + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "at-123",
				"id_token":     idTok,
			})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":    "oidc-sub-42",
				"groups": []string{"platform-admins"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	prov, err := NewGenericOIDCProvider(OIDCConfig{
		IssuerURL:    srvURL,
		ClientID:     "aigw-client",
		ClientSecret: "secret",
		RedirectURL:  "http://localhost:18080/api/v1/auth/oidc/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	authURL := prov.AuthCodeURL("st-1", "n-1")
	if !strings.Contains(authURL, "/authorize?") || !strings.Contains(authURL, "state=st-1") {
		t.Fatalf("unexpected AuthCodeURL: %q", authURL)
	}
	ident, err := prov.ExchangeAndVerify(context.Background(), "code-abc")
	if err != nil {
		t.Fatalf("ExchangeAndVerify: %v", err)
	}
	if ident.Subject != "oidc-sub-42" || ident.Email != "sso@example.com" || len(ident.Groups) != 1 {
		t.Fatalf("unexpected identity: %+v", ident)
	}

	// Verify JWT Refresh Token isolation from Access Token.
	mgr := NewJWTManager([]byte("super-secret-jwt-key-32-bytes!!!"), 15*time.Minute)
	u := domain.CPUser{UserID: "usr_1", Username: "alice", IsPlatformAdmin: false}
	rt, _, err := mgr.IssueRefresh(u)
	if err != nil {
		t.Fatal(err)
	}
	// Refresh token must NOT pass access token Verify().
	if _, _, _, err := mgr.Verify(rt); err == nil {
		t.Fatal("refresh token must be rejected by access Verify()")
	}
	uid, err := mgr.VerifyRefresh(rt)
	if err != nil || uid != "usr_1" {
		t.Fatalf("VerifyRefresh got uid=%q err=%v", uid, err)
	}
}
