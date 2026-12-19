package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OIDCConfig configures a standard OpenID Connect provider (Keycloak, Okta,
// Google, GitHub Enterprise, Feishu/Lark, etc.).
type OIDCConfig struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	HTTPClient   *http.Client
}

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// GenericOIDCProvider implements OIDCProvider using OIDC Discovery, Auth Code
// exchange, and ID Token + UserInfo identity resolution.
type GenericOIDCProvider struct {
	cfg        OIDCConfig
	httpClient *http.Client

	mu   sync.RWMutex
	disc *oidcDiscoveryDoc
}

// NewGenericOIDCProvider constructs a GenericOIDCProvider. Discovery metadata
// is fetched lazily on first use (or eagerly via Discover).
func NewGenericOIDCProvider(cfg OIDCConfig) (*GenericOIDCProvider, error) {
	if strings.TrimSpace(cfg.IssuerURL) == "" || strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("oidc: issuer_url and client_id are required")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &GenericOIDCProvider{cfg: cfg, httpClient: hc}, nil
}

// Discover fetches /.well-known/openid-configuration from the issuer.
func (p *GenericOIDCProvider) Discover(ctx context.Context) (*oidcDiscoveryDoc, error) {
	p.mu.RLock()
	if p.disc != nil {
		d := p.disc
		p.mu.RUnlock()
		return d, nil
	}
	p.mu.RUnlock()

	wellKnown := strings.TrimRight(p.cfg.IssuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("oidc discovery status=%d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("oidc discovery decode: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" {
		return nil, errors.New("oidc discovery missing authorization_endpoint or token_endpoint")
	}
	p.mu.Lock()
	p.disc = &doc
	p.mu.Unlock()
	return &doc, nil
}

// AuthCodeURL returns the provider authorization URL for initiating SSO login.
func (p *GenericOIDCProvider) AuthCodeURL(state, nonce string) string {
	doc, err := p.Discover(context.Background())
	if err != nil {
		return ""
	}
	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", state)
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// ExchangeAndVerify exchanges the authorization code for tokens and resolves
// the caller's ExternalIdentity from the ID token and/or UserInfo endpoint.
func (p *GenericOIDCProvider) ExchangeAndVerify(ctx context.Context, code string) (*ExternalIdentity, error) {
	if strings.TrimSpace(code) == "" {
		return nil, errors.New("oidc: empty authorization code")
	}
	doc, err := p.Discover(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {p.cfg.RedirectURL},
		"client_id":    {p.cfg.ClientID},
	}
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc token exchange: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("oidc token exchange status=%d: %s", resp.StatusCode, string(raw))
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokResp); err != nil {
		return nil, fmt.Errorf("oidc token decode: %w", err)
	}

	ident := &ExternalIdentity{}
	if tokResp.IDToken != "" {
		if err := parseIDTokenClaims(tokResp.IDToken, doc.Issuer, p.cfg.ClientID, ident); err != nil {
			return nil, err
		}
	}
	if doc.UserinfoEndpoint != "" && tokResp.AccessToken != "" {
		if ui, uiErr := p.fetchUserInfo(ctx, doc.UserinfoEndpoint, tokResp.AccessToken); uiErr == nil {
			if ident.Subject == "" {
				ident.Subject = ui.Subject
			}
			if ident.Email == "" {
				ident.Email = ui.Email
			}
			if ident.Name == "" {
				ident.Name = ui.Name
			}
			if len(ident.Groups) == 0 {
				ident.Groups = ui.Groups
			}
		}
	}
	if ident.Subject == "" {
		return nil, errors.New("oidc: missing subject claim")
	}
	return ident, nil
}

func parseIDTokenClaims(idToken, wantIssuer, wantAud string, out *ExternalIdentity) error {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return errors.New("oidc: malformed id_token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("oidc: decode id_token payload: %w", err)
	}
	var claims struct {
		Iss    string   `json:"iss"`
		Sub    string   `json:"sub"`
		Aud    any      `json:"aud"`
		Exp    int64    `json:"exp"`
		Email  string   `json:"email"`
		Name   string   `json:"name"`
		Groups []string `json:"groups"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return fmt.Errorf("oidc: unmarshal id_token claims: %w", err)
	}
	if wantIssuer != "" {
		if claims.Iss == "" || strings.TrimRight(claims.Iss, "/") != strings.TrimRight(wantIssuer, "/") {
			return fmt.Errorf("oidc: issuer mismatch got %q want %q", claims.Iss, wantIssuer)
		}
	}
	if claims.Exp <= 0 {
		return errors.New("oidc: missing id_token exp claim")
	}
	if time.Now().UTC().Unix() > claims.Exp {
		return errors.New("oidc: id_token expired")
	}
	if wantAud != "" {
		matched := false
		switch a := claims.Aud.(type) {
		case string:
			matched = a == wantAud
		case []any:
			for _, item := range a {
				if s, ok := item.(string); ok && s == wantAud {
					matched = true
					break
				}
			}
		}
		if !matched {
			return errors.New("oidc: audience mismatch")
		}
	}
	out.Subject = claims.Sub
	out.Email = claims.Email
	out.Name = claims.Name
	out.Groups = claims.Groups
	return nil
}

func (p *GenericOIDCProvider) fetchUserInfo(ctx context.Context, endpoint, accessToken string) (*ExternalIdentity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("oidc userinfo status=%d", resp.StatusCode)
	}
	var ui struct {
		Sub    string   `json:"sub"`
		Email  string   `json:"email"`
		Name   string   `json:"name"`
		Groups []string `json:"groups"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ui); err != nil {
		return nil, err
	}
	return &ExternalIdentity{Subject: ui.Sub, Email: ui.Email, Name: ui.Name, Groups: ui.Groups}, nil
}
