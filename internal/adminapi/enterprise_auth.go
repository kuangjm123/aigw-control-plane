package adminapi

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"aigw-control-plane/internal/domain"
)

const oidcStateCookieName = "aigw_oidc_state"

func (s *Server) handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	if s.opts.JWT == nil {
		writeErr(w, http.StatusServiceUnavailable, "jwt_unavailable", "JWT manager not configured")
		return
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	uid, err := s.opts.JWT.VerifyRefresh(strings.TrimSpace(req.RefreshToken))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid or expired refresh token")
		return
	}
	u, err := s.opts.Store.GetUserByID(r.Context(), uid)
	if err != nil || u.Status != "ACTIVE" {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "user disabled or not found")
		return
	}
	accessTok, exp, err := s.opts.JWT.Issue(*u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "jwt_error", err.Error())
		return
	}
	refreshTok, _, _ := s.opts.JWT.IssueRefresh(*u)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessTok,
		"refresh_token": refreshTok,
		"expires_at":    exp,
		"user":          u,
	})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.opts.OIDC == nil {
		writeErr(w, http.StatusNotImplemented, "oidc_disabled", "OIDC SSO provider is not configured")
		return
	}
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	state := hex.EncodeToString(buf[:8])
	nonce := hex.EncodeToString(buf[8:])
	authURL := s.opts.OIDC.AuthCodeURL(state, nonce)
	if authURL == "" {
		writeErr(w, http.StatusBadGateway, "oidc_error", "failed to build OIDC authorization URL")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state,
		Path:     "/api/v1/auth/oidc",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
		MaxAge:   600,
	})
	if r.URL.Query().Get("redirect") == "true" {
		http.Redirect(w, r, authURL, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"authorization_url": authURL,
		"state":             state,
	})
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.opts.OIDC == nil || s.opts.JWT == nil {
		writeErr(w, http.StatusNotImplemented, "oidc_disabled", "OIDC SSO provider is not configured")
		return
	}
	queryState := strings.TrimSpace(r.URL.Query().Get("state"))
	cookie, cErr := r.Cookie(oidcStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/v1/auth/oidc",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
		MaxAge:   -1,
	})
	if cErr != nil || queryState == "" || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(queryState), []byte(cookie.Value)) != 1 {
		writeErr(w, http.StatusBadRequest, "invalid_state", "missing or mismatched OIDC state parameter")
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		writeErr(w, http.StatusBadRequest, "missing_code", "missing OIDC authorization code")
		return
	}
	ident, err := s.opts.OIDC.ExchangeAndVerify(r.Context(), code)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "oidc_failed", err.Error())
		return
	}
	username := ident.Name
	if username == "" {
		username = ident.Email
	}
	if username == "" {
		username = ident.Subject
	}
	uid := "oidc_" + sanitizeOIDCUserID(ident.Subject)
	u, err := s.opts.Store.GetUserByID(r.Context(), uid)
	if err != nil {
		u, err = s.opts.Store.UpsertUser(r.Context(), domain.CPUser{
			UserID:          uid,
			Username:        username,
			Email:           ident.Email,
			OIDCSubject:     ident.Subject,
			IsPlatformAdmin: false,
			Status:          "ACTIVE",
		})
		if err != nil {
			writeStoreErr(w, err)
			return
		}
	}
	if u.Status != "ACTIVE" {
		writeErr(w, http.StatusForbidden, "user_disabled", "account is disabled")
		return
	}
	accessTok, exp, err := s.opts.JWT.Issue(*u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "jwt_error", err.Error())
		return
	}
	refreshTok, _, _ := s.opts.JWT.IssueRefresh(*u)
	_ = s.opts.Store.AppendAuditLog(r.Context(), domain.AuditLog{
		ActorUserID:  u.UserID,
		ActorType:    "USER",
		Action:       "user.oidc_login",
		ResourceType: "cp_user",
		ResourceID:   u.UserID,
		SourceIP:     r.RemoteAddr,
		Result:       "SUCCESS",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessTok,
		"refresh_token": refreshTok,
		"expires_at":    exp,
		"user":          u,
	})
}

// handleRotateMasterKey re-encrypts all active secrets stored under older
// key_ids using the MasterKeyRing's current active_key_id.
func (s *Server) handleRotateMasterKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	if s.opts.Keys == nil {
		writeErr(w, http.StatusServiceUnavailable, "kms_unavailable", "master key ring is not configured")
		return
	}
	ctx := r.Context()
	bundle, err := s.opts.Store.LoadFullBundle(ctx)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	activeKeyID := s.opts.Keys.ActiveKeyID()
	rotated := 0
	skipped := 0
	for _, meta := range bundle.Secrets {
		ver, ok := bundle.SecretVersions[meta.Name]
		if !ok {
			continue
		}
		if ver.KeyID == activeKeyID {
			skipped++
			continue
		}
		plain, err := s.opts.Keys.Decrypt(meta.Name, ver.Version, string(meta.Kind), ver.KeyID, ver.Nonce, ver.Ciphertext)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "decrypt_error", fmt.Sprintf("decrypt %q: %v", meta.Name, err))
			return
		}
		nextVer := meta.ActiveVersion + 1
		newKeyID, nonce, ct, shaHex, err := s.opts.Keys.Encrypt(meta.Name, nextVer, string(meta.Kind), plain)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "encrypt_error", fmt.Sprintf("encrypt %q: %v", meta.Name, err))
			return
		}
		newVer := domain.SecretVersion{
			KeyID:         newKeyID,
			Nonce:         nonce,
			Ciphertext:    ct,
			PayloadSHA256: shaHex,
			CertSubject:   ver.CertSubject,
			CertNotBefore: ver.CertNotBefore,
			CertNotAfter:  ver.CertNotAfter,
		}
		if _, err := s.opts.Store.PutSecret(ctx, meta, newVer, actorName(r)); err != nil {
			writeStoreErr(w, err)
			return
		}
		rotated++
	}
	s.recordAudit(r, "", "kms.rotate_master_key", "master_key", activeKeyID, "SUCCESS")
	writeJSON(w, http.StatusOK, map[string]any{
		"active_key_id": activeKeyID,
		"rotated":       rotated,
		"skipped":       skipped,
	})
}

func sanitizeOIDCUserID(sub string) string {
	var b strings.Builder
	for _, r := range sub {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 40 {
			break
		}
	}
	if b.Len() == 0 {
		return "user"
	}
	return b.String()
}
