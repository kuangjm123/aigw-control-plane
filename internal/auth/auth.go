// Package auth implements password hashing, HMAC-SHA256 JWT tokens,
// SHA-256 API tokens, OIDC extension point, and multi-team RBAC authorization.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"aigw-control-plane/internal/domain"
)

// OIDCProvider defines the extension point for enterprise SSO integration.
type OIDCProvider interface {
	AuthCodeURL(state, nonce string) string
	ExchangeAndVerify(ctx context.Context, code string) (*ExternalIdentity, error)
}

// ExternalIdentity represents an authenticated OIDC user claim set.
type ExternalIdentity struct {
	Subject string
	Email   string
	Name    string
	Groups  []string
}

// Principal represents the authenticated caller attached to a request context.
type Principal struct {
	UserID          string            `json:"user_id"`
	Username        string            `json:"username"`
	ActorType       string            `json:"actor_type"` // USER | API_TOKEN | SYSTEM
	IsPlatformAdmin bool              `json:"is_platform_admin"`
	TeamRoles       map[string]string `json:"team_roles,omitempty"` // team_id -> ROLE_OWNER/ADMIN/MEMBER/VIEWER
	Scopes          []string          `json:"scopes,omitempty"`
}

// CanAccessTeam reports whether the caller has at least the required role in teamID.
func (p *Principal) CanAccessTeam(teamID string, allowedRoles ...string) bool {
	if p == nil {
		return false
	}
	if p.IsPlatformAdmin {
		return true
	}
	role, ok := p.TeamRoles[teamID]
	if !ok {
		return false
	}
	if len(allowedRoles) == 0 {
		return true
	}
	for _, r := range allowedRoles {
		if role == r {
			return true
		}
	}
	return false
}

// HashPassword hashes a plaintext password using scrypt with a random 16-byte salt.
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := scrypt.Key([]byte(password), salt, 32768, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return "scrypt$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(dk), nil
}

// VerifyPassword checks a plaintext password against a stored scrypt hash.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 3 || parts[0] != "scrypt" {
		return false
	}
	salt, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	got, err := scrypt.Key([]byte(password), salt, 32768, 8, 1, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// GenerateAPIToken creates a `cpk_<id>.<secret>` token and its SHA-256 hash.
func GenerateAPIToken() (tokenID, rawToken string, hash []byte, err error) {
	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", "", nil, err
	}
	var secBytes [24]byte
	if _, err := rand.Read(secBytes[:]); err != nil {
		return "", "", nil, err
	}
	tokenID = "cpk_" + hex.EncodeToString(idBytes[:])
	rawToken = tokenID + "." + base64.RawURLEncoding.EncodeToString(secBytes[:])
	sum := sha256.Sum256([]byte(rawToken))
	return tokenID, rawToken, sum[:], nil
}

// HashAPIToken computes the SHA-256 hash of a raw API token.
func HashAPIToken(rawToken string) []byte {
	sum := sha256.Sum256([]byte(rawToken))
	return sum[:]
}

// JWTManager issues and verifies HS256 JWT access tokens.
type JWTManager struct {
	secret []byte
	ttl    time.Duration
}

// NewJWTManager constructs a JWTManager with a signing key and token TTL.
func NewJWTManager(secret []byte, ttl time.Duration) *JWTManager {
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &JWTManager{secret: cp, ttl: ttl}
}

type jwtClaims struct {
	Sub             string `json:"sub"`
	Username        string `json:"username"`
	IsPlatformAdmin bool   `json:"adm,omitempty"`
	TokenType       string `json:"typ,omitempty"` // "access" | "refresh"
	Iat             int64  `json:"iat"`
	Exp             int64  `json:"exp"`
}

// Issue signs an access JWT for user u.
func (m *JWTManager) Issue(u domain.CPUser) (string, time.Time, error) {
	return m.sign(u, "access", m.ttl)
}

// IssueRefresh signs a long-lived (7-day) refresh JWT for user u.
func (m *JWTManager) IssueRefresh(u domain.CPUser) (string, time.Time, error) {
	return m.sign(u, "refresh", 7*24*time.Hour)
}

func (m *JWTManager) sign(u domain.CPUser, tokType string, ttl time.Duration) (string, time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(ttl)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claimsBytes, err := json.Marshal(jwtClaims{
		Sub:             u.UserID,
		Username:        u.Username,
		IsPlatformAdmin: u.IsPlatformAdmin,
		TokenType:       tokType,
		Iat:             now.Unix(),
		Exp:             exp.Unix(),
	})
	if err != nil {
		return "", time.Time{}, err
	}
	payload := base64.RawURLEncoding.EncodeToString(claimsBytes)
	signingInput := hdr + "." + payload
	mac := hmac.New(sha256.New, m.secret)
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, exp, nil
}

// Verify validates an access JWT and returns its claims.
func (m *JWTManager) Verify(token string) (userID, username string, isAdmin bool, err error) {
	c, err := m.parseAndVerify(token)
	if err != nil {
		return "", "", false, err
	}
	if c.TokenType == "refresh" {
		return "", "", false, errors.New("refresh token cannot be used as access token")
	}
	return c.Sub, c.Username, c.IsPlatformAdmin, nil
}

// VerifyRefresh validates a refresh JWT and returns the user ID.
func (m *JWTManager) VerifyRefresh(token string) (string, error) {
	c, err := m.parseAndVerify(token)
	if err != nil {
		return "", err
	}
	if c.TokenType != "refresh" {
		return "", errors.New("not a refresh token")
	}
	return c.Sub, nil
}

func (m *JWTManager) parseAndVerify(token string) (*jwtClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, m.secret)
	_, _ = mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || subtle.ConstantTimeCompare(expectedSig, gotSig) != 1 {
		return nil, errors.New("invalid jwt signature")
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode jwt claims: %w", err)
	}
	var c jwtClaims
	if err := json.Unmarshal(rawClaims, &c); err != nil {
		return nil, fmt.Errorf("unmarshal jwt claims: %w", err)
	}
	if time.Now().UTC().Unix() > c.Exp {
		return nil, errors.New("jwt expired")
	}
	return &c, nil
}
