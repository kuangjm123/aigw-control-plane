package ca

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"google.golang.org/grpc/metadata"
)

var validNodeIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// Authenticator validates a caller's token and returns its canonical SPIFFE ID.
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (spiffeID string, err error)
}

// TokenReviewAuthenticator validates Kubernetes Projected ServiceAccount JWT
// tokens using the Kubernetes TokenReview API.
type TokenReviewAuthenticator struct {
	K8s         *K8sSyncConfig
	TrustDomain string
	Audience    string
}

// Authenticate verifies token via K8s TokenReview and returns spiffe://<td >/ns/<ns>/sa/<sa>.
func (a *TokenReviewAuthenticator) Authenticate(ctx context.Context, token string) (string, error) {
	if a.K8s == nil || a.K8s.APIServerURL == "" {
		return "", errors.New("k8s tokenreview not configured")
	}
	aud := a.Audience
	if aud == "" {
		aud = "aigw-ca"
	}
	reqBody := map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenReview",
		"spec": map[string]any{
			"token":     token,
			"audiences": []string{aud},
		},
	}
	var resp struct {
		Status struct {
			Authenticated bool   `json:"authenticated"`
			Error         string `json:"error"`
			User          struct {
				Username string `json:"username"`
			} `json:"user"`
		} `json:"status"`
	}
	if _, err := k8sDoJSON(ctx, a.K8s, http.MethodPost, "/apis/authentication.k8s.io/v1/tokenreviews", reqBody, &resp); err != nil {
		return "", fmt.Errorf("tokenreview call: %w", err)
	}
	if !resp.Status.Authenticated {
		return "", fmt.Errorf("tokenreview rejected: %s", resp.Status.Error)
	}
	parts := strings.Split(resp.Status.User.Username, ":")
	if len(parts) != 4 || parts[0] != "system" || parts[1] != "serviceaccount" {
		return "", fmt.Errorf("unexpected tokenreview username %q", resp.Status.User.Username)
	}
	td := a.TrustDomain
	if td == "" {
		td = DefaultTrustDomain
	}
	return fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", td, parts[2], parts[3]), nil
}

// JoinTokenAuthenticator validates a static shared join token for Docker /
// standalone deployments.
type JoinTokenAuthenticator struct {
	ExpectedToken string
	TrustDomain   string
	Namespace     string
}

// Authenticate verifies token against ExpectedToken and derives the node's SPIFFE ID.
func (a *JoinTokenAuthenticator) Authenticate(ctx context.Context, token string) (string, error) {
	if a.ExpectedToken == "" {
		return "", errors.New("join token is not configured")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(a.ExpectedToken)) != 1 {
		return "", errors.New("invalid join token")
	}
	sa := "govoy-gateway"
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("x-aigw-node-id"); len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			cand := strings.TrimSpace(vals[0])
			if !validNodeIDRe.MatchString(cand) {
				return "", errors.New("invalid x-aigw-node-id format")
			}
			sa = cand
		}
	}
	ns := a.Namespace
	if ns == "" {
		ns = "docker"
	}
	td := a.TrustDomain
	if td == "" {
		td = DefaultTrustDomain
	}
	return fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", td, ns, sa), nil
}
