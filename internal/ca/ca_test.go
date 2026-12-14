package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	cav1 "go-voy/api/ca/v1"
)

func makeCSR(t *testing.T, spiffeURI string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(spiffeURI)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: spiffeURI},
		URIs:    []*url.URL{u},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestCAServerTokenReviewAndCSREnforcement(t *testing.T) {
	ctx := context.Background()
	caInst, err := NewOrLoad(ctx, Options{TrustDomain: "cluster.local"})
	if err != nil {
		t.Fatalf("NewOrLoad: %v", err)
	}

	k8sMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/apis/authentication.k8s.io/v1/tokenreviews" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": map[string]any{
					"authenticated": true,
					"user":          map[string]any{"username": "system:serviceaccount:aigw-system:aigw-gateway"},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer k8sMock.Close()

	auth := &TokenReviewAuthenticator{
		K8s:         &K8sSyncConfig{APIServerURL: k8sMock.URL, HTTPClient: k8sMock.Client()},
		TrustDomain: "cluster.local",
	}
	srv := NewServer(caInst, auth)

	// 1. Valid Token + matching SPIFFE CSR
	callCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer valid-sa-jwt"))
	resp, err := srv.CreateCertificate(callCtx, &cav1.CreateCertificateRequest{
		CsrPem:          makeCSR(t, "spiffe://cluster.local/ns/aigw-system/sa/aigw-gateway"),
		ValiditySeconds: 3600,
	})
	if err != nil {
		t.Fatalf("CreateCertificate valid: %v", err)
	}
	if len(resp.CertChainPem) != 2 {
		t.Fatalf("expected 2 certs in chain, got %d", len(resp.CertChainPem))
	}
	blk, _ := pem.Decode([]byte(resp.CertChainPem[0]))
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: caInst.RootPool()}); err != nil {
		t.Fatalf("leaf verify failed: %v", err)
	}

	// 2. Tampered CSR claiming another serviceaccount must be rejected
	_, err = srv.CreateCertificate(callCtx, &cav1.CreateCertificateRequest{
		CsrPem: makeCSR(t, "spiffe://cluster.local/ns/kube-system/sa/admin"),
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for tampered CSR, got %v", err)
	}
}

func TestJoinTokenAuthenticatorAndServerCertProvider(t *testing.T) {
	ctx := context.Background()
	caInst, err := NewOrLoad(ctx, Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewOrLoad DataDir: %v", err)
	}
	auth := &JoinTokenAuthenticator{ExpectedToken: "secret-join-123", TrustDomain: "cluster.local"}
	srv := NewServer(caInst, auth)

	badCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer wrong"))
	if _, err := srv.CreateCertificate(badCtx, &cav1.CreateCertificateRequest{CsrPem: makeCSR(t, "spiffe://cluster.local/ns/docker/sa/govoy-01")}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for bad join token, got %v", err)
	}

	goodCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer secret-join-123", "x-aigw-node-id", "govoy-01"))
	if _, err := srv.CreateCertificate(goodCtx, &cav1.CreateCertificateRequest{CsrPem: makeCSR(t, "spiffe://cluster.local/ns/docker/sa/govoy-01")}); err != nil {
		t.Fatalf("expected valid join token to succeed: %v", err)
	}

	prov, err := NewServerCertProvider(caInst, []string{"control-plane", "localhost"}, time.Hour)
	if err != nil {
		t.Fatalf("NewServerCertProvider: %v", err)
	}
	if prov.TLSConfig(true).ClientCAs == nil {
		t.Fatal("expected ClientCAs to be populated")
	}
}
