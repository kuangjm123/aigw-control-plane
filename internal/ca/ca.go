// Package ca implements a lightweight Higress/Istio-compatible Certificate
// Authority for issuing and rotating short-lived SPIFFE X.509 certificates.
package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	DefaultTrustDomain = "cluster.local"
	DefaultLeafTTL     = 24 * time.Hour
	DefaultMaxTTL      = 7 * 24 * time.Hour
	DefaultRootTTL     = 10 * 365 * 24 * time.Hour
)

// K8sSyncConfig configures CA persistence and root-cert ConfigMap distribution in K8s mode.
type K8sSyncConfig struct {
	APIServerURL    string
	BearerToken     string
	BearerTokenFile string // preferred in K8s: dynamically re-read so projected SA token rotation never expires
	Namespace       string
	HTTPClient      *http.Client
	SecretName      string // default: aigw-ca-secret
	ConfigMap       string // default: aigw-ca-root-cert
}

// Options configures CA initialization.
type Options struct {
	TrustDomain string
	DataDir     string
	MaxTTL      time.Duration
	DefaultTTL  time.Duration
	K8s         *K8sSyncConfig
}

// CA holds the Root CA certificate and signing key.
type CA struct {
	mu          sync.RWMutex
	trustDomain string
	maxTTL      time.Duration
	defaultTTL  time.Duration
	rootCert    *x509.Certificate
	rootPEM     []byte
	signerKey   *ecdsa.PrivateKey
}

// NewOrLoad initializes the CA from K8s Secret, DataDir, or ephemeral keygen.
func NewOrLoad(ctx context.Context, opts Options) (*CA, error) {
	td := strings.TrimSpace(opts.TrustDomain)
	if td == "" {
		td = DefaultTrustDomain
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxTTL
	}
	defTTL := opts.DefaultTTL
	if defTTL <= 0 {
		defTTL = DefaultLeafTTL
	}

	ca := &CA{
		trustDomain: td,
		maxTTL:      maxTTL,
		defaultTTL:  defTTL,
	}

	var certPEM, keyPEM []byte
	var err error

	if opts.K8s != nil && opts.K8s.APIServerURL != "" {
		certPEM, keyPEM, err = loadFromK8sSecret(ctx, opts.K8s)
		if err != nil {
			certPEM, keyPEM, err = generateRootCA(td)
			if err != nil {
				return nil, err
			}
			if statusCode, saveErr := saveToK8sSecret(ctx, opts.K8s, certPEM, keyPEM); saveErr != nil {
				if statusCode == http.StatusConflict {
					// Another replica created the Root CA secret first; load the winner to prevent split-brain.
					if wCert, wKey, lErr := loadFromK8sSecret(ctx, opts.K8s); lErr == nil {
						certPEM, keyPEM = wCert, wKey
					} else {
						return nil, fmt.Errorf("ca: secret conflict reload failed: %w", lErr)
					}
				} else {
					log.Printf("ca: warning: failed to persist root CA to k8s secret: %v", saveErr)
				}
			}
		}
		if cmErr := syncRootConfigMap(ctx, opts.K8s, certPEM); cmErr != nil {
			log.Printf("ca: warning: failed to sync root CA configmap: %v", cmErr)
		}
	} else if opts.DataDir != "" {
		certPath := filepath.Join(opts.DataDir, "ca-cert.pem")
		keyPath := filepath.Join(opts.DataDir, "ca-key.pem")
		certPEM, err = os.ReadFile(certPath)
		if err == nil {
			keyPEM, err = os.ReadFile(keyPath)
		}
		if err != nil {
			certPEM, keyPEM, err = generateRootCA(td)
			if err != nil {
				return nil, err
			}
			if mkErr := os.MkdirAll(opts.DataDir, 0o755); mkErr != nil {
				return nil, fmt.Errorf("ca: mkdir %s: %w", opts.DataDir, mkErr)
			}
			if wErr := os.WriteFile(certPath, certPEM, 0o644); wErr != nil {
				return nil, fmt.Errorf("ca: write %s: %w", certPath, wErr)
			}
			if wErr := os.WriteFile(filepath.Join(opts.DataDir, "root-cert.pem"), certPEM, 0o644); wErr != nil {
				return nil, fmt.Errorf("ca: write root-cert.pem: %w", wErr)
			}
			if wErr := os.WriteFile(keyPath, keyPEM, 0o600); wErr != nil {
				return nil, fmt.Errorf("ca: write %s: %w", keyPath, wErr)
			}
		} else {
			_ = os.WriteFile(filepath.Join(opts.DataDir, "root-cert.pem"), certPEM, 0o644)
		}
	} else {
		certPEM, keyPEM, err = generateRootCA(td)
		if err != nil {
			return nil, err
		}
	}

	if err := ca.loadMaterial(certPEM, keyPEM); err != nil {
		return nil, err
	}
	return ca, nil
}

func (c *CA) loadMaterial(certPEM, keyPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("ca: invalid root cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("ca: parse root cert: %w", err)
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return errors.New("ca: invalid root key PEM")
	}
	key, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		return fmt.Errorf("ca: parse root key: %w", err)
	}
	c.mu.Lock()
	c.rootCert = cert
	c.rootPEM = append([]byte(nil), certPEM...)
	c.signerKey = key
	c.mu.Unlock()
	return nil
}

// TrustDomain returns the configured SPIFFE trust domain.
func (c *CA) TrustDomain() string {
	return c.trustDomain
}

// RootPEM returns a copy of the Root CA PEM bytes.
func (c *CA) RootPEM() []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]byte(nil), c.rootPEM...)
}

// RootPool returns an x509.CertPool containing the Root CA.
func (c *CA) RootPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.RootPEM())
	return pool
}

// SignCSR validates a PKCS#10 CSR, enforces that its sole SAN URI matches
// expectedSPIFFE, and returns [leafPEM, rootPEM].
func (c *CA) SignCSR(csrPEM string, expectedSPIFFE string, requestedTTL time.Duration) ([]string, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return nil, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %w", err)
	}
	if len(csr.URIs) != 1 || csr.URIs[0].String() != expectedSPIFFE {
		return nil, fmt.Errorf("CSR SAN URI %v does not match authenticated identity %q", csr.URIs, expectedSPIFFE)
	}

	ttl := requestedTTL
	if ttl <= 0 {
		ttl = c.defaultTTL
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}

	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{},
		NotBefore:    now.Add(-2 * time.Minute),
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		URIs:         csr.URIs,
	}

	c.mu.RLock()
	rootCert := c.rootCert
	signerKey := c.signerKey
	rootPEM := string(c.rootPEM)
	c.mu.RUnlock()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, csr.PublicKey, signerKey)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return []string{leafPEM, rootPEM}, nil
}

// IssueServerCert issues a server TLS certificate signed by this CA for the given DNS names.
func (c *CA) IssueServerCert(dnsNames []string, ttl time.Duration) (*tls.Certificate, error) {
	if ttl <= 0 {
		ttl = c.defaultTTL
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var ips []net.IP
	for _, dn := range dnsNames {
		if strings.EqualFold(dn, "localhost") {
			ips = append(ips, net.IPv4(127, 0, 0, 1), net.IPv6loopback)
			break
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "aigw-control-plane"},
		NotBefore:    now.Add(-2 * time.Minute),
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}

	c.mu.RLock()
	rootCert := c.rootCert
	signerKey := c.signerKey
	rootPEM := c.rootPEM
	c.mu.RUnlock()

	der, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, &priv.PublicKey, signerKey)
	if err != nil {
		return nil, err
	}
	certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), rootPEM...)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	tlsCert.Leaf, _ = x509.ParseCertificate(der)
	return &tlsCert, nil
}

func generateRootCA(trustDomain string) ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"aigw"}, CommonName: "aigw-ca." + trustDomain},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(DefaultRootTTL),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func k8sDoJSON(ctx context.Context, cfg *K8sSyncConfig, method, path string, body any, out any) (int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(cfg.APIServerURL, "/")+path, rdr)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok := cfg.BearerToken
	if cfg.BearerTokenFile != "" {
		if raw, rErr := os.ReadFile(cfg.BearerTokenFile); rErr == nil {
			if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
				tok = trimmed
			}
		}
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, fmt.Errorf("k8s %s %s status=%d: %s", method, path, resp.StatusCode, string(b))
	}
	if out != nil {
		return resp.StatusCode, json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, nil
}

func loadFromK8sSecret(ctx context.Context, cfg *K8sSyncConfig) ([]byte, []byte, error) {
	name := cfg.SecretName
	if name == "" {
		name = "aigw-ca-secret"
	}
	ns := cfg.Namespace
	if ns == "" {
		ns = "aigw-system"
	}
	var sec struct {
		Data map[string]string `json:"data"`
	}
	_, err := k8sDoJSON(ctx, cfg, http.MethodGet, fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", ns, name), nil, &sec)
	if err != nil {
		return nil, nil, err
	}
	certPEM, err := base64.StdEncoding.DecodeString(sec.Data["ca-cert.pem"])
	if err != nil || len(certPEM) == 0 {
		return nil, nil, errors.New("missing ca-cert.pem in secret")
	}
	keyPEM, err := base64.StdEncoding.DecodeString(sec.Data["ca-key.pem"])
	if err != nil || len(keyPEM) == 0 {
		return nil, nil, errors.New("missing ca-key.pem in secret")
	}
	return certPEM, keyPEM, nil
}

func saveToK8sSecret(ctx context.Context, cfg *K8sSyncConfig, certPEM, keyPEM []byte) (int, error) {
	name := cfg.SecretName
	if name == "" {
		name = "aigw-ca-secret"
	}
	ns := cfg.Namespace
	if ns == "" {
		ns = "aigw-system"
	}
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"type":       "Opaque",
		"data": map[string]string{
			"ca-cert.pem": base64.StdEncoding.EncodeToString(certPEM),
			"ca-key.pem":  base64.StdEncoding.EncodeToString(keyPEM),
		},
	}
	return k8sDoJSON(ctx, cfg, http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/secrets", ns), payload, nil)
}

func syncRootConfigMap(ctx context.Context, cfg *K8sSyncConfig, certPEM []byte) error {
	name := cfg.ConfigMap
	if name == "" {
		name = "aigw-ca-root-cert"
	}
	ns := cfg.Namespace
	if ns == "" {
		ns = "aigw-system"
	}
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"data": map[string]string{
			"root-cert.pem": string(certPEM),
		},
	}
	status, err := k8sDoJSON(ctx, cfg, http.MethodPut, fmt.Sprintf("/api/v1/namespaces/%s/configmaps/%s", ns, name), payload, nil)
	if err != nil && status == http.StatusNotFound {
		_, err = k8sDoJSON(ctx, cfg, http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/configmaps", ns), payload, nil)
	}
	return err
}
