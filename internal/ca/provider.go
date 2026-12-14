package ca

import (
	"context"
	"crypto/tls"
	"log"
	"sync/atomic"
	"time"
)

// ServerCertProvider manages a dynamically rotated server TLS certificate
// issued by the control-plane CA for gRPC servers (ADS, CA, Ingest).
type ServerCertProvider struct {
	ca       *CA
	dnsNames []string
	ttl      time.Duration
	cert     atomic.Pointer[tls.Certificate]
}

// NewServerCertProvider issues an initial server certificate and prepares rotation.
func NewServerCertProvider(ca *CA, dnsNames []string, ttl time.Duration) (*ServerCertProvider, error) {
	if ttl <= 0 {
		ttl = DefaultLeafTTL
	}
	p := &ServerCertProvider{
		ca:       ca,
		dnsNames: append([]string(nil), dnsNames...),
		ttl:      ttl,
	}
	if err := p.renewOnce(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *ServerCertProvider) renewOnce() error {
	cert, err := p.ca.IssueServerCert(p.dnsNames, p.ttl)
	if err != nil {
		return err
	}
	p.cert.Store(cert)
	return nil
}

// RunRotation periodically renews the server certificate before expiry.
func (p *ServerCertProvider) RunRotation(ctx context.Context) {
	interval := p.ttl * 7 / 10
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := p.renewOnce(); err != nil {
				log.Printf("ca: server cert rotation error: %v", err)
			}
		}
	}
}

// TLSConfig returns a server tls.Config backed by GetCertificate and the CA RootPool.
func (p *ServerCertProvider) TLSConfig(requireClient bool) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.cert.Load(), nil
		},
		ClientCAs: p.ca.RootPool(),
	}
	if requireClient {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg
}
