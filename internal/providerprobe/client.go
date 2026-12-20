package providerprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"go-voy/pkg/aigw"
)

const (
	// Limits aligned with the Magpie reference guide.
	maxBodyBytes     = 8 << 20 // 8 MiB per upstream response
	listTotalTimeout = 20 * time.Second
	listURLTimeout   = 8 * time.Second
	maxListPages     = 20
	pageLimit        = 1000

	detectTotalTimeout  = 25 * time.Second
	detectMatrixTimeout = 2 * time.Minute
	detectPerProbeWait  = 12 * time.Second
	DetectMaxModels     = 30
	detectConcurrency   = 8

	SaveFetchTimeout = 8 * time.Second
	newFetchCooldown = 1 * time.Minute
)

// Prober performs SSRF-validated outbound model listing and availability
// probing and maintains an in-memory live catalog cache.
type Prober struct {
	policy         aigw.BaseURLPolicy
	client         *http.Client
	insecureClient *http.Client
	cache          *CatalogCache
}

// NewProber constructs a Prober enforcing policy on all outbound requests and
// redirect targets.
func NewProber(policy aigw.BaseURLPolicy) *Prober {
	p := &Prober{
		policy: policy,
		cache:  NewCatalogCache(),
	}
	p.client = p.newHTTPClient(false)
	p.insecureClient = p.newHTTPClient(true)
	return p
}

// Cache returns the live catalog cache associated with this Prober.
func (p *Prober) Cache() *CatalogCache {
	return p.cache
}

func (p *Prober) newHTTPClient(insecureTLS bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   6 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.policy.BlockPrivateIPs {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, err
				}
				for _, ipAddr := range ips {
					if err := aigw.ValidateEndpointHost(ipAddr.IP.String(), true); err != nil {
						return nil, fmt.Errorf("blocked resolved ip %s for %s: %w", ipAddr.IP.String(), host, err)
					}
				}
				if len(ips) > 0 {
					addr = net.JoinHostPort(ips[0].IP.String(), port)
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   6 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecureTLS, //nolint:gosec // explicit opt-in from draft.InsecureTLS for self-signed dev proxies
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			return p.ValidateURL(req.URL.String())
		},
	}
}

func (p *Prober) httpClient(insecureTLS bool) *http.Client {
	if insecureTLS {
		return p.insecureClient
	}
	return p.client
}

// ValidateURL checks an outbound URL against the configured BaseURLPolicy.
func (p *Prober) ValidateURL(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("empty URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("invalid http/https URL %q", rawURL)
	}
	if u.User != nil {
		return fmt.Errorf("URL %q must not contain userinfo", rawURL)
	}
	if p.policy.BlockPrivateIPs && u.Scheme != "https" {
		return fmt.Errorf("URL %q must use https when block_private_ips is enabled", rawURL)
	}
	// Validate host against SSRF + allowed_provider_domains using origin-only form
	// because aigw.BaseURLPolicy.Validate intentionally rejects paths and queries.
	origin := "https://" + u.Host
	if err := p.policy.Validate(origin); err != nil {
		return err
	}
	return nil
}

// readBounded reads up to maxBodyBytes from r.
func readBounded(r io.Reader) ([]byte, error) {
	lr := io.LimitReader(r, maxBodyBytes+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBodyBytes {
		return nil, fmt.Errorf("response body exceeds %d MiB limit", maxBodyBytes>>20)
	}
	return b, nil
}

// --- Batch unreachable-host short-circuit ---

type ctxKeyUnreached struct{}

type unreachedSet struct {
	mu    sync.RWMutex
	hosts map[string]string
}

func withUnreached(ctx context.Context) (context.Context, *unreachedSet) {
	u := &unreachedSet{hosts: make(map[string]string)}
	return context.WithValue(ctx, ctxKeyUnreached{}, u), u
}

func unreachedFrom(ctx context.Context) *unreachedSet {
	if u, ok := ctx.Value(ctxKeyUnreached{}).(*unreachedSet); ok {
		return u
	}
	return nil
}

func hostPortKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func (u *unreachedSet) check(rawURL string) (string, bool) {
	if u == nil {
		return "", false
	}
	key := hostPortKey(rawURL)
	if key == "" {
		return "", false
	}
	u.mu.RLock()
	reason, ok := u.hosts[key]
	u.mu.RUnlock()
	return reason, ok
}

func (u *unreachedSet) markIfNetworkError(rawURL string, err error) {
	if u == nil || err == nil {
		return
	}
	if !isUnreachableNetError(err) {
		return
	}
	key := hostPortKey(rawURL)
	if key == "" {
		return
	}
	u.mu.Lock()
	if _, exists := u.hosts[key]; !exists {
		u.hosts[key] = compactError(err)
	}
	u.mu.Unlock()
}

func isUnreachableNetError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "connectex") ||
		strings.Contains(msg, "i/o timeout")
}

func compactError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > 220 {
		s = s[:220] + "..."
	}
	return s
}

func applyUserHeaders(req *http.Request, hdrs map[string]string) {
	for k, v := range hdrs {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		req.Header.Set(k, strings.TrimSpace(v))
	}
}
