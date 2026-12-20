// Package config loads and validates configuration for aigw-control-plane.
package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"go-voy/pkg/aigw"
)

// Config configures the aigw-control-plane server.
type Config struct {
	InstanceID string   `yaml:"instance_id"`
	Mode       string   `yaml:"mode"` // standalone | k8s
	Components []string `yaml:"components"`

	Kubernetes struct {
		Namespace            string `yaml:"namespace"`
		GatewayLabelSelector string `yaml:"gateway_label_selector"`
		PollInterval         string `yaml:"poll_interval"`
	} `yaml:"kubernetes"`

	Server struct {
		ADSAddress            string `yaml:"ads_address"`
		HTTPAddress           string `yaml:"http_address"`
		UsageAddress          string `yaml:"usage_address"`
		BillingAddress        string `yaml:"billing_address"`
		DataPlaneURL          string `yaml:"data_plane_url"`
		ChatDemoZip           string `yaml:"chat_demo_zip"`
		SweepInterval         string `yaml:"sweep_interval"`
		CompileDebounce       string `yaml:"compile_debounce"`
		ReconcilePollInterval string `yaml:"reconcile_poll_interval"`
	} `yaml:"server"`

	Storage struct {
		Postgres struct {
			DSNEnv          string `yaml:"dsn_env"`
			AutoMigrate     *bool  `yaml:"auto_migrate"`
			Require         bool   `yaml:"require"`
			MaxOpenConns    int    `yaml:"max_open_conns"`
			MaxIdleConns    int    `yaml:"max_idle_conns"`
			ConnMaxLifetime string `yaml:"conn_max_lifetime"`
			PingTimeout     string `yaml:"ping_timeout"`
		} `yaml:"postgres"`
	} `yaml:"storage"`

	Crypto struct {
		ActiveKeyID string                  `yaml:"active_key_id"`
		MasterKeys  map[string]MasterKeyRef `yaml:"master_keys"`
	} `yaml:"crypto"`

	Auth struct {
		AdminTokenEnv     string `yaml:"admin_token_env"`
		JWTSecretEnv      string `yaml:"jwt_secret_env"`
		AllowInsecureDev  bool   `yaml:"allow_insecure_dev"`
		AllowRegistration *bool  `yaml:"allow_registration"`
		OIDC              *struct {
			IssuerURL       string   `yaml:"issuer_url"`
			ClientID        string   `yaml:"client_id"`
			ClientSecretEnv string   `yaml:"client_secret_env"`
			RedirectURL     string   `yaml:"redirect_url"`
			Scopes          []string `yaml:"scopes"`
		} `yaml:"oidc"`
	} `yaml:"auth"`

	GRPCTLS *struct {
		CAFile                   string `yaml:"ca_file"`
		CertFile                 string `yaml:"cert_file"`
		KeyFile                  string `yaml:"key_file"`
		RequireClientCertificate bool   `yaml:"require_client_certificate"`
	} `yaml:"grpc_tls"`

	CA struct {
		Enabled                bool     `yaml:"enabled"`
		Address                string   `yaml:"address"`
		TrustDomain            string   `yaml:"trust_domain"`
		DataDir                string   `yaml:"data_dir"`
		CertTTL                string   `yaml:"cert_ttl"`
		JoinTokenEnv           string   `yaml:"join_token_env"`
		AllowedServiceAccounts []string `yaml:"allowed_service_accounts"`
		DNSNames               []string `yaml:"dns_names"`
	} `yaml:"ca"`

	Security struct {
		AllowedProviderDomains []string `yaml:"allowed_provider_domains"`
		BlockPrivateIPs        bool     `yaml:"block_private_ips"`
		MaxFallbackAttempts    int      `yaml:"max_fallback_attempts"`
		MaxRetryAfter          string   `yaml:"max_retry_after"`
	} `yaml:"security"`
}

// MasterKeyRef locates one 32-byte AES-256-GCM master key.
type MasterKeyRef struct {
	Env  string `yaml:"env"`
	File string `yaml:"file"`
}

// ApplyDefaults populates zero fields with sensible defaults.
func (c *Config) ApplyDefaults() {
	if c == nil {
		return
	}
	if c.InstanceID == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "cp-node-01"
		}
		c.InstanceID = host
	}
	if len(c.Components) == 0 {
		c.Components = []string{"api", "ads", "ingest"}
	}
	if c.Mode == "" {
		if envMode := strings.TrimSpace(os.Getenv("AIGW_MODE")); envMode != "" {
			c.Mode = strings.ToLower(envMode)
		} else if c.HasComponent("crd") {
			c.Mode = "k8s"
		} else {
			c.Mode = "standalone"
		}
	}
	if c.Kubernetes.Namespace == "" {
		c.Kubernetes.Namespace = strings.TrimSpace(os.Getenv("AIGW_CRD_NAMESPACE"))
	}
	if c.Kubernetes.GatewayLabelSelector == "" {
		if sel := strings.TrimSpace(os.Getenv("AIGW_GATEWAY_SELECTOR")); sel != "" {
			c.Kubernetes.GatewayLabelSelector = sel
		} else {
			c.Kubernetes.GatewayLabelSelector = "app.kubernetes.io/component=gateway"
		}
	}
	if c.Kubernetes.PollInterval == "" {
		c.Kubernetes.PollInterval = "5s"
	}
	if c.Server.ADSAddress == "" {
		c.Server.ADSAddress = "0.0.0.0:18010"
	}
	if c.Server.HTTPAddress == "" {
		c.Server.HTTPAddress = "0.0.0.0:18080"
	}
	if c.Server.UsageAddress == "" {
		c.Server.UsageAddress = "0.0.0.0:18011"
	}
	if c.Server.BillingAddress == "" {
		c.Server.BillingAddress = "0.0.0.0:18012"
	}
	if envDP := strings.TrimSpace(os.Getenv("AIGW_DATA_PLANE_URL")); envDP != "" {
		c.Server.DataPlaneURL = envDP
	} else if c.Server.DataPlaneURL == "" {
		c.Server.DataPlaneURL = "http://127.0.0.1:10080"
	}
	if envZip := strings.TrimSpace(os.Getenv("AIGW_CHAT_DEMO_ZIP")); envZip != "" {
		c.Server.ChatDemoZip = envZip
	}
	if c.Server.SweepInterval == "" {
		c.Server.SweepInterval = "10s"
	}
	if c.Server.CompileDebounce == "" {
		c.Server.CompileDebounce = "150ms"
	}
	if c.Server.ReconcilePollInterval == "" {
		c.Server.ReconcilePollInterval = "15s"
	}
	if c.Storage.Postgres.DSNEnv == "" {
		c.Storage.Postgres.DSNEnv = "AIGW_POSTGRES_DSN"
	}
	if c.Storage.Postgres.MaxOpenConns <= 0 {
		c.Storage.Postgres.MaxOpenConns = 50
	}
	if c.Storage.Postgres.MaxIdleConns <= 0 {
		c.Storage.Postgres.MaxIdleConns = 15
	}
	if c.Storage.Postgres.ConnMaxLifetime == "" {
		c.Storage.Postgres.ConnMaxLifetime = "30m"
	}
	if c.Storage.Postgres.PingTimeout == "" {
		c.Storage.Postgres.PingTimeout = "5s"
	}
	if c.Crypto.ActiveKeyID == "" {
		c.Crypto.ActiveKeyID = "v1"
	}
	if c.Auth.AdminTokenEnv == "" {
		c.Auth.AdminTokenEnv = "AIGW_ADMIN_TOKEN"
	}
	if c.Security.MaxFallbackAttempts <= 0 {
		c.Security.MaxFallbackAttempts = 5
	}
	if c.Security.MaxRetryAfter == "" {
		c.Security.MaxRetryAfter = "5s"
	}
	if !c.CA.Enabled && (strings.EqualFold(os.Getenv("AIGW_CA_ENABLED"), "true") || c.HasComponent("ca")) {
		c.CA.Enabled = true
	}
	if c.CA.Address == "" {
		c.CA.Address = "0.0.0.0:18013"
	}
	if c.CA.TrustDomain == "" {
		c.CA.TrustDomain = "cluster.local"
	}
	if c.CA.DataDir == "" {
		c.CA.DataDir = strings.TrimSpace(os.Getenv("AIGW_CA_DATA_DIR"))
	}
	if c.CA.CertTTL == "" {
		c.CA.CertTTL = "24h"
	}
	if c.CA.JoinTokenEnv == "" {
		c.CA.JoinTokenEnv = "AIGW_JOIN_TOKEN"
	}
	if len(c.CA.AllowedServiceAccounts) == 0 {
		if raw := strings.TrimSpace(os.Getenv("AIGW_ALLOWED_SERVICE_ACCOUNTS")); raw != "" {
			for _, item := range strings.Split(raw, ",") {
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					c.CA.AllowedServiceAccounts = append(c.CA.AllowedServiceAccounts, trimmed)
				}
			}
		}
	}
}

// PostgresAutoMigrate reports whether DDL migration runs on startup (defaults true).
func (c *Config) PostgresAutoMigrate() bool {
	if c == nil || c.Storage.Postgres.AutoMigrate == nil {
		return true
	}
	return *c.Storage.Postgres.AutoMigrate
}

// HasComponent checks whether the named component is enabled.
func (c *Config) HasComponent(name string) bool {
	for _, comp := range c.Components {
		if strings.EqualFold(strings.TrimSpace(comp), name) {
			return true
		}
	}
	return false
}

// IsKubernetesMode reports whether the control plane should watch K8s API
// resources (CRDs and data-plane gateway Pods).
func (c *Config) IsKubernetesMode() bool {
	if c == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(c.Mode), "k8s") || c.HasComponent("crd")
}

// KubernetesPollDuration parses Kubernetes.PollInterval with a 5s default.
func (c *Config) KubernetesPollDuration() time.Duration {
	if c == nil {
		return 5 * time.Second
	}
	d, err := time.ParseDuration(c.Kubernetes.PollInterval)
	if err != nil || d <= 0 {
		return 5 * time.Second
	}
	return d
}

// BaseURLPolicy returns the SSRF validation policy for provider base_url and endpoints.
func (c *Config) BaseURLPolicy() aigw.BaseURLPolicy {
	return aigw.BaseURLPolicy{
		AllowedDomains:  append([]string(nil), c.Security.AllowedProviderDomains...),
		BlockPrivateIPs: c.Security.BlockPrivateIPs,
	}
}

// CompileDebounceDuration parses Server.CompileDebounce with a safe default.
func (c *Config) CompileDebounceDuration() time.Duration {
	d, err := time.ParseDuration(c.Server.CompileDebounce)
	if err != nil || d <= 0 {
		return 150 * time.Millisecond
	}
	return d
}

// ReconcilePollDuration parses Server.ReconcilePollInterval with a safe default.
func (c *Config) ReconcilePollDuration() time.Duration {
	d, err := time.ParseDuration(c.Server.ReconcilePollInterval)
	if err != nil || d <= 0 {
		return 15 * time.Second
	}
	return d
}

// SweepDuration parses Server.SweepInterval with a 10s default.
func (c *Config) SweepDuration() time.Duration {
	d, err := time.ParseDuration(c.Server.SweepInterval)
	if err != nil || d <= 0 {
		return 10 * time.Second
	}
	return d
}

// Load reads and applies defaults to a YAML control-plane configuration file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("decode config %q: %w", path, err)
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}
