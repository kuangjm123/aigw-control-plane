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
		PublicDataPlaneURL    string `yaml:"public_data_plane_url"`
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
		Redis struct {
			Address          string `yaml:"address"`
			DB               int    `yaml:"db"`
			UsernameEnv      string `yaml:"username_env"`
			PasswordEnv      string `yaml:"password_env"`
			TLSCAFile        string `yaml:"tls_ca_file"`
			OperationTimeout string `yaml:"operation_timeout"`
		} `yaml:"redis"`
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

	Ingest struct {
		GRPCEnabled *bool             `yaml:"grpc_enabled"`
		Kafka       KafkaIngestConfig `yaml:"kafka"`
	} `yaml:"ingest"`

	Pricing struct {
		AutoSync     *bool  `yaml:"auto_sync"`
		SyncOnStart  *bool  `yaml:"sync_on_start"`
		CatalogURL   string `yaml:"catalog_url"`
		CacheDir     string `yaml:"cache_dir"`
		SyncInterval string `yaml:"sync_interval"`
	} `yaml:"pricing"`
}

// KafkaIngestConfig configures the control-plane Kafka consumers for Usage and Billing.
type KafkaIngestConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Brokers         []string `yaml:"brokers"`
	UsageTopic      string   `yaml:"usage_topic"`
	BillingTopic    string   `yaml:"billing_topic"`
	UsageDLQTopic   string   `yaml:"usage_dlq_topic"`
	BillingDLQTopic string   `yaml:"billing_dlq_topic"`
	UsageGroupID    string   `yaml:"usage_group_id"`
	BillingGroupID  string   `yaml:"billing_group_id"`
	MaxPollRecords  int      `yaml:"max_poll_records"`
	RequireNodeAuth bool     `yaml:"require_node_auth"`
	TLS             struct {
		Enabled            bool   `yaml:"enabled"`
		CAFile             string `yaml:"ca_file"`
		CertFile           string `yaml:"cert_file"`
		KeyFile            string `yaml:"key_file"`
		InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	} `yaml:"tls"`
	SASL struct {
		Mechanism   string `yaml:"mechanism"`
		UsernameEnv string `yaml:"username_env"`
		PasswordEnv string `yaml:"password_env"`
	} `yaml:"sasl"`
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
	if envPort := strings.TrimSpace(os.Getenv("AIGW_CONSOLE_PORT")); envPort != "" {
		c.Server.HTTPAddress = "0.0.0.0:" + envPort
	} else if c.Server.HTTPAddress == "" {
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
		if envHTTPPort := strings.TrimSpace(os.Getenv("AIGW_HTTP_PORT")); envHTTPPort != "" {
			c.Server.DataPlaneURL = "http://127.0.0.1:" + envHTTPPort
		} else {
			c.Server.DataPlaneURL = "http://127.0.0.1:10080"
		}
	}
	if envPubDP := strings.TrimSpace(os.Getenv("AIGW_PUBLIC_DATA_PLANE_URL")); envPubDP != "" {
		c.Server.PublicDataPlaneURL = envPubDP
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
	if v := strings.TrimSpace(os.Getenv("AIGW_REDIS_ADDR")); v != "" && c.Storage.Redis.Address == "" {
		c.Storage.Redis.Address = v
	}
	if c.Storage.Redis.OperationTimeout == "" {
		c.Storage.Redis.OperationTimeout = "100ms"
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

	c.applyIngestDefaults()
	c.applyPricingDefaults()
}

func (c *Config) applyPricingDefaults() {
	if raw := strings.TrimSpace(os.Getenv("AIGW_PRICING_AUTO_SYNC")); raw != "" {
		v := strings.EqualFold(raw, "true") || raw == "1"
		c.Pricing.AutoSync = &v
	}
	if raw := strings.TrimSpace(os.Getenv("AIGW_PRICING_SYNC_ON_START")); raw != "" {
		v := strings.EqualFold(raw, "true") || raw == "1"
		c.Pricing.SyncOnStart = &v
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_PRICING_CATALOG_URL")); v != "" {
		c.Pricing.CatalogURL = v
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_PRICING_CACHE_DIR")); v != "" {
		c.Pricing.CacheDir = v
	} else if c.Pricing.CacheDir == "" {
		c.Pricing.CacheDir = os.TempDir() + string(os.PathSeparator) + "aigw-pricing-cache"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_PRICING_SYNC_INTERVAL")); v != "" {
		c.Pricing.SyncInterval = v
	} else if c.Pricing.SyncInterval == "" {
		c.Pricing.SyncInterval = "24h"
	}
}

// PricingAutoSyncEnabled reports whether background models.dev sync is enabled (defaults true).
func (c *Config) PricingAutoSyncEnabled() bool {
	if c == nil || c.Pricing.AutoSync == nil {
		return true
	}
	return *c.Pricing.AutoSync
}

// PricingSyncOnStartEnabled reports whether stale catalog triggers an async sync on boot (defaults true).
func (c *Config) PricingSyncOnStartEnabled() bool {
	if c == nil || c.Pricing.SyncOnStart == nil {
		return true
	}
	return *c.Pricing.SyncOnStart
}

// PricingSyncDuration parses Pricing.SyncInterval with a 24h default.
func (c *Config) PricingSyncDuration() time.Duration {
	if c == nil {
		return 24 * time.Hour
	}
	d, err := time.ParseDuration(c.Pricing.SyncInterval)
	if err != nil || d <= 0 {
		return 24 * time.Hour
	}
	return d
}

func (c *Config) applyIngestDefaults() {
	if raw := strings.TrimSpace(os.Getenv("AIGW_INGEST_GRPC_ENABLED")); raw != "" {
		v := strings.EqualFold(raw, "true") || raw == "1"
		c.Ingest.GRPCEnabled = &v
	}
	if raw := strings.TrimSpace(os.Getenv("AIGW_KAFKA_ENABLED")); raw != "" {
		c.Ingest.Kafka.Enabled = strings.EqualFold(raw, "true") || raw == "1"
	}
	if raw := strings.TrimSpace(os.Getenv("AIGW_KAFKA_BROKERS")); raw != "" {
		var brokers []string
		for _, item := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(item); s != "" {
				brokers = append(brokers, s)
			}
		}
		if len(brokers) > 0 {
			c.Ingest.Kafka.Brokers = brokers
		}
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_USAGE_TOPIC")); v != "" {
		c.Ingest.Kafka.UsageTopic = v
	} else if c.Ingest.Kafka.UsageTopic == "" {
		c.Ingest.Kafka.UsageTopic = "aigw.usage.v1"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_BILLING_TOPIC")); v != "" {
		c.Ingest.Kafka.BillingTopic = v
	} else if c.Ingest.Kafka.BillingTopic == "" {
		c.Ingest.Kafka.BillingTopic = "aigw.billing.v1"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_USAGE_DLQ_TOPIC")); v != "" {
		c.Ingest.Kafka.UsageDLQTopic = v
	} else if c.Ingest.Kafka.UsageDLQTopic == "" {
		c.Ingest.Kafka.UsageDLQTopic = "aigw.usage.dlq.v1"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_BILLING_DLQ_TOPIC")); v != "" {
		c.Ingest.Kafka.BillingDLQTopic = v
	} else if c.Ingest.Kafka.BillingDLQTopic == "" {
		c.Ingest.Kafka.BillingDLQTopic = "aigw.billing.dlq.v1"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_USAGE_GROUP_ID")); v != "" {
		c.Ingest.Kafka.UsageGroupID = v
	} else if c.Ingest.Kafka.UsageGroupID == "" {
		c.Ingest.Kafka.UsageGroupID = "aigw-control-plane-usage"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_BILLING_GROUP_ID")); v != "" {
		c.Ingest.Kafka.BillingGroupID = v
	} else if c.Ingest.Kafka.BillingGroupID == "" {
		c.Ingest.Kafka.BillingGroupID = "aigw-control-plane-billing"
	}
	if c.Ingest.Kafka.MaxPollRecords <= 0 {
		c.Ingest.Kafka.MaxPollRecords = 200
	}
	if raw := strings.TrimSpace(os.Getenv("AIGW_KAFKA_REQUIRE_NODE_AUTH")); raw != "" {
		c.Ingest.Kafka.RequireNodeAuth = strings.EqualFold(raw, "true") || raw == "1"
	}
	if raw := strings.TrimSpace(os.Getenv("AIGW_KAFKA_TLS_ENABLED")); raw != "" {
		c.Ingest.Kafka.TLS.Enabled = strings.EqualFold(raw, "true") || raw == "1"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_TLS_CA_FILE")); v != "" {
		c.Ingest.Kafka.TLS.CAFile = v
		c.Ingest.Kafka.TLS.Enabled = true
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_TLS_CERT_FILE")); v != "" {
		c.Ingest.Kafka.TLS.CertFile = v
		c.Ingest.Kafka.TLS.Enabled = true
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_TLS_KEY_FILE")); v != "" {
		c.Ingest.Kafka.TLS.KeyFile = v
		c.Ingest.Kafka.TLS.Enabled = true
	}
	if raw := strings.TrimSpace(os.Getenv("AIGW_KAFKA_TLS_INSECURE_SKIP_VERIFY")); raw != "" {
		c.Ingest.Kafka.TLS.InsecureSkipVerify = strings.EqualFold(raw, "true") || raw == "1"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_SASL_MECHANISM")); v != "" {
		c.Ingest.Kafka.SASL.Mechanism = strings.ToUpper(v)
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_SASL_USERNAME_ENV")); v != "" {
		c.Ingest.Kafka.SASL.UsernameEnv = v
	} else if c.Ingest.Kafka.SASL.Mechanism != "" && c.Ingest.Kafka.SASL.UsernameEnv == "" {
		c.Ingest.Kafka.SASL.UsernameEnv = "AIGW_KAFKA_SASL_USERNAME"
	}
	if v := strings.TrimSpace(os.Getenv("AIGW_KAFKA_SASL_PASSWORD_ENV")); v != "" {
		c.Ingest.Kafka.SASL.PasswordEnv = v
	} else if c.Ingest.Kafka.SASL.Mechanism != "" && c.Ingest.Kafka.SASL.PasswordEnv == "" {
		c.Ingest.Kafka.SASL.PasswordEnv = "AIGW_KAFKA_SASL_PASSWORD"
	}
}

// IngestGRPCEnabled reports whether the gRPC Usage/Billing ingest listeners should start (defaults true).
func (c *Config) IngestGRPCEnabled() bool {
	if c == nil || c.Ingest.GRPCEnabled == nil {
		return true
	}
	return *c.Ingest.GRPCEnabled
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
