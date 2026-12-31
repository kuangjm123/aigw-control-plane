// Package domain defines the authoritative control-plane configuration,
// secret metadata, node authorization, and sync status models.
package domain

import (
	"time"

	"go-voy/pkg/routegroup"
)

// SecretKind enumerates supported SDS secret types.
type SecretKind string

const (
	SecretKindGeneric           SecretKind = "GENERIC"
	SecretKindTLSCertificate    SecretKind = "TLS_CERTIFICATE"
	SecretKindValidationContext SecretKind = "VALIDATION_CONTEXT"
)

// SecretPurpose categorizes how a secret is used.
type SecretPurpose string

const (
	PurposeProviderCredential SecretPurpose = "PROVIDER_CREDENTIAL"
	PurposeVKHMAC             SecretPurpose = "VK_HMAC"
	PurposeListenerTLS        SecretPurpose = "LISTENER_TLS"
	PurposeUpstreamTLS        SecretPurpose = "UPSTREAM_TLS"
	PurposeClientCA           SecretPurpose = "CLIENT_CA"
)

// ModelMatch narrows a rate-limit policy to specific models or per-model buckets.
type ModelMatch struct {
	Models     []string `json:"models,omitempty" yaml:"models,omitempty"`
	BucketName string   `json:"bucket_name,omitempty" yaml:"bucket_name,omitempty"`
	PerModel   bool     `json:"per_model,omitempty" yaml:"per_model,omitempty"`
}

// PricingCatalogConfig configures the xDS PricingCatalog pushed to data planes.
type PricingCatalogConfig struct {
	Name                     string `json:"name" yaml:"name"`
	PricingVersion           string `json:"pricing_version" yaml:"pricing_version"`
	BaseCurrency             string `json:"base_currency" yaml:"base_currency"`
	UnpricedModelPolicy      string `json:"unpriced_model_policy" yaml:"unpriced_model_policy"` // DEFAULT_RATE | TOKEN_ONLY | REJECT
	DefaultInputMicrosPer1M  int64  `json:"default_input_micros_per_1m" yaml:"default_input_micros_per_1m"`
	DefaultOutputMicrosPer1M int64  `json:"default_output_micros_per_1m" yaml:"default_output_micros_per_1m"`
	CatalogJSON              []byte `json:"catalog_json,omitempty" yaml:"-"`
}

// Team represents an AI gateway tenant team.
type Team struct {
	TeamID                 string    `json:"team_id" yaml:"team_id"`
	DisplayName            string    `json:"display_name" yaml:"display_name"`
	Status                 string    `json:"status" yaml:"status"` // ACTIVE | DISABLED
	Priority          string    `json:"priority,omitempty" yaml:"priority,omitempty"` // PRIORITY_P0_CRITICAL | PRIORITY_P1_NORMAL | PRIORITY_P2_BATCH
	RateLimitPolicies []string  `json:"rate_limit_policies,omitempty" yaml:"rate_limit_policies,omitempty"`
	QuotaPolicies     []string  `json:"quota_policies,omitempty" yaml:"quota_policies,omitempty"`
	Source            string    `json:"source" yaml:"-"`
	SourceRef              string    `json:"source_ref,omitempty" yaml:"-"`
	Version                int64     `json:"version" yaml:"-"`
	CreatedAt              time.Time `json:"created_at" yaml:"-"`
	UpdatedAt              time.Time `json:"updated_at" yaml:"-"`
}

// TeamMember binds a stable member_id to a team (maps to TeamMemberConfig).
type TeamMember struct {
	TeamID            string    `json:"team_id"`
	MemberID          string    `json:"member_id"`
	UserID            string    `json:"user_id,omitempty"`
	Role              string    `json:"role"`   // ROLE_OWNER | ROLE_ADMIN | ROLE_MEMBER | ROLE_VIEWER
	Status            string    `json:"status"` // STATUS_ACTIVE | STATUS_DISABLED
	RateLimitPolicies []string  `json:"rate_limit_policies,omitempty"`
	QuotaPolicies     []string  `json:"quota_policies,omitempty"`
	Source            string    `json:"source"`
	SourceRef         string    `json:"source_ref,omitempty"`
	Version           int64     `json:"version"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// VirtualKey represents a downstream client credential (maps to VirtualKeyConfig).
// Plaintext Secret is never persisted; Token is populated once on create/rotate,
// while TokenKeyID/TokenNonce/TokenCiphertext hold an optional AES-256-GCM
// encrypted copy for strict owner self-reveal in the control plane only.
type VirtualKey struct {
	KeyID              string     `json:"key_id"`
	DisplayName        string     `json:"display_name,omitempty"`
	TeamID             string     `json:"team_id"`
	MemberID           string     `json:"member_id"`
	Status             string     `json:"status"` // STATUS_ACTIVE | STATUS_DISABLED
	VerifierAlgorithm  string     `json:"verifier_algorithm"`
	VerifierVersion    uint32     `json:"verifier_version"`
	VerifierSecretName string     `json:"verifier_secret_name"`
	VerifierDigest     []byte     `json:"-"` // Never serialized to API responses
	TokenKeyID         string     `json:"-"` // AES-256-GCM master key ID (never serialized)
	TokenNonce         []byte     `json:"-"` // AES-256-GCM nonce (never serialized)
	TokenCiphertext    []byte     `json:"-"` // AES-256-GCM ciphertext (never serialized)
	HasTokenVault      bool       `json:"has_token_vault,omitempty"`
	AllowedModels         []string   `json:"allowed_models"`
	AllowedRoutes         []string   `json:"allowed_routes"`
	RateLimitPolicies     []string   `json:"rate_limit_policies,omitempty"`
	PriorityOverride      string     `json:"priority_override,omitempty"`
	LifetimeBudgetMicros  *uint64    `json:"lifetime_budget_micros,omitempty"`
	UsedBudgetMicros      *int64     `json:"used_budget_micros,omitempty"`
	RemainingBudgetMicros *int64     `json:"remaining_budget_micros,omitempty"`
	ExpiresAt             *time.Time `json:"expires_at,omitempty"`
	Version            int64      `json:"version"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	Token              string     `json:"token,omitempty"` // Returned once on create/rotate
}

// SecretMeta is the redacted metadata view of a managed SDS secret.
type SecretMeta struct {
	Name          string        `json:"name"`
	Kind          SecretKind    `json:"kind"`
	Purpose       SecretPurpose `json:"purpose"`
	OwnerTeamID   string        `json:"owner_team_id,omitempty"`
	Description   string        `json:"description,omitempty"`
	ActiveVersion int           `json:"active_version"`
	PayloadSHA256 string        `json:"payload_sha256"`
	CertSubject   string        `json:"cert_subject,omitempty"`
	CertNotBefore *time.Time    `json:"cert_not_before,omitempty"`
	CertNotAfter  *time.Time    `json:"cert_not_after,omitempty"`
	Status        string        `json:"status"`
	Source        string        `json:"source"`
	SourceRef     string        `json:"source_ref,omitempty"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

// SecretVersion holds an encrypted secret version persisted in storage.
type SecretVersion struct {
	SecretName    string
	Version       int
	KeyID         string
	Nonce         []byte
	Ciphertext    []byte
	PayloadSHA256 string
	CertSubject   string
	CertNotBefore *time.Time
	CertNotAfter  *time.Time
	Status        string
	CreatedBy     string
	CreatedAt     time.Time
}

// Endpoint defines one upstream socket endpoint for a Cluster.
type Endpoint struct {
	LocalityRegion  string            `json:"locality_region,omitempty" yaml:"locality_region,omitempty"`
	LocalityZone    string            `json:"locality_zone,omitempty" yaml:"locality_zone,omitempty"`
	LocalitySubZone string            `json:"locality_sub_zone,omitempty" yaml:"locality_sub_zone,omitempty"`
	Address         string            `json:"address" yaml:"address"`
	Port            uint32            `json:"port" yaml:"port"`
	Weight          uint32            `json:"weight" yaml:"weight"`
	Enabled         bool              `json:"enabled" yaml:"enabled"`
	Metadata        map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

// Cluster defines an upstream CDS Cluster + optional AI provider metadata.
type Cluster struct {
	Name                string     `json:"name" yaml:"name"`
	DiscoveryType       string     `json:"discovery_type" yaml:"discovery_type"` // STATIC | STRICT_DNS | EDS
	EDSServiceName      string     `json:"eds_service_name,omitempty" yaml:"eds_service_name,omitempty"`
	LBPolicy            string     `json:"lb_policy" yaml:"lb_policy"` // ROUND_ROBIN | LEAST_REQUEST | RANDOM
	ConnectTimeoutMs    int        `json:"connect_timeout_ms" yaml:"connect_timeout_ms"`
	MaxConnections      int        `json:"max_connections" yaml:"max_connections"`
	MaxRequestsPerConn  int        `json:"max_requests_per_conn" yaml:"max_requests_per_conn"`
	TLSEnabled          bool       `json:"tls_enabled" yaml:"tls_enabled"`
	TLSSNI              string     `json:"tls_sni,omitempty" yaml:"tls_sni,omitempty"`
	TLSClientCertSecret string     `json:"tls_client_cert_secret,omitempty" yaml:"tls_client_cert_secret,omitempty"`
	TLSValidationSecret string     `json:"tls_validation_secret,omitempty" yaml:"tls_validation_secret,omitempty"`
	AIProvider          string     `json:"ai_provider,omitempty" yaml:"ai_provider,omitempty"`
	AIBaseURL           string     `json:"ai_base_url,omitempty" yaml:"ai_base_url,omitempty"`
	AIAPIStyle          string     `json:"ai_api_style,omitempty" yaml:"ai_api_style,omitempty"`
	AISupportsStreaming bool       `json:"ai_supports_streaming" yaml:"ai_supports_streaming"`
	Endpoints           []Endpoint `json:"endpoints" yaml:"endpoints"`
	Source              string     `json:"source" yaml:"-"`
	SourceRef           string     `json:"source_ref,omitempty" yaml:"-"`
	Version             int64      `json:"version" yaml:"-"`
	CreatedAt           time.Time  `json:"created_at" yaml:"-"`
	UpdatedAt           time.Time  `json:"updated_at" yaml:"-"`
}

// ModelMapping renames requested_model to upstream_model for a target.
type ModelMapping struct {
	RequestedModel string `json:"requested_model" yaml:"requested_model"`
	UpstreamModel  string `json:"upstream_model" yaml:"upstream_model"`
}

// ProviderTarget represents one (cluster, credential_secret) target in a pool.
type ProviderTarget struct {
	Name             string         `json:"name" yaml:"name"`
	Cluster          string         `json:"cluster" yaml:"cluster"`
	CredentialSecret string         `json:"credential_secret" yaml:"credential_secret"`
	Weight           uint32         `json:"weight" yaml:"weight"`
	Models           []ModelMapping `json:"models,omitempty" yaml:"models,omitempty"`
	Enabled          bool           `json:"enabled" yaml:"enabled"`
}

// CooldownConfig configures temporary removal of a target after matching status codes.
type CooldownConfig struct {
	DurationMs  int64    `json:"duration_ms" yaml:"duration_ms"`
	StatusCodes []uint32 `json:"status_codes,omitempty" yaml:"status_codes,omitempty"`
	Scope       string   `json:"scope,omitempty" yaml:"scope,omitempty"`
}

// ProviderPool maps to govoy.aigw.v1.ProviderPool.
type ProviderPool struct {
	Name      string           `json:"name" yaml:"name"`
	Selection string           `json:"selection" yaml:"selection"`
	Targets   []ProviderTarget `json:"targets" yaml:"targets"`
	Cooldown  *CooldownConfig  `json:"cooldown,omitempty" yaml:"cooldown,omitempty"`
	Source    string           `json:"source" yaml:"-"`
	SourceRef string           `json:"source_ref,omitempty" yaml:"-"`
	Version   int64            `json:"version" yaml:"-"`
	CreatedAt time.Time        `json:"created_at" yaml:"-"`
	UpdatedAt time.Time        `json:"updated_at" yaml:"-"`
}

// FallbackPolicy maps to govoy.aigw.v1.FallbackPolicy.
type FallbackPolicy struct {
	Name                    string    `json:"name" yaml:"name"`
	Triggers                []string  `json:"triggers" yaml:"triggers"`
	TargetRefs              []string  `json:"target_refs" yaml:"target_refs"`
	MaxAttempts             uint32    `json:"max_attempts" yaml:"max_attempts"`
	TotalTimeoutMs          *int64    `json:"total_timeout_ms,omitempty" yaml:"total_timeout_ms,omitempty"`
	PerTryTimeoutMs         *int64    `json:"per_try_timeout_ms,omitempty" yaml:"per_try_timeout_ms,omitempty"`
	RespectRetryAfter       bool      `json:"respect_retry_after" yaml:"respect_retry_after"`
	MaxRetryAfterMs         *int64    `json:"max_retry_after_ms,omitempty" yaml:"max_retry_after_ms,omitempty"`
	AllowRetryNonIdempotent bool      `json:"allow_retry_non_idempotent" yaml:"allow_retry_non_idempotent"`
	RetriableStatusCodes    []uint32  `json:"retriable_status_codes,omitempty" yaml:"retriable_status_codes,omitempty"`
	Source                  string    `json:"source" yaml:"-"`
	SourceRef               string    `json:"source_ref,omitempty" yaml:"-"`
	Version                 int64     `json:"version" yaml:"-"`
	CreatedAt               time.Time `json:"created_at" yaml:"-"`
	UpdatedAt               time.Time `json:"updated_at" yaml:"-"`
}

// RateLimitPolicy maps to govoy.aigw.v1.RateLimitPolicy.
type RateLimitPolicy struct {
	Name               string      `json:"name" yaml:"name"`
	QPM                *uint64     `json:"qpm,omitempty" yaml:"qpm,omitempty"`
	Burst              *uint64     `json:"burst,omitempty" yaml:"burst,omitempty"`
	TPM                *uint64     `json:"tpm,omitempty" yaml:"tpm,omitempty"`
	Concurrency        *uint32     `json:"concurrency,omitempty" yaml:"concurrency,omitempty"`
	FailureMode        string      `json:"failure_mode" yaml:"failure_mode"`
	OperationTimeoutMs *int64      `json:"operation_timeout_ms,omitempty" yaml:"operation_timeout_ms,omitempty"`
	Estimation         string      `json:"estimation" yaml:"estimation"`
	Backend            string      `json:"backend" yaml:"backend"`
	ModelMatch         *ModelMatch `json:"model_match,omitempty" yaml:"model_match,omitempty"`
	EnforcementMode    string      `json:"enforcement_mode,omitempty" yaml:"enforcement_mode,omitempty"`
	Source             string      `json:"source" yaml:"-"`
	SourceRef          string      `json:"source_ref,omitempty" yaml:"-"`
	Version            int64       `json:"version" yaml:"-"`
	CreatedAt          time.Time   `json:"created_at" yaml:"-"`
	UpdatedAt          time.Time   `json:"updated_at" yaml:"-"`
}

// QuotaPolicy maps to govoy.aigw.v1.QuotaPolicy.
type QuotaPolicy struct {
	Name                           string    `json:"name" yaml:"name"`
	Period                         string    `json:"period" yaml:"period"`
	Timezone                       string    `json:"timezone" yaml:"timezone"`
	Unit                           string    `json:"unit" yaml:"unit"`
	Currency                       string    `json:"currency,omitempty" yaml:"currency,omitempty"`
	HardLimit                      uint64    `json:"hard_limit" yaml:"hard_limit"`
	SoftLimit                      *uint64   `json:"soft_limit,omitempty" yaml:"soft_limit,omitempty"`
	MaxReservation                 uint64    `json:"max_reservation" yaml:"max_reservation"`
	FailureMode                    string    `json:"failure_mode" yaml:"failure_mode"`
	EnforcementMode                string    `json:"enforcement_mode,omitempty" yaml:"enforcement_mode,omitempty"`
	AllowBoundedOverdraftOnFailure bool      `json:"allow_bounded_overdraft_on_failure,omitempty" yaml:"allow_bounded_overdraft_on_failure,omitempty"`
	TotalOverdraftBudget           *uint64   `json:"total_overdraft_budget,omitempty" yaml:"total_overdraft_budget,omitempty"`
	Source                         string    `json:"source" yaml:"-"`
	SourceRef                      string    `json:"source_ref,omitempty" yaml:"-"`
	Version                        int64     `json:"version" yaml:"-"`
	CreatedAt                      time.Time `json:"created_at" yaml:"-"`
	UpdatedAt                      time.Time `json:"updated_at" yaml:"-"`
}

// ModelRoute routes a requested model to a provider pool.
type ModelRoute struct {
	Model        string `json:"model" yaml:"model"`
	ProviderPool string `json:"provider_pool" yaml:"provider_pool"`
}

// AIRouteExtension attaches AI gateway routing policy to an RDS route.
type AIRouteExtension struct {
	ProviderPool      string       `json:"provider_pool,omitempty" yaml:"provider_pool,omitempty"`
	FallbackPolicy    string       `json:"fallback_policy,omitempty" yaml:"fallback_policy,omitempty"`
	RateLimitPolicies []string     `json:"rate_limit_policies,omitempty" yaml:"rate_limit_policies,omitempty"`
	ModelRoutes       []ModelRoute `json:"model_routes,omitempty" yaml:"model_routes,omitempty"`
	UpstreamModel     string       `json:"upstream_model,omitempty" yaml:"upstream_model,omitempty"`
	AllowStreaming    bool         `json:"allow_streaming" yaml:"allow_streaming"`
}

// HeaderMatcher matches an HTTP request header.
type HeaderMatcher struct {
	Name         string `json:"name" yaml:"name"`
	ExactMatch   string `json:"exact_match,omitempty" yaml:"exact_match,omitempty"`
	PrefixMatch  string `json:"prefix_match,omitempty" yaml:"prefix_match,omitempty"`
	SuffixMatch  string `json:"suffix_match,omitempty" yaml:"suffix_match,omitempty"`
	RegexMatch   string `json:"regex_match,omitempty" yaml:"regex_match,omitempty"`
	PresentMatch *bool  `json:"present_match,omitempty" yaml:"present_match,omitempty"`
}

// RouteMatch specifies path and header matchers for a Route.
type RouteMatch struct {
	Prefix  string          `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	Path    string          `json:"path,omitempty" yaml:"path,omitempty"`
	Regex   string          `json:"regex,omitempty" yaml:"regex,omitempty"`
	Headers []HeaderMatcher `json:"headers,omitempty" yaml:"headers,omitempty"`
}

// RetryPolicy configures Envoy route-level retries.
type RetryPolicy struct {
	RetryOn         string `json:"retry_on,omitempty" yaml:"retry_on,omitempty"`
	NumRetries      uint32 `json:"num_retries" yaml:"num_retries"`
	PerTryTimeoutMs int64  `json:"per_try_timeout_ms,omitempty" yaml:"per_try_timeout_ms,omitempty"`
}

// Route defines one HTTP route entry inside a VirtualHost.
type Route struct {
	Name                  string            `json:"name" yaml:"name"`
	Match                 RouteMatch        `json:"match" yaml:"match"`
	Cluster               string            `json:"cluster,omitempty" yaml:"cluster,omitempty"`
	TimeoutMs             int64             `json:"timeout_ms,omitempty" yaml:"timeout_ms,omitempty"`
	PrefixRewrite         string            `json:"prefix_rewrite,omitempty" yaml:"prefix_rewrite,omitempty"`
	HostRewrite           string            `json:"host_rewrite,omitempty" yaml:"host_rewrite,omitempty"`
	RetryPolicy           *RetryPolicy      `json:"retry_policy,omitempty" yaml:"retry_policy,omitempty"`
	RequestHeadersToAdd   map[string]string `json:"request_headers_to_add,omitempty" yaml:"request_headers_to_add,omitempty"`
	RequestHeadersRemove  []string          `json:"request_headers_to_remove,omitempty" yaml:"request_headers_to_remove,omitempty"`
	ResponseHeadersToAdd  map[string]string `json:"response_headers_to_add,omitempty" yaml:"response_headers_to_add,omitempty"`
	ResponseHeadersRemove []string          `json:"response_headers_to_remove,omitempty" yaml:"response_headers_to_remove,omitempty"`
	AI                    *AIRouteExtension `json:"ai,omitempty" yaml:"ai,omitempty"`
}

// VirtualHost groups routes under matching Host domains.
type VirtualHost struct {
	Name    string   `json:"name" yaml:"name"`
	Domains []string `json:"domains" yaml:"domains"`
	Routes  []Route  `json:"routes" yaml:"routes"`
}

// RouteConfig maps to an Envoy RDS RouteConfiguration.
type RouteConfig struct {
	Name         string        `json:"name" yaml:"name"`
	VirtualHosts []VirtualHost `json:"virtual_hosts" yaml:"virtual_hosts"`
	Source       string        `json:"source" yaml:"-"`
	SourceRef    string        `json:"source_ref,omitempty" yaml:"-"`
	Version      int64         `json:"version" yaml:"-"`
	CreatedAt    time.Time     `json:"created_at" yaml:"-"`
	UpdatedAt    time.Time     `json:"updated_at" yaml:"-"`
}

// Listener defines a dynamic downstream ingress listener compiled to Envoy LDS.
type Listener struct {
	Name                     string    `json:"name" yaml:"name"`
	Address                  string    `json:"address" yaml:"address"`
	Port                     uint32    `json:"port" yaml:"port"`
	Protocol                 string    `json:"protocol" yaml:"protocol"` // HTTP | HTTPS
	RouteConfigName          string    `json:"route_config_name" yaml:"route_config_name"`
	ServerNames              []string  `json:"server_names,omitempty" yaml:"server_names,omitempty"`
	TLSCertSecret            string    `json:"tls_cert_secret,omitempty" yaml:"tls_cert_secret,omitempty"`
	ClientCASecret           string    `json:"client_ca_secret,omitempty" yaml:"client_ca_secret,omitempty"`
	RequireClientCert        bool      `json:"require_client_cert,omitempty" yaml:"require_client_cert,omitempty"`
	EnableAIGateway          *bool     `json:"enable_ai_gateway,omitempty" yaml:"enable_ai_gateway,omitempty"`
	RequestTimeoutMs         int64     `json:"request_timeout_ms,omitempty" yaml:"request_timeout_ms,omitempty"`
	IdleTimeoutMs            int64     `json:"idle_timeout_ms,omitempty" yaml:"idle_timeout_ms,omitempty"`
	MaxConcurrentConnections int       `json:"max_concurrent_connections,omitempty" yaml:"max_concurrent_connections,omitempty"`
	Source                   string    `json:"source" yaml:"-"`
	SourceRef                string    `json:"source_ref,omitempty" yaml:"-"`
	Version                  int64     `json:"version" yaml:"-"`
	CreatedAt                time.Time `json:"created_at" yaml:"-"`
	UpdatedAt                time.Time `json:"updated_at" yaml:"-"`
}

// NodeGrant authorizes an mTLS peer identity to host specific nodes, teams,
// clusters, routes, and downstream listener secrets.
type NodeGrant struct {
	GrantID          string    `json:"grant_id" yaml:"grant_id"`
	PeerIdentity     string    `json:"peer_identity" yaml:"peer_identity"`
	AllowedNodeIDs   []string  `json:"allowed_node_ids" yaml:"allowed_node_ids"`
	AllowedTeams     []string  `json:"allowed_teams" yaml:"allowed_teams"`
	AllowedClusters  []string  `json:"allowed_clusters" yaml:"allowed_clusters"`
	RouteConfigNames []string  `json:"route_config_names" yaml:"route_config_names"`
	ListenerSecrets  []string  `json:"listener_secrets" yaml:"listener_secrets"`
	Description      string    `json:"description,omitempty" yaml:"description,omitempty"`
	Source           string    `json:"source" yaml:"-"`
	SourceRef        string    `json:"source_ref,omitempty" yaml:"-"`
	Version          int64     `json:"version" yaml:"-"`
	CreatedAt        time.Time `json:"created_at" yaml:"-"`
	UpdatedAt        time.Time `json:"updated_at" yaml:"-"`
}

// ConfigRevision records each committed configuration mutation.
type ConfigRevision struct {
	Revision  int64     `json:"revision"`
	Actor     string    `json:"actor"`
	Source    string    `json:"source"`
	Summary   string    `json:"summary"`
	CreatedAt time.Time `json:"created_at"`
}

// CPUser represents a control-plane console/CLI user.
type CPUser struct {
	UserID          string    `json:"user_id"`
	Username        string    `json:"username"`
	Email           string    `json:"email"`
	PasswordHash    string    `json:"-"`
	OIDCSubject     string    `json:"oidc_subject,omitempty"`
	IsPlatformAdmin bool      `json:"is_platform_admin"`
	Status          string    `json:"status"` // ACTIVE | DISABLED
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// APIToken represents a CLI / automation Bearer token (SHA-256 hashed at rest).
type APIToken struct {
	TokenID    string     `json:"token_id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	TokenHash  []byte     `json:"-"`
	Scopes     []string   `json:"scopes,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	Token      string     `json:"token,omitempty"` // Returned once on creation
}

// AuditLog is an immutable control-plane management audit record.
type AuditLog struct {
	AuditID      int64          `json:"audit_id"`
	OccurredAt   time.Time      `json:"occurred_at"`
	ActorUserID  string         `json:"actor_user_id"`
	ActorType    string         `json:"actor_type"`
	TeamID       string         `json:"team_id,omitempty"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	SourceIP     string         `json:"source_ip,omitempty"`
	DiffRedacted map[string]any `json:"diff_redacted,omitempty"`
	Result       string         `json:"result"`
}

// TypeSyncState tracks ACK/NACK status for one TypeURL on a data-plane node.
type TypeSyncState struct {
	ACKVersion  string    `json:"ack_version,omitempty"`
	NACKVersion string    `json:"nack_version,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// NodeSyncStatus reflects live ADS synchronization state for one node.
type NodeSyncStatus struct {
	NodeID       string                   `json:"node_id"`
	NodeCluster  string                   `json:"node_cluster,omitempty"`
	PeerIdentity string                   `json:"peer_identity,omitempty"`
	CPInstanceID string                   `json:"cp_instance_id"`
	Connected    bool                     `json:"connected"`
	TypeStates   map[string]TypeSyncState `json:"type_states,omitempty"`
	LastSeenAt   time.Time                `json:"last_seen_at"`
}

// FullConfigBundle is a consistent snapshot of all control-plane config
// tables read at a specific revision for xDS compilation.
type FullConfigBundle struct {
	Revision          int64
	Teams             []Team
	TeamMembers       []TeamMember
	VirtualKeys       []VirtualKey
	Secrets           []SecretMeta
	SecretVersions    map[string]SecretVersion // keyed by secret_name (active version)
	Clusters          []Cluster
	ProviderPools     []ProviderPool
	FallbackPolicies  []FallbackPolicy
	RateLimitPolicies []RateLimitPolicy
	QuotaPolicies     []QuotaPolicy
	RouteConfigs      []RouteConfig
	Listeners         []Listener
	RouteGroups       []routegroup.Group
	NodeGrants        []NodeGrant
	PricingCatalog    *PricingCatalogConfig
}
