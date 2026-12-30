package crd

import (
	"sync"
	"time"

	"aigw-control-plane/internal/domain"
)

const (
	FinalizerName = "aigw.govoy.io/finalizer"

	CRDGroup   = "aigw.govoy.io"
	CRDVersion = "v1alpha1"
)

// ObjectMeta mirrors Kubernetes metav1.ObjectMeta.
type ObjectMeta struct {
	Name              string   `json:"name"`
	Namespace         string   `json:"namespace"`
	Generation        int64    `json:"generation"`
	DeletionTimestamp string   `json:"deletionTimestamp,omitempty"`
	Finalizers        []string `json:"finalizers,omitempty"`
}

// Condition mirrors Kubernetes metav1.Condition.
type Condition struct {
	Type    string `json:"type"`
	Status  string `json:"status"` // True | False
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

// CRStatus is written back to CRD .status subresource.
type CRStatus struct {
	ObservedGeneration int64       `json:"observedGeneration"`
	SyncedRevision     int64       `json:"syncedRevision,omitempty"`
	Conditions         []Condition `json:"conditions"`
}

// ServiceRef links an AiCluster to a Kubernetes Service for EndpointSlice EDS sync.
type ServiceRef struct {
	Name string `json:"name"`
	Port uint32 `json:"port"`
}

// AiClusterSpec defines spec for AiCluster CR.
type AiClusterSpec struct {
	DiscoveryType       string            `json:"discoveryType"`
	LBPolicy            string            `json:"lbPolicy"`
	ConnectTimeoutMs    int               `json:"connectTimeoutMs"`
	MaxConnections      int               `json:"maxConnections"`
	TLSEnabled          bool              `json:"tlsEnabled"`
	TLSSNI              string            `json:"tlsSni,omitempty"`
	TLSClientCertSecret string            `json:"tlsClientCertSecret,omitempty"`
	TLSValidationSecret string            `json:"tlsValidationSecret,omitempty"`
	AIProvider          string            `json:"aiProvider,omitempty"`
	AIBaseURL           string            `json:"aiBaseUrl,omitempty"`
	AIAPIStyle          string            `json:"aiApiStyle,omitempty"`
	AISupportsStreaming bool              `json:"aiSupportsStreaming"`
	ServiceRef          *ServiceRef       `json:"serviceRef,omitempty"`
	Endpoints           []domain.Endpoint `json:"endpoints,omitempty"`
}

// AiCluster represents an aigw.govoy.io/v1alpha1 AiCluster custom resource.
type AiCluster struct {
	Metadata ObjectMeta    `json:"metadata"`
	Spec     AiClusterSpec `json:"spec"`
	Status   CRStatus      `json:"status"`
}

// AiSecretBindingSpec binds a K8s Secret into control-plane SDS storage.
type AiSecretBindingSpec struct {
	SecretName   string               `json:"secretName"`   // target SDS name, e.g. sds/openai-key
	Kind         domain.SecretKind    `json:"kind"`         // GENERIC | TLS_CERTIFICATE | VALIDATION_CONTEXT
	Purpose      domain.SecretPurpose `json:"purpose"`      // PROVIDER_CREDENTIAL | VK_HMAC | LISTENER_TLS
	K8sSecretRef string               `json:"k8sSecretRef"` // K8s Secret name in same namespace
	DataKey      string               `json:"dataKey,omitempty"`
}

// AiSecretBinding represents an aigw.govoy.io/v1alpha1 AiSecretBinding CR.
type AiSecretBinding struct {
	Metadata ObjectMeta          `json:"metadata"`
	Spec     AiSecretBindingSpec `json:"spec"`
	Status   CRStatus            `json:"status"`
}

// AiProviderPoolSpec defines spec for AiProviderPool CR.
type AiProviderPoolSpec struct {
	Selection string                  `json:"selection"`
	Targets   []domain.ProviderTarget `json:"targets"`
	Cooldown  *domain.CooldownConfig  `json:"cooldown,omitempty"`
}

// AiProviderPool represents an aigw.govoy.io/v1alpha1 AiProviderPool CR.
type AiProviderPool struct {
	Metadata ObjectMeta         `json:"metadata"`
	Spec     AiProviderPoolSpec `json:"spec"`
	Status   CRStatus           `json:"status"`
}

// AiFallbackPolicySpec defines spec for AiFallbackPolicy CR.
type AiFallbackPolicySpec struct {
	Triggers                []string `json:"triggers"`
	TargetRefs              []string `json:"targetRefs"`
	MaxAttempts             uint32   `json:"maxAttempts"`
	TotalTimeoutMs          *int64   `json:"totalTimeoutMs,omitempty"`
	PerTryTimeoutMs         *int64   `json:"perTryTimeoutMs,omitempty"`
	RespectRetryAfter       bool     `json:"respectRetryAfter"`
	MaxRetryAfterMs         *int64   `json:"maxRetryAfterMs,omitempty"`
	AllowRetryNonIdempotent bool     `json:"allowRetryNonIdempotent"`
	RetriableStatusCodes    []uint32 `json:"retriableStatusCodes,omitempty"`
}

// AiFallbackPolicy represents an aigw.govoy.io/v1alpha1 AiFallbackPolicy CR.
type AiFallbackPolicy struct {
	Metadata ObjectMeta           `json:"metadata"`
	Spec     AiFallbackPolicySpec `json:"spec"`
	Status   CRStatus             `json:"status"`
}

// AiRateLimitPolicySpec defines spec for AiRateLimitPolicy CR.
type AiRateLimitPolicySpec struct {
	QPM                *uint64            `json:"qpm,omitempty"`
	Burst              *uint64            `json:"burst,omitempty"`
	TPM                *uint64            `json:"tpm,omitempty"`
	Concurrency        *uint32            `json:"concurrency,omitempty"`
	FailureMode        string             `json:"failureMode"`
	OperationTimeoutMs *int64             `json:"operationTimeoutMs,omitempty"`
	Estimation         string             `json:"estimation"`
	Backend            string             `json:"backend"`
	ModelMatch         *domain.ModelMatch `json:"modelMatch,omitempty"`
	EnforcementMode    string             `json:"enforcementMode,omitempty"`
}

// AiRateLimitPolicy represents an aigw.govoy.io/v1alpha1 AiRateLimitPolicy CR.
type AiRateLimitPolicy struct {
	Metadata ObjectMeta            `json:"metadata"`
	Spec     AiRateLimitPolicySpec `json:"spec"`
	Status   CRStatus              `json:"status"`
}

// AiQuotaPolicySpec defines spec for AiQuotaPolicy CR.
type AiQuotaPolicySpec struct {
	Period                         string  `json:"period"`
	Timezone                       string  `json:"timezone"`
	Unit                           string  `json:"unit"`
	Currency                       string  `json:"currency,omitempty"`
	HardLimit                      uint64  `json:"hardLimit"`
	SoftLimit                      *uint64 `json:"softLimit,omitempty"`
	MaxReservation                 uint64  `json:"maxReservation"`
	FailureMode                    string  `json:"failureMode"`
	EnforcementMode                string  `json:"enforcementMode,omitempty"`
	AllowBoundedOverdraftOnFailure bool    `json:"allowBoundedOverdraftOnFailure,omitempty"`
	TotalOverdraftBudget           *uint64 `json:"totalOverdraftBudget,omitempty"`
}

// AiQuotaPolicy represents an aigw.govoy.io/v1alpha1 AiQuotaPolicy CR.
type AiQuotaPolicy struct {
	Metadata ObjectMeta        `json:"metadata"`
	Spec     AiQuotaPolicySpec `json:"spec"`
	Status   CRStatus          `json:"status"`
}

// AiRouteSpec defines spec for AiRoute CR.
type AiRouteSpec struct {
	VirtualHosts []domain.VirtualHost `json:"virtualHosts"`
}

// AiRoute represents an aigw.govoy.io/v1alpha1 AiRoute CR.
type AiRoute struct {
	Metadata ObjectMeta  `json:"metadata"`
	Spec     AiRouteSpec `json:"spec"`
	Status   CRStatus    `json:"status"`
}

// AiNodeGrantSpec defines spec for AiNodeGrant CR.
type AiNodeGrantSpec struct {
	GrantID          string   `json:"grantId,omitempty"`
	PeerIdentity     string   `json:"peerIdentity"`
	AllowedNodeIDs   []string `json:"allowedNodeIds,omitempty"`
	AllowedTeams     []string `json:"allowedTeams,omitempty"`
	AllowedClusters  []string `json:"allowedClusters,omitempty"`
	RouteConfigNames []string `json:"routeConfigNames,omitempty"`
	ListenerSecrets  []string `json:"listenerSecrets,omitempty"`
	Description      string   `json:"description,omitempty"`
}

// AiNodeGrant represents an aigw.govoy.io/v1alpha1 AiNodeGrant CR.
type AiNodeGrant struct {
	Metadata ObjectMeta      `json:"metadata"`
	Spec     AiNodeGrantSpec `json:"spec"`
	Status   CRStatus        `json:"status"`
}

// K8sSecret represents the subset of core/v1 Secret read by Reconciler.
type K8sSecret struct {
	Metadata ObjectMeta        `json:"metadata"`
	Data     map[string]string `json:"data"` // base64-encoded values
}

// EndpointSlice represents discovery.k8s.io/v1 EndpointSlice.
type EndpointSlice struct {
	Endpoints []struct {
		Addresses  []string `json:"addresses"`
		Conditions struct {
			Ready *bool `json:"ready"`
		} `json:"conditions"`
	} `json:"endpoints"`
	Ports []struct {
		Port *uint32 `json:"port"`
	} `json:"ports"`
}

// GatewayPod represents a data-plane Pod discovered via Kubernetes API.
type GatewayPod struct {
	Name       string            `json:"name"`
	Namespace  string            `json:"namespace"`
	PodIP      string            `json:"pod_ip"`
	NodeName   string            `json:"node_name"`
	Phase      string            `json:"phase"`
	Ready      bool              `json:"ready"`
	Labels     map[string]string `json:"labels,omitempty"`
	ObservedAt time.Time         `json:"observed_at"`
}

// GatewayPodStore holds the latest snapshot of data-plane Pods discovered from K8s API.
type GatewayPodStore struct {
	mu   sync.RWMutex
	pods map[string]GatewayPod
}

// NewGatewayPodStore creates an empty GatewayPodStore.
func NewGatewayPodStore() *GatewayPodStore {
	return &GatewayPodStore{pods: make(map[string]GatewayPod)}
}

// Replace swaps the discovered Pod snapshot.
func (s *GatewayPodStore) Replace(items []GatewayPod) {
	next := make(map[string]GatewayPod, len(items))
	for _, p := range items {
		next[p.Name] = p
	}
	s.mu.Lock()
	s.pods = next
	s.mu.Unlock()
}

// List returns all discovered gateway Pods sorted by name.
func (s *GatewayPodStore) List() []GatewayPod {
	s.mu.RLock()
	out := make([]GatewayPod, 0, len(s.pods))
	for _, p := range s.pods {
		out = append(out, p)
	}
	s.mu.RUnlock()
	return out
}
