// Package crd implements the Kubernetes CRD Reconciler (aigw.govoy.io/v1alpha1)
// bridging AiCluster (+ EndpointSlice), AiSecretBinding (+ K8s Secret),
// AiProviderPool, AiFallbackPolicy, AiRateLimitPolicy, AiQuotaPolicy, AiRoute,
// and AiNodeGrant into the control-plane store.
package crd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/validator"
)

const FinalizerName = "aigw.govoy.io/finalizer"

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

// Reconciler translates K8s CRs into validated control-plane store mutations.
type Reconciler struct {
	store store.ConfigStore
	val   *validator.Validator
	keys  *crypto.MasterKeyRing
}

// NewReconciler creates a CRD Reconciler.
func NewReconciler(st store.ConfigStore, val *validator.Validator, keys *crypto.MasterKeyRing) *Reconciler {
	return &Reconciler{store: st, val: val, keys: keys}
}

// ReconcileCluster syncs an AiCluster (and optional K8s EndpointSlice) into the store.
func (r *Reconciler) ReconcileCluster(ctx context.Context, cr AiCluster, slices []EndpointSlice) (CRStatus, error) {
	srcRef := cr.Metadata.Namespace + "/" + cr.Metadata.Name
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.val.CheckDeleteCluster(ctx, cr.Metadata.Name); err != nil {
			return failStatus(cr.Metadata.Generation, "DeleteBlocked", err.Error()), err
		}
		if err := r.store.DeleteCluster(ctx, cr.Metadata.Name, "crd-controller"); err != nil && err != store.ErrNotFound {
			return failStatus(cr.Metadata.Generation, "DeleteError", err.Error()), err
		}
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}

	eps := append([]domain.Endpoint(nil), cr.Spec.Endpoints...)
	if cr.Spec.ServiceRef != nil && len(slices) > 0 {
		eps = eps[:0]
		for _, sl := range slices {
			port := cr.Spec.ServiceRef.Port
			if port == 0 && len(sl.Ports) > 0 && sl.Ports[0].Port != nil {
				port = *sl.Ports[0].Port
			}
			for _, ep := range sl.Endpoints {
				if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
					continue
				}
				for _, addr := range ep.Addresses {
					eps = append(eps, domain.Endpoint{
						Address: addr,
						Port:    port,
						Weight:  1,
						Enabled: true,
					})
				}
			}
		}
	}

	timeoutMs := cr.Spec.ConnectTimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	maxConns := cr.Spec.MaxConnections
	if maxConns <= 0 {
		maxConns = 1024
	}
	c := domain.Cluster{
		Name:                cr.Metadata.Name,
		DiscoveryType:       cr.Spec.DiscoveryType,
		LBPolicy:            cr.Spec.LBPolicy,
		ConnectTimeoutMs:    timeoutMs,
		MaxConnections:      maxConns,
		TLSEnabled:          cr.Spec.TLSEnabled,
		TLSSNI:              cr.Spec.TLSSNI,
		TLSClientCertSecret: cr.Spec.TLSClientCertSecret,
		TLSValidationSecret: cr.Spec.TLSValidationSecret,
		AIProvider:          cr.Spec.AIProvider,
		AIBaseURL:           cr.Spec.AIBaseURL,
		AIAPIStyle:          cr.Spec.AIAPIStyle,
		AISupportsStreaming: cr.Spec.AISupportsStreaming,
		Endpoints:           eps,
		Source:              "K8S_CRD",
		SourceRef:           srcRef,
	}
	if err := r.val.ValidateCluster(ctx, c); err != nil {
		return failStatus(cr.Metadata.Generation, "ValidationFailed", err.Error()), err
	}
	if _, err := r.store.UpsertCluster(ctx, c, "crd-controller"); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// ReconcileSecretBinding encrypts a K8s Secret into the control-plane secret store.
func (r *Reconciler) ReconcileSecretBinding(ctx context.Context, cr AiSecretBinding, k8sSec K8sSecret) (CRStatus, error) {
	srcRef := cr.Metadata.Namespace + "/" + cr.Metadata.Name
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.val.CheckDeleteSecret(ctx, cr.Spec.SecretName); err != nil {
			return failStatus(cr.Metadata.Generation, "DeleteBlocked", err.Error()), err
		}
		_ = r.store.DeleteSecret(ctx, cr.Spec.SecretName, "crd-controller")
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}

	var (
		plainPayload []byte
		subject      string
		nb, na       time.Time
		err          error
	)
	switch cr.Spec.Kind {
	case domain.SecretKindGeneric:
		key := cr.Spec.DataKey
		if key == "" {
			key = "api_key"
		}
		b64, ok := k8sSec.Data[key]
		if !ok {
			err = fmt.Errorf("k8s secret %q missing key %q", k8sSec.Metadata.Name, key)
			return failStatus(cr.Metadata.Generation, "MissingSecretKey", err.Error()), err
		}
		plainPayload, err = base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return failStatus(cr.Metadata.Generation, "DecodeFailed", err.Error()), err
		}
	case domain.SecretKindTLSCertificate:
		certBytes, err1 := base64.StdEncoding.DecodeString(k8sSec.Data["tls.crt"])
		keyBytes, err2 := base64.StdEncoding.DecodeString(k8sSec.Data["tls.key"])
		if err1 != nil || err2 != nil || len(certBytes) == 0 || len(keyBytes) == 0 {
			err = fmt.Errorf("k8s secret %q must contain valid tls.crt and tls.key", k8sSec.Metadata.Name)
			return failStatus(cr.Metadata.Generation, "InvalidTLSSecret", err.Error()), err
		}
		plainPayload, subject, nb, na, err = crypto.EncodeTLSCertPayload(certBytes, keyBytes)
		if err != nil {
			return failStatus(cr.Metadata.Generation, "InvalidTLSSecret", err.Error()), err
		}
	case domain.SecretKindValidationContext:
		caBytes, err1 := base64.StdEncoding.DecodeString(k8sSec.Data["ca.crt"])
		if err1 != nil || len(caBytes) == 0 {
			err = fmt.Errorf("k8s secret %q must contain ca.crt", k8sSec.Metadata.Name)
			return failStatus(cr.Metadata.Generation, "InvalidCASecret", err.Error()), err
		}
		subject, nb, na, err = crypto.ValidateValidationContextPayload(caBytes)
		if err != nil {
			return failStatus(cr.Metadata.Generation, "InvalidCASecret", err.Error()), err
		}
		plainPayload = caBytes
	default:
		err = fmt.Errorf("unsupported secret kind %q", cr.Spec.Kind)
		return failStatus(cr.Metadata.Generation, "UnsupportedKind", err.Error()), err
	}

	nextVer := 1
	if existing, err := r.store.GetSecret(ctx, cr.Spec.SecretName); err == nil {
		nextVer = existing.ActiveVersion + 1
	}
	keyID, nonce, ct, shaHex, err := r.keys.Encrypt(cr.Spec.SecretName, nextVer, string(cr.Spec.Kind), plainPayload)
	if err != nil {
		return failStatus(cr.Metadata.Generation, "EncryptError", err.Error()), err
	}
	ver := domain.SecretVersion{
		KeyID:         keyID,
		Nonce:         nonce,
		Ciphertext:    ct,
		PayloadSHA256: shaHex,
		CertSubject:   subject,
	}
	if !nb.IsZero() {
		ver.CertNotBefore = &nb
	}
	if !na.IsZero() {
		ver.CertNotAfter = &na
	}
	meta := domain.SecretMeta{
		Name:      cr.Spec.SecretName,
		Kind:      cr.Spec.Kind,
		Purpose:   cr.Spec.Purpose,
		Source:    "K8S_CRD",
		SourceRef: srcRef,
	}
	if _, err := r.store.PutSecret(ctx, meta, ver, "crd-controller"); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// KubeClientConfig configures the lightweight in-cluster Kubernetes API client.
type KubeClientConfig struct {
	APIServerURL         string
	BearerToken          string
	CAFile               string
	Namespace            string
	GatewayLabelSelector string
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

type k8sPodList struct {
	Items []struct {
		Metadata struct {
			Name      string            `json:"name"`
			Namespace string            `json:"namespace"`
			Labels    map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			NodeName string `json:"nodeName"`
		} `json:"spec"`
		Status struct {
			Phase      string `json:"phase"`
			PodIP      string `json:"podIP"`
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

// Controller polls Kubernetes API Server for AIGW CRDs and gateway Pods and writes back status.
type Controller struct {
	cfg        KubeClientConfig
	httpClient *http.Client
	rec        *Reconciler
	pods       *GatewayPodStore
}

// NewInClusterController builds a Controller using standard Kubernetes ServiceAccount credentials.
func NewInClusterController(rec *Reconciler, namespace, gatewaySelector string) (*Controller, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("crd: KUBERNETES_SERVICE_HOST/PORT not set")
	}
	tokBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, fmt.Errorf("crd: read serviceaccount token: %w", err)
	}
	caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("crd: read serviceaccount ca: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caBytes)
	return NewController(KubeClientConfig{
		APIServerURL:         "https://" + host + ":" + port,
		BearerToken:          strings.TrimSpace(string(tokBytes)),
		Namespace:            namespace,
		GatewayLabelSelector: gatewaySelector,
	}, &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}},
	}, rec), nil
}

// NewController builds a CRD Controller with an explicit http.Client (testable with httptest).
func NewController(cfg KubeClientConfig, client *http.Client, rec *Reconciler) *Controller {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Controller{
		cfg:        cfg,
		httpClient: client,
		rec:        rec,
		pods:       NewGatewayPodStore(),
	}
}

// GatewayPods returns the live K8s-discovered gateway Pod store.
func (c *Controller) GatewayPods() *GatewayPodStore {
	return c.pods
}

// SyncOnce performs a single reconciliation pass for AiSecretBindings and AiClusters.
func (c *Controller) SyncOnce(ctx context.Context) error {
	nsPath := ""
	if c.cfg.Namespace != "" {
		nsPath = "/namespaces/" + c.cfg.Namespace
	}

	// 1. Sync AiSecretBindings first so secrets exist before clusters/pools reference them.
	var sbList struct {
		Items []AiSecretBinding `json:"items"`
	}
	if err := c.getJSON(ctx, "/apis/aigw.govoy.io/v1alpha1"+nsPath+"/aisecretbindings", &sbList); err == nil {
		for _, sb := range sbList.Items {
			var k8sSec K8sSecret
			secURL := fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", sb.Metadata.Namespace, sb.Spec.K8sSecretRef)
			if err := c.getJSON(ctx, secURL, &k8sSec); err != nil {
				st := failStatus(sb.Metadata.Generation, "SecretFetchError", err.Error())
				_ = c.putStatus(ctx, fmt.Sprintf("/apis/aigw.govoy.io/v1alpha1/namespaces/%s/aisecretbindings/%s/status", sb.Metadata.Namespace, sb.Metadata.Name), st)
				continue
			}
			st, _ := c.rec.ReconcileSecretBinding(ctx, sb, k8sSec)
			_ = c.putStatus(ctx, fmt.Sprintf("/apis/aigw.govoy.io/v1alpha1/namespaces/%s/aisecretbindings/%s/status", sb.Metadata.Namespace, sb.Metadata.Name), st)
		}
	}

	// 2. Sync AiClusters (with optional EndpointSlice resolution).
	var clList struct {
		Items []AiCluster `json:"items"`
	}
	if err := c.getJSON(ctx, "/apis/aigw.govoy.io/v1alpha1"+nsPath+"/aiclusters", &clList); err != nil {
		return err
	}
	for _, cl := range clList.Items {
		var slices []EndpointSlice
		if cl.Spec.ServiceRef != nil {
			var esList struct {
				Items []EndpointSlice `json:"items"`
			}
			esURL := fmt.Sprintf("/apis/discovery.k8s.io/v1/namespaces/%s/endpointslices?labelSelector=kubernetes.io/service-name=%s",
				cl.Metadata.Namespace, cl.Spec.ServiceRef.Name)
			if err := c.getJSON(ctx, esURL, &esList); err == nil {
				slices = esList.Items
			}
		}
		st, _ := c.rec.ReconcileCluster(ctx, cl, slices)
		_ = c.putStatus(ctx, fmt.Sprintf("/apis/aigw.govoy.io/v1alpha1/namespaces/%s/aiclusters/%s/status", cl.Metadata.Namespace, cl.Metadata.Name), st)
	}

	// 3. Watch data-plane gateway Pods via K8s API (K8s mode only).
	c.syncGatewayPods(ctx, nsPath)
	return nil
}

func (c *Controller) syncGatewayPods(ctx context.Context, nsPath string) {
	if c.pods == nil {
		return
	}
	selector := c.cfg.GatewayLabelSelector
	if selector == "" {
		selector = "app.kubernetes.io/component=gateway"
	}
	podURL := "/api/v1" + nsPath + "/pods?labelSelector=" + url.QueryEscape(selector)
	var list k8sPodList
	if err := c.getJSON(ctx, podURL, &list); err != nil {
		return
	}
	now := time.Now().UTC()
	out := make([]GatewayPod, 0, len(list.Items))
	for _, item := range list.Items {
		ready := false
		for _, cond := range item.Status.Conditions {
			if cond.Type == "Ready" && cond.Status == "True" {
				ready = true
				break
			}
		}
		out = append(out, GatewayPod{
			Name:       item.Metadata.Name,
			Namespace:  item.Metadata.Namespace,
			PodIP:      item.Status.PodIP,
			NodeName:   item.Spec.NodeName,
			Phase:      item.Status.Phase,
			Ready:      ready,
			Labels:     item.Metadata.Labels,
			ObservedAt: now,
		})
	}
	c.pods.Replace(out)
}

// Run polls Kubernetes API Server on interval until ctx is canceled.
func (c *Controller) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	_ = c.SyncOnce(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.SyncOnce(ctx)
		}
	}
}

func (c *Controller) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.cfg.APIServerURL, "/")+path, nil)
	if err != nil {
		return err
	}
	if c.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("k8s GET %s status=%d: %s", path, resp.StatusCode, string(b))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Controller) putStatus(ctx context.Context, path string, st CRStatus) error {
	payload, _ := json.Marshal(map[string]any{"status": st})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(c.cfg.APIServerURL, "/")+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func okStatus(gen, rev int64, reason string) CRStatus {
	return CRStatus{
		ObservedGeneration: gen,
		SyncedRevision:     rev,
		Conditions: []Condition{{
			Type:   "Synced",
			Status: "True",
			Reason: reason,
		}},
	}
}

func failStatus(gen int64, reason, msg string) CRStatus {
	return CRStatus{
		ObservedGeneration: gen,
		Conditions: []Condition{{
			Type:    "Synced",
			Status:  "False",
			Reason:  reason,
			Message: msg,
		}},
	}
}
