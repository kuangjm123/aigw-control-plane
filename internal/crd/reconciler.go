// Package crd implements the Kubernetes CRD Reconciler (aigw.govoy.io/v1alpha1)
// bridging AiCluster (+ EndpointSlice), AiSecretBinding (+ K8s Secret),
// AiProviderPool, AiFallbackPolicy, AiRateLimitPolicy, AiQuotaPolicy, AiRoute,
// and AiNodeGrant into the control-plane store.
package crd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/validator"
)

const crdActor = "crd-controller"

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
		if err := r.store.DeleteCluster(ctx, cr.Metadata.Name, crdActor); err != nil && err != store.ErrNotFound {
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
	if _, err := r.store.UpsertCluster(ctx, c, crdActor); err != nil {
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
		_ = r.store.DeleteSecret(ctx, cr.Spec.SecretName, crdActor)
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

	shaBytes := sha256.Sum256(plainPayload)
	contentSHA := hex.EncodeToString(shaBytes[:])

	nextVer := 1
	if existing, err := r.store.GetSecret(ctx, cr.Spec.SecretName); err == nil {
		// Idempotency check: skip re-encrypting & bumping revision when K8s Secret
		// content and metadata have not changed (prevents xDS reload storms).
		if existing.PayloadSHA256 == contentSHA && existing.Kind == cr.Spec.Kind && existing.Purpose == cr.Spec.Purpose {
			rev, _ := r.store.LatestRevision(ctx)
			return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
		}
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
	if _, err := r.store.PutSecret(ctx, meta, ver, crdActor); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// ReconcileProviderPool syncs an AiProviderPool CR into the store.
func (r *Reconciler) ReconcileProviderPool(ctx context.Context, cr AiProviderPool) (CRStatus, error) {
	name := canonicalResourceName("pool/", cr.Metadata.Name)
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.val.CheckDeletePool(ctx, name); err != nil {
			return failStatus(cr.Metadata.Generation, "DeleteBlocked", err.Error()), err
		}
		if err := r.store.DeleteProviderPool(ctx, name, crdActor); err != nil && err != store.ErrNotFound {
			return failStatus(cr.Metadata.Generation, "DeleteError", err.Error()), err
		}
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}
	p := domain.ProviderPool{
		Name:      name,
		Selection: cr.Spec.Selection,
		Targets:   append([]domain.ProviderTarget(nil), cr.Spec.Targets...),
		Cooldown:  cr.Spec.Cooldown,
		Source:    "K8S_CRD",
		SourceRef: cr.Metadata.Namespace + "/" + cr.Metadata.Name,
	}
	if err := r.val.ValidateProviderPool(ctx, p); err != nil {
		return failStatus(cr.Metadata.Generation, "ValidationFailed", err.Error()), err
	}
	if _, err := r.store.UpsertProviderPool(ctx, p, crdActor); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// ReconcileFallbackPolicy syncs an AiFallbackPolicy CR into the store.
func (r *Reconciler) ReconcileFallbackPolicy(ctx context.Context, cr AiFallbackPolicy) (CRStatus, error) {
	name := canonicalResourceName("fallback/", cr.Metadata.Name)
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.store.DeleteFallbackPolicy(ctx, name, crdActor); err != nil && err != store.ErrNotFound {
			return failStatus(cr.Metadata.Generation, "DeleteError", err.Error()), err
		}
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}
	f := domain.FallbackPolicy{
		Name:                    name,
		Triggers:                append([]string(nil), cr.Spec.Triggers...),
		TargetRefs:              append([]string(nil), cr.Spec.TargetRefs...),
		MaxAttempts:             cr.Spec.MaxAttempts,
		TotalTimeoutMs:          cr.Spec.TotalTimeoutMs,
		PerTryTimeoutMs:         cr.Spec.PerTryTimeoutMs,
		RespectRetryAfter:       cr.Spec.RespectRetryAfter,
		MaxRetryAfterMs:         cr.Spec.MaxRetryAfterMs,
		AllowRetryNonIdempotent: cr.Spec.AllowRetryNonIdempotent,
		RetriableStatusCodes:    append([]uint32(nil), cr.Spec.RetriableStatusCodes...),
		Source:                  "K8S_CRD",
		SourceRef:               cr.Metadata.Namespace + "/" + cr.Metadata.Name,
	}
	if err := r.val.ValidateFallbackPolicy(ctx, f); err != nil {
		return failStatus(cr.Metadata.Generation, "ValidationFailed", err.Error()), err
	}
	if _, err := r.store.UpsertFallbackPolicy(ctx, f, crdActor); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// ReconcileRateLimitPolicy syncs an AiRateLimitPolicy CR into the store.
func (r *Reconciler) ReconcileRateLimitPolicy(ctx context.Context, cr AiRateLimitPolicy) (CRStatus, error) {
	name := canonicalResourceName("ratelimit/", cr.Metadata.Name)
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.store.DeleteRateLimitPolicy(ctx, name, crdActor); err != nil && err != store.ErrNotFound {
			return failStatus(cr.Metadata.Generation, "DeleteError", err.Error()), err
		}
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}
	rl := domain.RateLimitPolicy{
		Name:               name,
		QPM:                cr.Spec.QPM,
		Burst:              cr.Spec.Burst,
		TPM:                cr.Spec.TPM,
		Concurrency:        cr.Spec.Concurrency,
		FailureMode:        cr.Spec.FailureMode,
		OperationTimeoutMs: cr.Spec.OperationTimeoutMs,
		Estimation:         cr.Spec.Estimation,
		Backend:            cr.Spec.Backend,
		ModelMatch:         cr.Spec.ModelMatch,
		EnforcementMode:    cr.Spec.EnforcementMode,
		Source:             "K8S_CRD",
		SourceRef:          cr.Metadata.Namespace + "/" + cr.Metadata.Name,
	}
	if err := r.val.ValidateRateLimitPolicy(rl); err != nil {
		return failStatus(cr.Metadata.Generation, "ValidationFailed", err.Error()), err
	}
	if _, err := r.store.UpsertRateLimitPolicy(ctx, rl, crdActor); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// ReconcileQuotaPolicy syncs an AiQuotaPolicy CR into the store.
func (r *Reconciler) ReconcileQuotaPolicy(ctx context.Context, cr AiQuotaPolicy) (CRStatus, error) {
	name := canonicalResourceName("quota/", cr.Metadata.Name)
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.store.DeleteQuotaPolicy(ctx, name, crdActor); err != nil && err != store.ErrNotFound {
			return failStatus(cr.Metadata.Generation, "DeleteError", err.Error()), err
		}
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}
	q := domain.QuotaPolicy{
		Name:                           name,
		Period:                         cr.Spec.Period,
		Timezone:                       cr.Spec.Timezone,
		Unit:                           cr.Spec.Unit,
		Currency:                       cr.Spec.Currency,
		HardLimit:                      cr.Spec.HardLimit,
		SoftLimit:                      cr.Spec.SoftLimit,
		MaxReservation:                 cr.Spec.MaxReservation,
		FailureMode:                    cr.Spec.FailureMode,
		EnforcementMode:                cr.Spec.EnforcementMode,
		AllowBoundedOverdraftOnFailure: cr.Spec.AllowBoundedOverdraftOnFailure,
		TotalOverdraftBudget:           cr.Spec.TotalOverdraftBudget,
		Source:                         "K8S_CRD",
		SourceRef:                      cr.Metadata.Namespace + "/" + cr.Metadata.Name,
	}
	if err := r.val.ValidateQuotaPolicy(q); err != nil {
		return failStatus(cr.Metadata.Generation, "ValidationFailed", err.Error()), err
	}
	if _, err := r.store.UpsertQuotaPolicy(ctx, q, crdActor); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// ReconcileRoute syncs an AiRoute CR into the store as a RouteConfig.
func (r *Reconciler) ReconcileRoute(ctx context.Context, cr AiRoute) (CRStatus, error) {
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.store.DeleteRouteConfig(ctx, cr.Metadata.Name, crdActor); err != nil && err != store.ErrNotFound {
			return failStatus(cr.Metadata.Generation, "DeleteError", err.Error()), err
		}
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}
	rc := domain.RouteConfig{
		Name:         cr.Metadata.Name,
		VirtualHosts: append([]domain.VirtualHost(nil), cr.Spec.VirtualHosts...),
		Source:       "K8S_CRD",
		SourceRef:    cr.Metadata.Namespace + "/" + cr.Metadata.Name,
	}
	if err := r.val.ValidateRouteConfig(ctx, rc); err != nil {
		return failStatus(cr.Metadata.Generation, "ValidationFailed", err.Error()), err
	}
	if _, err := r.store.UpsertRouteConfig(ctx, rc, crdActor); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

// ReconcileNodeGrant syncs an AiNodeGrant CR into the store.
func (r *Reconciler) ReconcileNodeGrant(ctx context.Context, cr AiNodeGrant) (CRStatus, error) {
	grantID := strings.TrimSpace(cr.Spec.GrantID)
	if grantID == "" {
		grantID = cr.Metadata.Name
	}
	if cr.Metadata.DeletionTimestamp != "" {
		if err := r.store.DeleteNodeGrant(ctx, grantID, crdActor); err != nil && err != store.ErrNotFound {
			return failStatus(cr.Metadata.Generation, "DeleteError", err.Error()), err
		}
		return okStatus(cr.Metadata.Generation, 0, "Deleted"), nil
	}
	if strings.TrimSpace(cr.Spec.PeerIdentity) == "" {
		err := fmt.Errorf("peerIdentity is required")
		return failStatus(cr.Metadata.Generation, "ValidationFailed", err.Error()), err
	}
	g := domain.NodeGrant{
		GrantID:          grantID,
		PeerIdentity:     strings.TrimSpace(cr.Spec.PeerIdentity),
		AllowedNodeIDs:   append([]string(nil), cr.Spec.AllowedNodeIDs...),
		AllowedTeams:     append([]string(nil), cr.Spec.AllowedTeams...),
		AllowedClusters:  append([]string(nil), cr.Spec.AllowedClusters...),
		RouteConfigNames: append([]string(nil), cr.Spec.RouteConfigNames...),
		ListenerSecrets:  append([]string(nil), cr.Spec.ListenerSecrets...),
		Description:      cr.Spec.Description,
		Source:           "K8S_CRD",
		SourceRef:        cr.Metadata.Namespace + "/" + cr.Metadata.Name,
	}
	if _, err := r.store.UpsertNodeGrant(ctx, g, crdActor); err != nil {
		return failStatus(cr.Metadata.Generation, "StoreError", err.Error()), err
	}
	rev, _ := r.store.LatestRevision(ctx)
	return okStatus(cr.Metadata.Generation, rev, "Synced"), nil
}

func canonicalResourceName(prefix, name string) string {
	if name == "" || strings.HasPrefix(name, prefix) {
		return name
	}
	return prefix + name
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
