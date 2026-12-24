package crd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"aigw-control-plane/internal/gatewayir"
)

var (
	gvrSecretBinding  = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "aisecretbindings"}
	gvrCluster        = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "aiclusters"}
	gvrProviderPool   = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "aiproviderpools"}
	gvrFallbackPolicy = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "aifallbackpolicies"}
	gvrRateLimit      = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "airatelimitpolicies"}
	gvrQuotaPolicy    = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "aiquotapolicies"}
	gvrRoute          = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "airoutes"}
	gvrNodeGrant      = schema.GroupVersionResource{Group: CRDGroup, Version: CRDVersion, Resource: "ainodegrants"}
	gvrK8sGateway     = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}
	gvrK8sHTTPRoute   = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}
)

// KubeClientConfig configures the Kubernetes API client.
type KubeClientConfig struct {
	APIServerURL         string
	BearerToken          string
	CAFile               string
	Namespace            string
	GatewayLabelSelector string
}

// Controller watches Kubernetes API Server (via SharedInformerFactory) for
// AIGW CRDs, Secrets, EndpointSlices, and gateway Pods and writes back status.
type Controller struct {
	cfg               KubeClientConfig
	httpClient        *http.Client
	kubeClient        kubernetes.Interface
	dynClient         dynamic.Interface
	rec               *Reconciler
	pods              *GatewayPodStore
	syncCh            chan struct{}
	leaderElect       bool
	leaderHolderID    string
	leaderLease       string
	gatewayAPIEnabled bool
}

// EnableGatewayAPI enables automatic translation of standard Kubernetes Gateway API
// (gateway.networking.k8s.io/v1 Gateway + HTTPRoute) resources into AIGW config.
func (c *Controller) EnableGatewayAPI() {
	c.gatewayAPIEnabled = true
}

// EnableLeaderElection guards CRD reconciliation behind a Kubernetes Lease lock
// so multi-replica control-plane deployments do not contend on store/status writes.
func (c *Controller) EnableLeaderElection(holderID, leaseName string) {
	c.leaderElect = true
	c.leaderHolderID = holderID
	if leaseName == "" {
		leaseName = "aigw-control-plane-leader"
	}
	c.leaderLease = leaseName
}

// NewInClusterController builds an event-driven informer Controller using
// standard Kubernetes in-cluster ServiceAccount credentials.
func NewInClusterController(rec *Reconciler, namespace, gatewaySelector string) (*Controller, error) {
	restCfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("crd: in-cluster config: %w", err)
	}
	kubeClient, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return nil, fmt.Errorf("crd: kubernetes client: %w", err)
	}
	dynClient, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return nil, fmt.Errorf("crd: dynamic client: %w", err)
	}
	ctrl := NewInformerController(kubeClient, dynClient, namespace, gatewaySelector, rec)
	ctrl.EnableGatewayAPI()
	return ctrl, nil
}

// NewInformerController builds an event-driven Controller backed by client-go
// SharedInformerFactory and DynamicSharedInformerFactory.
func NewInformerController(
	kubeClient kubernetes.Interface,
	dynClient dynamic.Interface,
	namespace, gatewaySelector string,
	rec *Reconciler,
) *Controller {
	return &Controller{
		cfg: KubeClientConfig{
			Namespace:            namespace,
			GatewayLabelSelector: gatewaySelector,
		},
		kubeClient: kubeClient,
		dynClient:  dynClient,
		rec:        rec,
		pods:       NewGatewayPodStore(),
		syncCh:     make(chan struct{}, 1),
	}
}

// NewController builds a legacy HTTP CRD Controller (testable with httptest).
func NewController(cfg KubeClientConfig, client *http.Client, rec *Reconciler) *Controller {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Controller{
		cfg:        cfg,
		httpClient: client,
		rec:        rec,
		pods:       NewGatewayPodStore(),
		syncCh:     make(chan struct{}, 1),
	}
}

// GatewayPods returns the live K8s-discovered gateway Pod store.
func (c *Controller) GatewayPods() *GatewayPodStore {
	return c.pods
}

// Run starts event-driven SharedInformerFactory watches (when client-go clients
// are configured) or falls back to periodic SyncOnce for legacy HTTP mode.
// When EnableLeaderElection is configured, waits to acquire the K8s Lease lock
// before starting CRD reconciliation.
func (c *Controller) Run(ctx context.Context, resyncPeriod time.Duration) {
	if c.kubeClient != nil && c.dynClient != nil {
		if c.leaderElect {
			ns := c.cfg.Namespace
			if ns == "" {
				ns = "aigw-system"
			}
			holder := c.leaderHolderID
			if holder == "" {
				holder = "aigw-cp"
			}
			lock := &resourcelock.LeaseLock{
				LeaseMeta: metav1.ObjectMeta{Name: c.leaderLease, Namespace: ns},
				Client:    c.kubeClient.CoordinationV1(),
				LockConfig: resourcelock.ResourceLockConfig{
					Identity: holder,
				},
			}
			leaderelection.RunOrDie(ctx, leaderelection.LeaderElectionConfig{
				Lock:            lock,
				ReleaseOnCancel: true,
				LeaseDuration:   15 * time.Second,
				RenewDeadline:   10 * time.Second,
				RetryPeriod:     2 * time.Second,
				Callbacks: leaderelection.LeaderCallbacks{
					OnStartedLeading: func(lctx context.Context) {
						log.Printf("crd: acquired leader lease %s/%s as %s", ns, c.leaderLease, holder)
						c.runInformers(lctx, resyncPeriod)
					},
					OnStoppedLeading: func() {
						log.Printf("crd: lost leader lease %s/%s", ns, c.leaderLease)
					},
				},
			})
			return
		}
		c.runInformers(ctx, resyncPeriod)
		return
	}
	if resyncPeriod <= 0 {
		resyncPeriod = 5 * time.Second
	}
	_ = c.SyncOnce(ctx)
	ticker := time.NewTicker(resyncPeriod)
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

func (c *Controller) triggerSync() {
	select {
	case c.syncCh <- struct{}{}:
	default:
	}
}

func (c *Controller) runInformers(ctx context.Context, resyncPeriod time.Duration) {
	if resyncPeriod <= 0 {
		resyncPeriod = 30 * time.Second
	}
	nsOpt := informers.WithNamespace(c.cfg.Namespace)
	kubeFactory := informers.NewSharedInformerFactoryWithOptions(c.kubeClient, resyncPeriod, nsOpt)

	selector := c.cfg.GatewayLabelSelector
	if selector == "" {
		selector = "app.kubernetes.io/component=gateway"
	}
	podFactory := informers.NewSharedInformerFactoryWithOptions(
		c.kubeClient,
		resyncPeriod,
		nsOpt,
		informers.WithTweakListOptions(func(opts *metav1.ListOptions) {
			opts.LabelSelector = selector
		}),
	)
	dynFactory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(c.dynClient, resyncPeriod, c.cfg.Namespace, nil)

	secretInf := kubeFactory.Core().V1().Secrets()
	esInf := kubeFactory.Discovery().V1().EndpointSlices()
	podInf := podFactory.Core().V1().Pods()
	var ingLister interface {
		List(selector labels.Selector) ([]*networkingv1.Ingress, error)
	}
	var ingHasSynced cache.InformerSynced
	if c.gatewayAPIEnabled {
		ingInf := kubeFactory.Networking().V1().Ingresses()
		_, _ = ingInf.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(any) { c.triggerSync() },
			UpdateFunc: func(any, any) { c.triggerSync() },
			DeleteFunc: func(any) { c.triggerSync() },
		})
		ingLister = ingInf.Lister()
		ingHasSynced = ingInf.Informer().HasSynced
	}

	sbInf := dynFactory.ForResource(gvrSecretBinding)
	clInf := dynFactory.ForResource(gvrCluster)
	poolInf := dynFactory.ForResource(gvrProviderPool)
	fbInf := dynFactory.ForResource(gvrFallbackPolicy)
	rlInf := dynFactory.ForResource(gvrRateLimit)
	qInf := dynFactory.ForResource(gvrQuotaPolicy)
	rtInf := dynFactory.ForResource(gvrRoute)
	ngInf := dynFactory.ForResource(gvrNodeGrant)

	podHandler := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { c.refreshGatewayPodsFromLister(podInf.Lister()) },
		UpdateFunc: func(any, any) { c.refreshGatewayPodsFromLister(podInf.Lister()) },
		DeleteFunc: func(any) { c.refreshGatewayPodsFromLister(podInf.Lister()) },
	}
	_, _ = podInf.Informer().AddEventHandler(podHandler)

	syncHandler := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { c.triggerSync() },
		UpdateFunc: func(any, any) { c.triggerSync() },
		DeleteFunc: func(any) { c.triggerSync() },
	}
	_, _ = secretInf.Informer().AddEventHandler(syncHandler)
	_, _ = esInf.Informer().AddEventHandler(syncHandler)

	registerCRD := func(inf cache.SharedIndexInformer, onDelete func(obj any)) {
		_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: func(any) { c.triggerSync() },
			UpdateFunc: func(oldObj, newObj any) {
				oldU, ok1 := oldObj.(*unstructured.Unstructured)
				newU, ok2 := newObj.(*unstructured.Unstructured)
				if ok1 && ok2 && oldU.GetGeneration() > 0 && oldU.GetGeneration() == newU.GetGeneration() &&
					oldU.GetDeletionTimestamp().Equal(newU.GetDeletionTimestamp()) {
					return
				}
				c.triggerSync()
			},
			DeleteFunc: func(obj any) {
				if onDelete != nil {
					onDelete(obj)
				}
				c.triggerSync()
			},
		})
	}

	nowTS := func() string { return time.Now().UTC().Format(time.RFC3339) }
	registerCRD(sbInf.Informer(), func(obj any) {
		var cr AiSecretBinding
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileSecretBinding(ctx, cr, K8sSecret{})
		}
	})
	registerCRD(clInf.Informer(), func(obj any) {
		var cr AiCluster
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileCluster(ctx, cr, nil)
		}
	})
	registerCRD(poolInf.Informer(), func(obj any) {
		var cr AiProviderPool
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileProviderPool(ctx, cr)
		}
	})
	registerCRD(fbInf.Informer(), func(obj any) {
		var cr AiFallbackPolicy
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileFallbackPolicy(ctx, cr)
		}
	})
	registerCRD(rlInf.Informer(), func(obj any) {
		var cr AiRateLimitPolicy
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileRateLimitPolicy(ctx, cr)
		}
	})
	registerCRD(qInf.Informer(), func(obj any) {
		var cr AiQuotaPolicy
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileQuotaPolicy(ctx, cr)
		}
	})
	registerCRD(rtInf.Informer(), func(obj any) {
		var cr AiRoute
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileRoute(ctx, cr)
		}
	})
	registerCRD(ngInf.Informer(), func(obj any) {
		var cr AiNodeGrant
		if decodeUnstructured(obj, &cr) {
			cr.Metadata.DeletionTimestamp = nowTS()
			_, _ = c.rec.ReconcileNodeGrant(ctx, cr)
		}
	})

	kubeFactory.Start(ctx.Done())
	podFactory.Start(ctx.Done())
	dynFactory.Start(ctx.Done())

	synced := []cache.InformerSynced{
		secretInf.Informer().HasSynced,
		esInf.Informer().HasSynced,
		podInf.Informer().HasSynced,
		sbInf.Informer().HasSynced,
		clInf.Informer().HasSynced,
		poolInf.Informer().HasSynced,
		fbInf.Informer().HasSynced,
		rlInf.Informer().HasSynced,
		qInf.Informer().HasSynced,
		rtInf.Informer().HasSynced,
		ngInf.Informer().HasSynced,
	}
	if ingHasSynced != nil {
		synced = append(synced, ingHasSynced)
	}
	if !cache.WaitForCacheSync(ctx.Done(), synced...) {
		return
	}

	c.refreshGatewayPodsFromLister(podInf.Lister())
	syncCaches := func() {
		c.syncFromInformerCaches(ctx, secretInf.Lister(), esInf.Lister(), sbInf.Lister(), clInf.Lister(), poolInf.Lister(), fbInf.Lister(), rlInf.Lister(), qInf.Lister(), rtInf.Lister(), ngInf.Lister())
		c.syncGatewayAPIResources(ctx)
		if ingLister != nil {
			c.syncIngressResources(ctx, ingLister)
		}
	}
	syncCaches()

	// Coalesce bursty informer events with a 100ms debounce window.
	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			return
		case <-c.syncCh:
			if debounceTimer == nil {
				debounceTimer = time.NewTimer(100 * time.Millisecond)
				debounceCh = debounceTimer.C
			} else {
				if !debounceTimer.Stop() {
					select {
					case <-debounceTimer.C:
					default:
					}
				}
				debounceTimer.Reset(100 * time.Millisecond)
			}
		case <-debounceCh:
			debounceTimer = nil
			debounceCh = nil
			syncCaches()
		}
	}
}

// syncGatewayAPIResources optionally translates standard Kubernetes Gateway API
// (gateway.networking.k8s.io/v1 Gateway + HTTPRoute) resources into AIGW clusters
// and routes via gatewayir.Translator when Gateway API CRDs are installed.
func (c *Controller) syncGatewayAPIResources(ctx context.Context) {
	if !c.gatewayAPIEnabled || c.dynClient == nil || c.rec == nil || c.rec.store == nil {
		return
	}
	gwList, err := c.dynClient.Resource(gvrK8sGateway).Namespace(c.cfg.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return // Gateway API CRDs not installed or RBAC omitted; skip silently.
	}
	hrList, err := c.dynClient.Resource(gvrK8sHTTPRoute).Namespace(c.cfg.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return
	}
	if len(gwList.Items) == 0 && len(hrList.Items) == 0 {
		return
	}
	var gws []gatewayir.GatewaySpec
	for _, item := range gwList.Items {
		gw := decodeK8sGateway(&item)
		gws = append(gws, gw)
	}
	var hrs []gatewayir.HTTPRouteSpec
	for _, item := range hrList.Items {
		hr := decodeK8sHTTPRoute(&item)
		hrs = append(hrs, hr)
	}
	tr := &gatewayir.Translator{DefaultRouteConfigName: "gateway_api_routes"}
	ir, err := tr.TranslateGatewayAPI(gws, hrs)
	if err != nil {
		log.Printf("crd: gateway api translate error: %v", err)
		return
	}
	if err := tr.ApplyToStore(ctx, c.rec.store, crdActor, ir); err != nil {
		log.Printf("crd: gateway api apply error: %v", err)
	}
}

// syncIngressResources translates standard Kubernetes networking.k8s.io/v1
// Ingress objects into AIGW clusters and routes via gatewayir.Translator.
func (c *Controller) syncIngressResources(ctx context.Context, lister interface {
	List(selector labels.Selector) ([]*networkingv1.Ingress, error)
}) {
	if !c.gatewayAPIEnabled || lister == nil || c.rec == nil || c.rec.store == nil {
		return
	}
	ings, err := lister.List(labels.Everything())
	if err != nil || len(ings) == 0 {
		return
	}
	tr := &gatewayir.Translator{DefaultRouteConfigName: "k8s_ingress_routes"}
	ir, err := tr.TranslateIngress(ings)
	if err != nil {
		log.Printf("crd: ingress translate error: %v", err)
		return
	}
	if err := tr.ApplyToStore(ctx, c.rec.store, crdActor, ir); err != nil {
		log.Printf("crd: ingress apply error: %v", err)
	}
}

func decodeK8sGateway(item *unstructured.Unstructured) gatewayir.GatewaySpec {
	gw := gatewayir.GatewaySpec{
		Name:      item.GetName(),
		Namespace: item.GetNamespace(),
	}
	specRaw, ok := item.Object["spec"]
	if !ok {
		return gw
	}
	b, err := json.Marshal(specRaw)
	if err != nil {
		return gw
	}
	var k8sSpec struct {
		Listeners []struct {
			Name     string `json:"name"`
			Protocol string `json:"protocol"`
			Port     uint32 `json:"port"`
			Hostname string `json:"hostname"`
			TLS      *struct {
				CertificateRefs []struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"certificateRefs"`
			} `json:"tls"`
		} `json:"listeners"`
	}
	if err := json.Unmarshal(b, &k8sSpec); err != nil {
		return gw
	}
	for _, l := range k8sSpec.Listeners {
		var tlsSecrets []string
		if l.TLS != nil {
			for _, ref := range l.TLS.CertificateRefs {
				if ref.Name == "" {
					continue
				}
				secNS := ref.Namespace
				if secNS == "" {
					secNS = gw.Namespace
				}
				if secNS != "" {
					tlsSecrets = append(tlsSecrets, secNS+"/"+ref.Name)
				} else {
					tlsSecrets = append(tlsSecrets, ref.Name)
				}
			}
		}
		gw.Listeners = append(gw.Listeners, gatewayir.GatewayListener{
			Name:       l.Name,
			Protocol:   l.Protocol,
			Port:       l.Port,
			Hostname:   l.Hostname,
			TLSSecrets: tlsSecrets,
		})
	}
	return gw
}

func decodeK8sHTTPRoute(item *unstructured.Unstructured) gatewayir.HTTPRouteSpec {
	hr := gatewayir.HTTPRouteSpec{
		Name:      item.GetName(),
		Namespace: item.GetNamespace(),
	}
	specRaw, ok := item.Object["spec"]
	if !ok {
		return hr
	}
	b, err := json.Marshal(specRaw)
	if err != nil {
		return hr
	}
	var k8sSpec struct {
		ParentRefs []struct {
			Name string `json:"name"`
		} `json:"parentRefs"`
		Hostnames []string `json:"hostnames"`
		Rules     []struct {
			Matches []struct {
				Path *struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"path"`
			} `json:"matches"`
			Filters []struct {
				Type       string `json:"type"`
				URLRewrite *struct {
					Hostname string `json:"hostname"`
					Path     *struct {
						ReplacePrefixMatch string `json:"replacePrefixMatch"`
					} `json:"path"`
				} `json:"urlRewrite"`
			} `json:"filters"`
			BackendRefs []struct {
				Name   string `json:"name"`
				Port   uint32 `json:"port"`
				Weight uint32 `json:"weight"`
			} `json:"backendRefs"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(b, &k8sSpec); err != nil {
		return hr
	}
	for _, pr := range k8sSpec.ParentRefs {
		if pr.Name != "" {
			hr.ParentNames = append(hr.ParentNames, pr.Name)
		}
	}
	hr.Hostnames = k8sSpec.Hostnames
	for _, r := range k8sSpec.Rules {
		rule := gatewayir.HTTPRouteRule{}
		for _, m := range r.Matches {
			if m.Path != nil {
				rule.Matches = append(rule.Matches, gatewayir.HTTPRouteMatch{
					Path: &gatewayir.HTTPRoutePathMatch{
						Type:  m.Path.Type,
						Value: m.Path.Value,
					},
				})
			}
		}
		for _, f := range r.Filters {
			if f.URLRewrite != nil {
				flt := gatewayir.HTTPRouteFilter{
					Type:            "URLRewrite",
					HostnameRewrite: f.URLRewrite.Hostname,
				}
				if f.URLRewrite.Path != nil {
					flt.ReplacePrefixMatch = f.URLRewrite.Path.ReplacePrefixMatch
				}
				rule.Filters = append(rule.Filters, flt)
			}
		}
		for _, br := range r.BackendRefs {
			rule.BackendRefs = append(rule.BackendRefs, gatewayir.HTTPRouteBackendRef{
				Name:   br.Name,
				Port:   br.Port,
				Weight: br.Weight,
			})
		}
		hr.Rules = append(hr.Rules, rule)
	}
	return hr
}

func (c *Controller) refreshGatewayPodsFromLister(lister interface {
	List(labels.Selector) ([]*corev1.Pod, error)
}) {
	if c.pods == nil {
		return
	}
	pods, err := lister.List(labels.Everything())
	if err != nil {
		return
	}
	now := time.Now().UTC()
	out := make([]GatewayPod, 0, len(pods))
	for _, p := range pods {
		ready := false
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
				ready = true
				break
			}
		}
		out = append(out, GatewayPod{
			Name:       p.Name,
			Namespace:  p.Namespace,
			PodIP:      p.Status.PodIP,
			NodeName:   p.Spec.NodeName,
			Phase:      string(p.Status.Phase),
			Ready:      ready,
			Labels:     p.Labels,
			ObservedAt: now,
		})
	}
	c.pods.Replace(out)
}

func (c *Controller) syncFromInformerCaches(
	ctx context.Context,
	secretLister interface {
		List(labels.Selector) ([]*corev1.Secret, error)
	},
	esLister interface {
		List(labels.Selector) ([]*discoveryv1.EndpointSlice, error)
	},
	sbLister, clLister, poolLister, fbLister, rlLister, qLister, rtLister, ngLister cache.GenericLister,
) {
	// Build lookup maps from informer caches (no APIServer calls).
	secretsByKey := make(map[string]K8sSecret)
	if secs, err := secretLister.List(labels.Everything()); err == nil {
		for _, s := range secs {
			data := make(map[string]string, len(s.Data))
			for k, v := range s.Data {
				data[k] = base64.StdEncoding.EncodeToString(v)
			}
			secretsByKey[s.Namespace+"/"+s.Name] = K8sSecret{
				Metadata: ObjectMeta{Name: s.Name, Namespace: s.Namespace},
				Data:     data,
			}
		}
	}

	esByService := make(map[string][]EndpointSlice)
	if ess, err := esLister.List(labels.Everything()); err == nil {
		for _, item := range ess {
			svcName := item.Labels["kubernetes.io/service-name"]
			if svcName == "" {
				continue
			}
			var epSlice EndpointSlice
			for _, ep := range item.Endpoints {
				ready := ep.Conditions.Ready
				epSlice.Endpoints = append(epSlice.Endpoints, struct {
					Addresses  []string `json:"addresses"`
					Conditions struct {
						Ready *bool `json:"ready"`
					} `json:"conditions"`
				}{
					Addresses: ep.Addresses,
					Conditions: struct {
						Ready *bool `json:"ready"`
					}{Ready: ready},
				})
			}
			for _, p := range item.Ports {
				var portPtr *uint32
				if p.Port != nil {
					v := uint32(*p.Port)
					portPtr = &v
				}
				epSlice.Ports = append(epSlice.Ports, struct {
					Port *uint32 `json:"port"`
				}{Port: portPtr})
			}
			key := item.Namespace + "/" + svcName
			esByService[key] = append(esByService[key], epSlice)
		}
	}

	// 1. AiSecretBindings
	for _, u := range listUnstructured(sbLister) {
		var cr AiSecretBinding
		if !decodeUnstructured(u, &cr) {
			continue
		}
		k8sSec, ok := secretsByKey[cr.Metadata.Namespace+"/"+cr.Spec.K8sSecretRef]
		var st CRStatus
		if !ok && cr.Metadata.DeletionTimestamp == "" {
			st = failStatus(cr.Metadata.Generation, "SecretFetchError", fmt.Sprintf("k8s secret %q not found", cr.Spec.K8sSecretRef))
		} else {
			st, _ = c.rec.ReconcileSecretBinding(ctx, cr, k8sSec)
		}
		c.updateDynamicStatus(ctx, gvrSecretBinding, u, cr.Status, st)
	}

	// 2. AiClusters
	for _, u := range listUnstructured(clLister) {
		var cr AiCluster
		if !decodeUnstructured(u, &cr) {
			continue
		}
		var slices []EndpointSlice
		if cr.Spec.ServiceRef != nil {
			slices = esByService[cr.Metadata.Namespace+"/"+cr.Spec.ServiceRef.Name]
		}
		st, _ := c.rec.ReconcileCluster(ctx, cr, slices)
		c.updateDynamicStatus(ctx, gvrCluster, u, cr.Status, st)
	}

	// 3. AiProviderPools
	for _, u := range listUnstructured(poolLister) {
		var cr AiProviderPool
		if !decodeUnstructured(u, &cr) {
			continue
		}
		st, _ := c.rec.ReconcileProviderPool(ctx, cr)
		c.updateDynamicStatus(ctx, gvrProviderPool, u, cr.Status, st)
	}

	// 4. AiFallbackPolicies
	for _, u := range listUnstructured(fbLister) {
		var cr AiFallbackPolicy
		if !decodeUnstructured(u, &cr) {
			continue
		}
		st, _ := c.rec.ReconcileFallbackPolicy(ctx, cr)
		c.updateDynamicStatus(ctx, gvrFallbackPolicy, u, cr.Status, st)
	}

	// 5. AiRateLimitPolicies
	for _, u := range listUnstructured(rlLister) {
		var cr AiRateLimitPolicy
		if !decodeUnstructured(u, &cr) {
			continue
		}
		st, _ := c.rec.ReconcileRateLimitPolicy(ctx, cr)
		c.updateDynamicStatus(ctx, gvrRateLimit, u, cr.Status, st)
	}

	// 6. AiQuotaPolicies
	for _, u := range listUnstructured(qLister) {
		var cr AiQuotaPolicy
		if !decodeUnstructured(u, &cr) {
			continue
		}
		st, _ := c.rec.ReconcileQuotaPolicy(ctx, cr)
		c.updateDynamicStatus(ctx, gvrQuotaPolicy, u, cr.Status, st)
	}

	// 7. AiRoutes
	for _, u := range listUnstructured(rtLister) {
		var cr AiRoute
		if !decodeUnstructured(u, &cr) {
			continue
		}
		st, _ := c.rec.ReconcileRoute(ctx, cr)
		c.updateDynamicStatus(ctx, gvrRoute, u, cr.Status, st)
	}

	// 8. AiNodeGrants
	for _, u := range listUnstructured(ngLister) {
		var cr AiNodeGrant
		if !decodeUnstructured(u, &cr) {
			continue
		}
		st, _ := c.rec.ReconcileNodeGrant(ctx, cr)
		c.updateDynamicStatus(ctx, gvrNodeGrant, u, cr.Status, st)
	}
}

func (c *Controller) updateDynamicStatus(ctx context.Context, gvr schema.GroupVersionResource, obj *unstructured.Unstructured, prev, next CRStatus) {
	if c.dynClient == nil || statusEqual(prev, next) {
		return
	}
	copyObj := obj.DeepCopy()
	b, err := json.Marshal(next)
	if err != nil {
		return
	}
	var statusMap map[string]any
	if err := json.Unmarshal(b, &statusMap); err != nil {
		return
	}
	copyObj.Object["status"] = statusMap
	if _, err := c.dynClient.Resource(gvr).Namespace(obj.GetNamespace()).UpdateStatus(ctx, copyObj, metav1.UpdateOptions{}); err != nil {
		log.Printf("crd: update status %s/%s: %v", obj.GetNamespace(), obj.GetName(), err)
	}
}

func statusEqual(a, b CRStatus) bool {
	return a.ObservedGeneration == b.ObservedGeneration &&
		reflect.DeepEqual(a.Conditions, b.Conditions)
}

func listUnstructured(lister cache.GenericLister) []*unstructured.Unstructured {
	objs, err := lister.List(labels.Everything())
	if err != nil {
		return nil
	}
	out := make([]*unstructured.Unstructured, 0, len(objs))
	for _, obj := range objs {
		if u, ok := obj.(*unstructured.Unstructured); ok {
			out = append(out, u)
		}
	}
	return out
}

func decodeUnstructured(obj any, dst any) bool {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return false
	}
	raw, err := json.Marshal(u.Object)
	if err != nil {
		return false
	}
	return json.Unmarshal(raw, dst) == nil
}

// SyncOnce performs a single HTTP reconciliation pass for all 8 CRDs and gateway Pods.
func (c *Controller) SyncOnce(ctx context.Context) error {
	nsPath := ""
	if c.cfg.Namespace != "" {
		nsPath = "/namespaces/" + c.cfg.Namespace
	}

	// 1. AiSecretBindings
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

	// 2. AiClusters (with optional EndpointSlice resolution)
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

	// 3..8 Remaining 6 CRDs (best-effort HTTP GET if served)
	c.syncHTTPCRD(ctx, nsPath, "aiproviderpools", func(raw json.RawMessage) (string, string, CRStatus) {
		var cr AiProviderPool
		_ = json.Unmarshal(raw, &cr)
		st, _ := c.rec.ReconcileProviderPool(ctx, cr)
		return cr.Metadata.Namespace, cr.Metadata.Name, st
	})
	c.syncHTTPCRD(ctx, nsPath, "aifallbackpolicies", func(raw json.RawMessage) (string, string, CRStatus) {
		var cr AiFallbackPolicy
		_ = json.Unmarshal(raw, &cr)
		st, _ := c.rec.ReconcileFallbackPolicy(ctx, cr)
		return cr.Metadata.Namespace, cr.Metadata.Name, st
	})
	c.syncHTTPCRD(ctx, nsPath, "airatelimitpolicies", func(raw json.RawMessage) (string, string, CRStatus) {
		var cr AiRateLimitPolicy
		_ = json.Unmarshal(raw, &cr)
		st, _ := c.rec.ReconcileRateLimitPolicy(ctx, cr)
		return cr.Metadata.Namespace, cr.Metadata.Name, st
	})
	c.syncHTTPCRD(ctx, nsPath, "aiquotapolicies", func(raw json.RawMessage) (string, string, CRStatus) {
		var cr AiQuotaPolicy
		_ = json.Unmarshal(raw, &cr)
		st, _ := c.rec.ReconcileQuotaPolicy(ctx, cr)
		return cr.Metadata.Namespace, cr.Metadata.Name, st
	})
	c.syncHTTPCRD(ctx, nsPath, "airoutes", func(raw json.RawMessage) (string, string, CRStatus) {
		var cr AiRoute
		_ = json.Unmarshal(raw, &cr)
		st, _ := c.rec.ReconcileRoute(ctx, cr)
		return cr.Metadata.Namespace, cr.Metadata.Name, st
	})
	c.syncHTTPCRD(ctx, nsPath, "ainodegrants", func(raw json.RawMessage) (string, string, CRStatus) {
		var cr AiNodeGrant
		_ = json.Unmarshal(raw, &cr)
		st, _ := c.rec.ReconcileNodeGrant(ctx, cr)
		return cr.Metadata.Namespace, cr.Metadata.Name, st
	})

	// 9. Watch data-plane gateway Pods
	c.syncGatewayPods(ctx, nsPath)
	return nil
}

func (c *Controller) syncHTTPCRD(ctx context.Context, nsPath, plural string, reconcileItem func(json.RawMessage) (ns, name string, st CRStatus)) {
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := c.getJSON(ctx, "/apis/aigw.govoy.io/v1alpha1"+nsPath+"/"+plural, &list); err != nil {
		return
	}
	for _, raw := range list.Items {
		ns, name, st := reconcileItem(raw)
		if name != "" {
			_ = c.putStatus(ctx, fmt.Sprintf("/apis/aigw.govoy.io/v1alpha1/namespaces/%s/%s/%s/status", ns, plural, name), st)
		}
	}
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
