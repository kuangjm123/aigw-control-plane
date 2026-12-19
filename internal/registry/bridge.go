// Package registry implements Higress McpBridge-style multi-registry service
// discovery (Nacos 2.x, Consul, ZooKeeper, DNS) synchronized into control-plane
// EDS Clusters.
package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
)

// RegistryType enumerates supported external service registries.
type RegistryType string

const (
	TypeNacos2    RegistryType = "nacos2"
	TypeConsul    RegistryType = "consul"
	TypeZooKeeper RegistryType = "zookeeper"
	TypeDNS       RegistryType = "dns"
)

// RegistrySource defines one external registry endpoint in RegistryBridge.
type RegistrySource struct {
	Name         string       `json:"name" yaml:"name"`
	Type         RegistryType `json:"type" yaml:"type"`
	Domain       string       `json:"domain" yaml:"domain"`
	Port         uint32       `json:"port" yaml:"port"`
	Namespace    string       `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Group        string       `json:"group,omitempty" yaml:"group,omitempty"`
	ServiceNames []string     `json:"service_names,omitempty" yaml:"service_names,omitempty"`
	ClusterName  string       `json:"cluster_name,omitempty" yaml:"cluster_name,omitempty"`
	PollInterval string       `json:"poll_interval,omitempty" yaml:"poll_interval,omitempty"`
}

// RegistryBridgeSpec mirrors the aigw.govoy.io/v1alpha1 RegistryBridge CRD spec.
type RegistryBridgeSpec struct {
	Registries []RegistrySource `json:"registries" yaml:"registries"`
}

// Watcher observes one RegistrySource and emits updated EDS endpoints.
type Watcher interface {
	WatchOnce(ctx context.Context, src RegistrySource) ([]domain.Endpoint, error)
}

// WatcherFactory builds a Watcher for a RegistryType.
type WatcherFactory func() Watcher

// BridgeManager manages pluggable registry watchers and syncs discovered
// endpoints into store.ConfigStore Clusters (EDS).
type BridgeManager struct {
	store     store.ConfigStore
	mu        sync.RWMutex
	factories map[RegistryType]WatcherFactory
	cancels   map[string]context.CancelFunc
}

// NewBridgeManager creates a BridgeManager with built-in Nacos2, Consul,
// ZooKeeper, and DNS watchers.
func NewBridgeManager(st store.ConfigStore, httpClient *http.Client) *BridgeManager {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	m := &BridgeManager{
		store:     st,
		factories: make(map[RegistryType]WatcherFactory),
		cancels:   make(map[string]context.CancelFunc),
	}
	m.RegisterWatcher(TypeDNS, func() Watcher { return &DNSWatcher{} })
	m.RegisterWatcher(TypeNacos2, func() Watcher { return &NacosWatcher{client: httpClient} })
	m.RegisterWatcher(TypeConsul, func() Watcher { return &ConsulWatcher{client: httpClient} })
	m.RegisterWatcher(TypeZooKeeper, func() Watcher { return &ZooKeeperWatcher{client: httpClient} })
	return m
}

// RegisterWatcher registers or overrides a WatcherFactory for a registry type.
func (m *BridgeManager) RegisterWatcher(typ RegistryType, fn WatcherFactory) {
	m.mu.Lock()
	m.factories[typ] = fn
	m.mu.Unlock()
}

// SyncOnce runs a single discovery pass across all registries in spec and
// upserts their EDS Clusters into store.ConfigStore.
func (m *BridgeManager) SyncOnce(ctx context.Context, spec RegistryBridgeSpec) error {
	for _, src := range spec.Registries {
		m.mu.RLock()
		factory, ok := m.factories[src.Type]
		m.mu.RUnlock()
		if !ok {
			return fmt.Errorf("registry: unsupported type %q", src.Type)
		}
		eps, err := factory().WatchOnce(ctx, src)
		if err != nil {
			return fmt.Errorf("registry %q (%s): %w", src.Name, src.Type, err)
		}
		clName := src.ClusterName
		if clName == "" {
			clName = "reg-" + src.Name
		}
		cl := domain.Cluster{
			Name:             clName,
			DiscoveryType:    "EDS",
			EDSServiceName:   clName,
			LBPolicy:         "ROUND_ROBIN",
			ConnectTimeoutMs: 3000,
			MaxConnections:   1024,
			Endpoints:        eps,
			Source:           "REGISTRY_BRIDGE",
			SourceRef:        string(src.Type) + "/" + src.Name,
		}
		if _, err := m.store.UpsertCluster(ctx, cl, "registry-bridge"); err != nil {
			return err
		}
	}
	return nil
}

// StartBridge starts background watch loops for all registries in a named bridge.
func (m *BridgeManager) StartBridge(ctx context.Context, bridgeName string, spec RegistryBridgeSpec) {
	m.StopBridge(bridgeName)
	bCtx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.cancels[bridgeName] = cancel
	m.mu.Unlock()

	for _, src := range spec.Registries {
		interval := 10 * time.Second
		if d, err := time.ParseDuration(src.PollInterval); err == nil && d > 0 {
			interval = d
		}
		s := src
		go func() {
			_ = m.SyncOnce(bCtx, RegistryBridgeSpec{Registries: []RegistrySource{s}})
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-bCtx.Done():
					return
				case <-ticker.C:
					_ = m.SyncOnce(bCtx, RegistryBridgeSpec{Registries: []RegistrySource{s}})
				}
			}
		}()
	}
}

// StopBridge cancels all background watchers for bridgeName.
func (m *BridgeManager) StopBridge(bridgeName string) {
	m.mu.Lock()
	cancel := m.cancels[bridgeName]
	delete(m.cancels, bridgeName)
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// DNSWatcher resolves A/AAAA records via net.Resolver.
type DNSWatcher struct{}

func (w *DNSWatcher) WatchOnce(ctx context.Context, src RegistrySource) ([]domain.Endpoint, error) {
	host := strings.TrimSpace(src.Domain)
	if host == "" {
		return nil, fmt.Errorf("dns domain is required")
	}
	port := src.Port
	if port == 0 {
		port = 80
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]domain.Endpoint, 0, len(ips))
	for _, ip := range ips {
		out = append(out, domain.Endpoint{Address: ip, Port: port, Weight: 1, Enabled: true})
	}
	return out, nil
}

// NacosWatcher queries Nacos 2.x naming HTTP API (/nacos/v2/ns/instance/list).
type NacosWatcher struct {
	client *http.Client
}

func (w *NacosWatcher) WatchOnce(ctx context.Context, src RegistrySource) ([]domain.Endpoint, error) {
	base := strings.TrimRight(src.Domain, "/")
	if !strings.HasPrefix(base, "http") {
		base = "http://" + base
	}
	var out []domain.Endpoint
	for _, svc := range src.ServiceNames {
		q := url.Values{}
		q.Set("serviceName", svc)
		if src.Namespace != "" {
			q.Set("namespaceId", src.Namespace)
		}
		if src.Group != "" {
			q.Set("groupName", src.Group)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/nacos/v2/ns/instance/list?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := w.client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("nacos service %q returned HTTP %d", svc, resp.StatusCode)
		}
		var payload struct {
			Data struct {
				Hosts []struct {
					IP      string  `json:"ip"`
					Port    uint32  `json:"port"`
					Weight  float64 `json:"weight"`
					Healthy bool    `json:"healthy"`
					Enabled bool    `json:"enabled"`
				} `json:"hosts"`
			} `json:"data"`
		}
		err = json.NewDecoder(resp.Body).Decode(&payload)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		for _, h := range payload.Data.Hosts {
			if !h.Healthy || !h.Enabled {
				continue
			}
			weight := uint32(h.Weight)
			if weight == 0 {
				weight = 1
			}
			out = append(out, domain.Endpoint{Address: h.IP, Port: h.Port, Weight: weight, Enabled: true})
		}
	}
	return out, nil
}

// ConsulWatcher queries Consul /v1/health/service/<svc>?passing=true.
type ConsulWatcher struct {
	client *http.Client
}

func (w *ConsulWatcher) WatchOnce(ctx context.Context, src RegistrySource) ([]domain.Endpoint, error) {
	base := strings.TrimRight(src.Domain, "/")
	if !strings.HasPrefix(base, "http") {
		base = "http://" + base
	}
	var out []domain.Endpoint
	for _, svc := range src.ServiceNames {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/health/service/"+url.PathEscape(svc)+"?passing=true", nil)
		if err != nil {
			return nil, err
		}
		resp, err := w.client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("consul service %q returned HTTP %d", svc, resp.StatusCode)
		}
		var entries []struct {
			Node struct {
				Address string `json:"Address"`
			} `json:"Node"`
			Service struct {
				Address string `json:"Address"`
				Port    uint32 `json:"Port"`
			} `json:"Service"`
		}
		err = json.NewDecoder(resp.Body).Decode(&entries)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			addr := e.Service.Address
			if addr == "" {
				addr = e.Node.Address
			}
			if addr == "" || e.Service.Port == 0 {
				continue
			}
			out = append(out, domain.Endpoint{Address: addr, Port: e.Service.Port, Weight: 1, Enabled: true})
		}
	}
	return out, nil
}

// ZooKeeperWatcher queries a ZooKeeper HTTP/REST service-discovery bridge.
type ZooKeeperWatcher struct {
	client *http.Client
}

func (w *ZooKeeperWatcher) WatchOnce(ctx context.Context, src RegistrySource) ([]domain.Endpoint, error) {
	base := strings.TrimRight(src.Domain, "/")
	if !strings.HasPrefix(base, "http") {
		base = "http://" + base
	}
	var out []domain.Endpoint
	for _, svc := range src.ServiceNames {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/services/"+url.PathEscape(svc), nil)
		if err != nil {
			return nil, err
		}
		resp, err := w.client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("zookeeper service %q returned HTTP %d", svc, resp.StatusCode)
		}
		var payload struct {
			Instances []struct {
				Address string `json:"address"`
				Port    uint32 `json:"port"`
			} `json:"instances"`
		}
		err = json.NewDecoder(resp.Body).Decode(&payload)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		for _, inst := range payload.Instances {
			if inst.Address == "" || inst.Port == 0 {
				continue
			}
			out = append(out, domain.Endpoint{Address: inst.Address, Port: inst.Port, Weight: 1, Enabled: true})
		}
	}
	return out, nil
}
