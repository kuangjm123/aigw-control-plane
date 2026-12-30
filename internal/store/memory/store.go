// Package memory provides a thread-safe in-memory ConfigStore for local
// development and unit/integration testing without PostgreSQL.
package memory

import (
	"context"
	"crypto/subtle"
	"fmt"
	"sort"
	"sync"
	"time"

	"go-voy/pkg/routegroup"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
)

// Store is an in-memory ConfigStore with defensive copying and revision tracking.
type Store struct {
	mu          sync.RWMutex
	revision    int64
	revisions   []domain.ConfigRevision
	teams       map[string]domain.Team
	members     map[string]domain.TeamMember // key: team_id + "/" + member_id
	virtualKeys map[string]domain.VirtualKey
	secrets     map[string]domain.SecretMeta
	secretVers  map[string]map[int]domain.SecretVersion
	clusters    map[string]domain.Cluster
	pools       map[string]domain.ProviderPool
	fallbacks   map[string]domain.FallbackPolicy
	rateLimits  map[string]domain.RateLimitPolicy
	quotas      map[string]domain.QuotaPolicy
	routes      map[string]domain.RouteConfig
	listeners   map[string]domain.Listener
	routeGroups map[string]routegroup.Group
	rgHistory   map[string][]routegroup.GroupVersion
	routeTraces []routegroup.RouteTrace
	traceSeq    uint64
	nodeGrants  map[string]domain.NodeGrant
	nodeSync    map[string]domain.NodeSyncStatus
	users       map[string]domain.CPUser
	apiTokens   map[string]domain.APIToken
	auditLogs   []domain.AuditLog
	revBundles  map[int64]*domain.FullConfigBundle
	notifySubs  map[chan int64]struct{}
}

// New creates an initialized in-memory Store.
func New() *Store {
	return &Store{
		teams:       make(map[string]domain.Team),
		members:     make(map[string]domain.TeamMember),
		virtualKeys: make(map[string]domain.VirtualKey),
		secrets:     make(map[string]domain.SecretMeta),
		secretVers:  make(map[string]map[int]domain.SecretVersion),
		clusters:    make(map[string]domain.Cluster),
		pools:       make(map[string]domain.ProviderPool),
		fallbacks:   make(map[string]domain.FallbackPolicy),
		rateLimits:  make(map[string]domain.RateLimitPolicy),
		quotas:      make(map[string]domain.QuotaPolicy),
		routes:      make(map[string]domain.RouteConfig),
		listeners:   make(map[string]domain.Listener),
		routeGroups: make(map[string]routegroup.Group),
		rgHistory:   make(map[string][]routegroup.GroupVersion),
		nodeGrants:  make(map[string]domain.NodeGrant),
		nodeSync:    make(map[string]domain.NodeSyncStatus),
		users:       make(map[string]domain.CPUser),
		apiTokens:   make(map[string]domain.APIToken),
		revBundles:  make(map[int64]*domain.FullConfigBundle),
		notifySubs:  make(map[chan int64]struct{}),
	}
}

// SubscribeChanges returns a buffered channel receiving revision numbers on mutation.
func (s *Store) SubscribeChanges() (<-chan int64, func()) {
	ch := make(chan int64, 32)
	s.mu.Lock()
	s.notifySubs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.notifySubs, ch)
		close(ch)
		s.mu.Unlock()
	}
}

func (s *Store) bumpRevisionLocked(actor, source, summary string) int64 {
	s.revision++
	rev := s.revision
	if source == "" {
		source = "UI_API"
	}
	s.revisions = append(s.revisions, domain.ConfigRevision{
		Revision:  rev,
		Actor:     actor,
		Source:    source,
		Summary:   summary,
		CreatedAt: time.Now().UTC(),
	})
	s.revBundles[rev] = s.snapshotBundleLocked(rev)
	for ch := range s.notifySubs {
		select {
		case ch <- rev:
		default:
		}
	}
	return rev
}

func (s *Store) snapshotBundleLocked(rev int64) *domain.FullConfigBundle {
	b := &domain.FullConfigBundle{
		Revision:       rev,
		SecretVersions: make(map[string]domain.SecretVersion, len(s.secrets)),
	}
	for _, t := range s.teams {
		cp := t
		cp.RateLimitPolicies = append([]string(nil), t.RateLimitPolicies...)
		cp.QuotaPolicies = append([]string(nil), t.QuotaPolicies...)
		b.Teams = append(b.Teams, cp)
	}
	for _, m := range s.members {
		cp := m
		cp.RateLimitPolicies = append([]string(nil), m.RateLimitPolicies...)
		cp.QuotaPolicies = append([]string(nil), m.QuotaPolicies...)
		b.TeamMembers = append(b.TeamMembers, cp)
	}
	for _, vk := range s.virtualKeys {
		cp := vk
		cp.VerifierDigest = append([]byte(nil), vk.VerifierDigest...)
		cp.AllowedModels = append([]string(nil), vk.AllowedModels...)
		cp.AllowedRoutes = append([]string(nil), vk.AllowedRoutes...)
		cp.RateLimitPolicies = append([]string(nil), vk.RateLimitPolicies...)
		b.VirtualKeys = append(b.VirtualKeys, cp)
	}
	for name, sec := range s.secrets {
		b.Secrets = append(b.Secrets, sec)
		if vers, ok := s.secretVers[name]; ok {
			if active, ok := vers[sec.ActiveVersion]; ok {
				cp := active
				cp.Nonce = append([]byte(nil), active.Nonce...)
				cp.Ciphertext = append([]byte(nil), active.Ciphertext...)
				b.SecretVersions[name] = cp
			}
		}
	}
	for _, c := range s.clusters {
		cp := c
		cp.Endpoints = append([]domain.Endpoint(nil), c.Endpoints...)
		b.Clusters = append(b.Clusters, cp)
	}
	for _, p := range s.pools {
		cp := p
		cp.Targets = append([]domain.ProviderTarget(nil), p.Targets...)
		b.ProviderPools = append(b.ProviderPools, cp)
	}
	for _, f := range s.fallbacks {
		cp := f
		cp.Triggers = append([]string(nil), f.Triggers...)
		cp.TargetRefs = append([]string(nil), f.TargetRefs...)
		b.FallbackPolicies = append(b.FallbackPolicies, cp)
	}
	for _, r := range s.rateLimits {
		cp := r
		if r.ModelMatch != nil {
			mm := *r.ModelMatch
			mm.Models = append([]string(nil), r.ModelMatch.Models...)
			cp.ModelMatch = &mm
		}
		b.RateLimitPolicies = append(b.RateLimitPolicies, cp)
	}
	for _, q := range s.quotas {
		b.QuotaPolicies = append(b.QuotaPolicies, q)
	}
	for _, rt := range s.routes {
		b.RouteConfigs = append(b.RouteConfigs, cloneRouteConfig(rt))
	}
	for _, l := range s.listeners {
		b.Listeners = append(b.Listeners, cloneListener(l))
	}
	for _, rg := range s.routeGroups {
		b.RouteGroups = append(b.RouteGroups, rg.Clone())
	}
	for _, g := range s.nodeGrants {
		cp := g
		cp.AllowedNodeIDs = append([]string(nil), g.AllowedNodeIDs...)
		cp.AllowedTeams = append([]string(nil), g.AllowedTeams...)
		cp.AllowedClusters = append([]string(nil), g.AllowedClusters...)
		cp.RouteConfigNames = append([]string(nil), g.RouteConfigNames...)
		cp.ListenerSecrets = append([]string(nil), g.ListenerSecrets...)
		b.NodeGrants = append(b.NodeGrants, cp)
	}
	return b
}

func cloneRouteConfig(rc domain.RouteConfig) domain.RouteConfig {
	cp := rc
	if len(rc.VirtualHosts) > 0 {
		cp.VirtualHosts = make([]domain.VirtualHost, len(rc.VirtualHosts))
		for i, vh := range rc.VirtualHosts {
			vcp := vh
			vcp.Domains = append([]string(nil), vh.Domains...)
			if len(vh.Routes) > 0 {
				vcp.Routes = make([]domain.Route, len(vh.Routes))
				for j, rt := range vh.Routes {
					rcp := rt
					if rt.AI != nil {
						aiCopy := *rt.AI
						aiCopy.ModelRoutes = append([]domain.ModelRoute(nil), rt.AI.ModelRoutes...)
						aiCopy.RateLimitPolicies = append([]string(nil), rt.AI.RateLimitPolicies...)
						rcp.AI = &aiCopy
					}
					vcp.Routes[j] = rcp
				}
			}
			cp.VirtualHosts[i] = vcp
		}
	}
	return cp
}

func (s *Store) LatestRevision(context.Context) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revision, nil
}

func (s *Store) ListRevisions(_ context.Context, limit int) ([]domain.ConfigRevision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := len(s.revisions)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]domain.ConfigRevision, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, s.revisions[i])
	}
	return out, nil
}

func (s *Store) LoadFullBundle(context.Context) (*domain.FullConfigBundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshotBundleLocked(s.revision), nil
}

// --- Teams ---

func (s *Store) ListTeams(context.Context) ([]domain.Team, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.Team, 0, len(s.teams))
	for _, t := range s.teams {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TeamID < out[j].TeamID })
	return out, nil
}

func (s *Store) GetTeam(_ context.Context, teamID string) (*domain.Team, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.teams[teamID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &t, nil
}

func (s *Store) UpsertTeam(_ context.Context, t domain.Team, actor string) (*domain.Team, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.teams[t.TeamID]; ok {
		t.CreatedAt = existing.CreatedAt
		t.Version = existing.Version + 1
	} else {
		t.CreatedAt = now
		t.Version = 1
	}
	if t.Source == "" {
		t.Source = "UI_API"
	}
	t.UpdatedAt = now
	s.teams[t.TeamID] = t
	s.bumpRevisionLocked(actor, t.Source, "upsert team "+t.TeamID)
	cp := t
	return &cp, nil
}

func (s *Store) DeleteTeam(_ context.Context, teamID, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.teams[teamID]; !ok {
		return store.ErrNotFound
	}
	delete(s.teams, teamID)
	for k, m := range s.members {
		if m.TeamID == teamID {
			delete(s.members, k)
		}
	}
	s.bumpRevisionLocked(actor, "UI_API", "delete team "+teamID)
	return nil
}

// --- TeamMembers ---

func memberKey(teamID, memberID string) string { return teamID + "/" + memberID }

func (s *Store) ListTeamMembers(_ context.Context, teamID string) ([]domain.TeamMember, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.TeamMember
	for _, m := range s.members {
		if teamID == "" || m.TeamID == teamID {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return memberKey(out[i].TeamID, out[i].MemberID) < memberKey(out[j].TeamID, out[j].MemberID)
	})
	return out, nil
}

func (s *Store) UpsertTeamMember(_ context.Context, m domain.TeamMember, actor string) (*domain.TeamMember, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.teams[m.TeamID]; !ok {
		return nil, fmt.Errorf("%w: team %q", store.ErrNotFound, m.TeamID)
	}
	now := time.Now().UTC()
	k := memberKey(m.TeamID, m.MemberID)
	if existing, ok := s.members[k]; ok {
		m.CreatedAt = existing.CreatedAt
		m.Version = existing.Version + 1
	} else {
		m.CreatedAt = now
		m.Version = 1
	}
	if m.Source == "" {
		m.Source = "UI_API"
	}
	m.UpdatedAt = now
	s.members[k] = m
	s.bumpRevisionLocked(actor, m.Source, "upsert team_member "+k)
	cp := m
	return &cp, nil
}

func (s *Store) DeleteTeamMember(_ context.Context, teamID, memberID, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := memberKey(teamID, memberID)
	if _, ok := s.members[k]; !ok {
		return store.ErrNotFound
	}
	delete(s.members, k)
	s.bumpRevisionLocked(actor, "UI_API", "delete team_member "+k)
	return nil
}

// --- VirtualKeys ---

func (s *Store) ListVirtualKeys(_ context.Context, teamID string) ([]domain.VirtualKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.VirtualKey
	for _, vk := range s.virtualKeys {
		if teamID == "" || vk.TeamID == teamID {
			cp := vk
			cp.HasTokenVault = len(vk.TokenCiphertext) > 0
			cp.VerifierDigest = nil
			cp.TokenKeyID = ""
			cp.TokenNonce = nil
			cp.TokenCiphertext = nil
			cp.Token = ""
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out, nil
}

func (s *Store) GetVirtualKey(_ context.Context, keyID string) (*domain.VirtualKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	vk, ok := s.virtualKeys[keyID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := vk
	cp.VerifierDigest = append([]byte(nil), vk.VerifierDigest...)
	cp.TokenNonce = append([]byte(nil), vk.TokenNonce...)
	cp.TokenCiphertext = append([]byte(nil), vk.TokenCiphertext...)
	cp.HasTokenVault = len(vk.TokenCiphertext) > 0
	cp.Token = ""
	return &cp, nil
}

func (s *Store) UpsertVirtualKey(_ context.Context, vk domain.VirtualKey, actor string) (*domain.VirtualKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.virtualKeys[vk.KeyID]; ok {
		vk.CreatedAt = existing.CreatedAt
		vk.Version = existing.Version + 1
		if len(vk.TokenCiphertext) == 0 && len(existing.TokenCiphertext) > 0 && vk.VerifierVersion == existing.VerifierVersion {
			vk.TokenKeyID = existing.TokenKeyID
			vk.TokenNonce = append([]byte(nil), existing.TokenNonce...)
			vk.TokenCiphertext = append([]byte(nil), existing.TokenCiphertext...)
		}
	} else {
		vk.CreatedAt = now
		vk.Version = 1
	}
	vk.UpdatedAt = now
	plainToken := vk.Token
	stored := vk
	stored.Token = ""
	stored.VerifierDigest = append([]byte(nil), vk.VerifierDigest...)
	stored.TokenNonce = append([]byte(nil), vk.TokenNonce...)
	stored.TokenCiphertext = append([]byte(nil), vk.TokenCiphertext...)
	stored.HasTokenVault = len(stored.TokenCiphertext) > 0
	s.virtualKeys[vk.KeyID] = stored
	s.bumpRevisionLocked(actor, "UI_API", "upsert virtual_key "+vk.KeyID)
	out := stored
	out.VerifierDigest = nil
	out.TokenKeyID = ""
	out.TokenNonce = nil
	out.TokenCiphertext = nil
	out.Token = plainToken
	return &out, nil
}

func (s *Store) DeleteVirtualKey(_ context.Context, keyID, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.virtualKeys[keyID]; !ok {
		return store.ErrNotFound
	}
	delete(s.virtualKeys, keyID)
	s.bumpRevisionLocked(actor, "UI_API", "delete virtual_key "+keyID)
	return nil
}

// --- Secrets ---

func (s *Store) ListSecrets(context.Context) ([]domain.SecretMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.SecretMeta, 0, len(s.secrets))
	for _, sec := range s.secrets {
		out = append(out, sec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetSecret(_ context.Context, name string) (*domain.SecretMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sec, ok := s.secrets[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &sec, nil
}

func (s *Store) PutSecret(_ context.Context, meta domain.SecretMeta, ver domain.SecretVersion, actor string) (*domain.SecretMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.secrets[meta.Name]; ok {
		meta.CreatedAt = existing.CreatedAt
		meta.ActiveVersion = existing.ActiveVersion + 1
	} else {
		meta.CreatedAt = now
		meta.ActiveVersion = 1
	}
	if meta.Source == "" {
		meta.Source = "UI_API"
	}
	meta.UpdatedAt = now
	meta.PayloadSHA256 = ver.PayloadSHA256
	meta.CertSubject = ver.CertSubject
	meta.CertNotBefore = ver.CertNotBefore
	meta.CertNotAfter = ver.CertNotAfter
	if meta.Status == "" {
		meta.Status = "ACTIVE"
	}

	ver.SecretName = meta.Name
	ver.Version = meta.ActiveVersion
	ver.Status = "ACTIVE"
	ver.CreatedBy = actor
	ver.CreatedAt = now

	if s.secretVers[meta.Name] == nil {
		s.secretVers[meta.Name] = make(map[int]domain.SecretVersion)
	}
	verCopy := ver
	verCopy.Nonce = append([]byte(nil), ver.Nonce...)
	verCopy.Ciphertext = append([]byte(nil), ver.Ciphertext...)
	s.secretVers[meta.Name][ver.Version] = verCopy
	s.secrets[meta.Name] = meta
	s.bumpRevisionLocked(actor, meta.Source, fmt.Sprintf("put secret %s v%d", meta.Name, ver.Version))
	cp := meta
	return &cp, nil
}

func (s *Store) DeleteSecret(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.secrets[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.secrets, name)
	delete(s.secretVers, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete secret "+name)
	return nil
}

// --- Clusters ---

func (s *Store) ListClusters(context.Context) ([]domain.Cluster, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.Cluster, 0, len(s.clusters))
	for _, c := range s.clusters {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetCluster(_ context.Context, name string) (*domain.Cluster, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.clusters[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &c, nil
}

func (s *Store) UpsertCluster(_ context.Context, c domain.Cluster, actor string) (*domain.Cluster, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.clusters[c.Name]; ok {
		c.CreatedAt = existing.CreatedAt
		c.Version = existing.Version + 1
	} else {
		c.CreatedAt = now
		c.Version = 1
	}
	if c.Source == "" {
		c.Source = "UI_API"
	}
	c.UpdatedAt = now
	s.clusters[c.Name] = c
	s.bumpRevisionLocked(actor, c.Source, "upsert cluster "+c.Name)
	cp := c
	return &cp, nil
}

func (s *Store) DeleteCluster(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clusters[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.clusters, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete cluster "+name)
	return nil
}

// --- ProviderPools ---

func (s *Store) ListProviderPools(context.Context) ([]domain.ProviderPool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.ProviderPool, 0, len(s.pools))
	for _, p := range s.pools {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetProviderPool(_ context.Context, name string) (*domain.ProviderPool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.pools[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &p, nil
}

func (s *Store) UpsertProviderPool(_ context.Context, p domain.ProviderPool, actor string) (*domain.ProviderPool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.pools[p.Name]; ok {
		p.CreatedAt = existing.CreatedAt
		p.Version = existing.Version + 1
	} else {
		p.CreatedAt = now
		p.Version = 1
	}
	if p.Source == "" {
		p.Source = "UI_API"
	}
	p.UpdatedAt = now
	s.pools[p.Name] = p
	s.bumpRevisionLocked(actor, p.Source, "upsert provider_pool "+p.Name)
	cp := p
	return &cp, nil
}

func (s *Store) DeleteProviderPool(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pools[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.pools, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete provider_pool "+name)
	return nil
}

// --- FallbackPolicies ---

func (s *Store) ListFallbackPolicies(context.Context) ([]domain.FallbackPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.FallbackPolicy, 0, len(s.fallbacks))
	for _, f := range s.fallbacks {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetFallbackPolicy(_ context.Context, name string) (*domain.FallbackPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.fallbacks[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &f, nil
}

func (s *Store) UpsertFallbackPolicy(_ context.Context, f domain.FallbackPolicy, actor string) (*domain.FallbackPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.fallbacks[f.Name]; ok {
		f.CreatedAt = existing.CreatedAt
		f.Version = existing.Version + 1
	} else {
		f.CreatedAt = now
		f.Version = 1
	}
	if f.Source == "" {
		f.Source = "UI_API"
	}
	f.UpdatedAt = now
	s.fallbacks[f.Name] = f
	s.bumpRevisionLocked(actor, f.Source, "upsert fallback_policy "+f.Name)
	cp := f
	return &cp, nil
}

func (s *Store) DeleteFallbackPolicy(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fallbacks[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.fallbacks, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete fallback_policy "+name)
	return nil
}

// --- RateLimitPolicies ---

func (s *Store) ListRateLimitPolicies(context.Context) ([]domain.RateLimitPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.RateLimitPolicy, 0, len(s.rateLimits))
	for _, r := range s.rateLimits {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetRateLimitPolicy(_ context.Context, name string) (*domain.RateLimitPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.rateLimits[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &r, nil
}

func (s *Store) UpsertRateLimitPolicy(_ context.Context, r domain.RateLimitPolicy, actor string) (*domain.RateLimitPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.rateLimits[r.Name]; ok {
		r.CreatedAt = existing.CreatedAt
		r.Version = existing.Version + 1
	} else {
		r.CreatedAt = now
		r.Version = 1
	}
	if r.Source == "" {
		r.Source = "UI_API"
	}
	r.UpdatedAt = now
	s.rateLimits[r.Name] = r
	s.bumpRevisionLocked(actor, r.Source, "upsert rate_limit_policy "+r.Name)
	cp := r
	return &cp, nil
}

func (s *Store) DeleteRateLimitPolicy(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rateLimits[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.rateLimits, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete rate_limit_policy "+name)
	return nil
}

// --- QuotaPolicies ---

func (s *Store) ListQuotaPolicies(context.Context) ([]domain.QuotaPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.QuotaPolicy, 0, len(s.quotas))
	for _, q := range s.quotas {
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetQuotaPolicy(_ context.Context, name string) (*domain.QuotaPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	q, ok := s.quotas[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &q, nil
}

func (s *Store) UpsertQuotaPolicy(_ context.Context, q domain.QuotaPolicy, actor string) (*domain.QuotaPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.quotas[q.Name]; ok {
		q.CreatedAt = existing.CreatedAt
		q.Version = existing.Version + 1
	} else {
		q.CreatedAt = now
		q.Version = 1
	}
	if q.Source == "" {
		q.Source = "UI_API"
	}
	q.UpdatedAt = now
	s.quotas[q.Name] = q
	s.bumpRevisionLocked(actor, q.Source, "upsert quota_policy "+q.Name)
	cp := q
	return &cp, nil
}

func (s *Store) DeleteQuotaPolicy(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.quotas[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.quotas, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete quota_policy "+name)
	return nil
}

// --- RouteConfigs ---

func (s *Store) ListRouteConfigs(context.Context) ([]domain.RouteConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.RouteConfig, 0, len(s.routes))
	for _, r := range s.routes {
		out = append(out, cloneRouteConfig(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetRouteConfig(_ context.Context, name string) (*domain.RouteConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.routes[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := cloneRouteConfig(r)
	return &cp, nil
}

func (s *Store) UpsertRouteConfig(_ context.Context, r domain.RouteConfig, actor string) (*domain.RouteConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.routes[r.Name]; ok {
		r.CreatedAt = existing.CreatedAt
		r.Version = existing.Version + 1
	} else {
		r.CreatedAt = now
		r.Version = 1
	}
	if r.Source == "" {
		r.Source = "UI_API"
	}
	r.UpdatedAt = now
	s.routes[r.Name] = r
	s.bumpRevisionLocked(actor, r.Source, "upsert route_config "+r.Name)
	cp := r
	return &cp, nil
}

func (s *Store) DeleteRouteConfig(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.routes[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.routes, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete route_config "+name)
	return nil
}

// --- Listeners ---

func cloneListener(l domain.Listener) domain.Listener {
	cp := l
	cp.ServerNames = append([]string(nil), l.ServerNames...)
	if l.EnableAIGateway != nil {
		v := *l.EnableAIGateway
		cp.EnableAIGateway = &v
	}
	return cp
}

func (s *Store) ListListeners(context.Context) ([]domain.Listener, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.Listener, 0, len(s.listeners))
	for _, l := range s.listeners {
		out = append(out, cloneListener(l))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *Store) GetListener(_ context.Context, name string) (*domain.Listener, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l, ok := s.listeners[name]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := cloneListener(l)
	return &cp, nil
}

func (s *Store) UpsertListener(_ context.Context, l domain.Listener, actor string) (*domain.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.listeners[l.Name]; ok {
		l.CreatedAt = existing.CreatedAt
		l.Version = existing.Version + 1
	} else {
		l.CreatedAt = now
		l.Version = 1
	}
	if l.Address == "" {
		l.Address = "0.0.0.0"
	}
	if l.Protocol == "" {
		l.Protocol = "HTTP"
	}
	if l.Source == "" {
		l.Source = "UI_API"
	}
	l.UpdatedAt = now
	s.listeners[l.Name] = cloneListener(l)
	s.bumpRevisionLocked(actor, l.Source, "upsert listener "+l.Name)
	cp := cloneListener(l)
	return &cp, nil
}

func (s *Store) DeleteListener(_ context.Context, name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.listeners[name]; !ok {
		return store.ErrNotFound
	}
	delete(s.listeners, name)
	s.bumpRevisionLocked(actor, "UI_API", "delete listener "+name)
	return nil
}

// --- NodeGrants & SyncStatus ---

func (s *Store) ListNodeGrants(context.Context) ([]domain.NodeGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.NodeGrant, 0, len(s.nodeGrants))
	for _, g := range s.nodeGrants {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GrantID < out[j].GrantID })
	return out, nil
}

func (s *Store) GetNodeGrant(_ context.Context, grantID string) (*domain.NodeGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.nodeGrants[grantID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &g, nil
}

func (s *Store) UpsertNodeGrant(_ context.Context, g domain.NodeGrant, actor string) (*domain.NodeGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.nodeGrants[g.GrantID]; ok {
		g.CreatedAt = existing.CreatedAt
		g.Version = existing.Version + 1
	} else {
		g.CreatedAt = now
		g.Version = 1
	}
	if g.Source == "" {
		g.Source = "UI_API"
	}
	g.UpdatedAt = now
	s.nodeGrants[g.GrantID] = g
	s.bumpRevisionLocked(actor, g.Source, "upsert node_grant "+g.GrantID)
	cp := g
	return &cp, nil
}

func (s *Store) DeleteNodeGrant(_ context.Context, grantID, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodeGrants[grantID]; !ok {
		return store.ErrNotFound
	}
	delete(s.nodeGrants, grantID)
	s.bumpRevisionLocked(actor, "UI_API", "delete node_grant "+grantID)
	return nil
}

func (s *Store) UpsertNodeSyncStatus(_ context.Context, st domain.NodeSyncStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := st
	if st.TypeStates != nil {
		cp.TypeStates = make(map[string]domain.TypeSyncState, len(st.TypeStates))
		for k, v := range st.TypeStates {
			cp.TypeStates[k] = v
		}
	}
	s.nodeSync[st.NodeID] = cp
	return nil
}

func (s *Store) ListNodeSyncStatus(context.Context) ([]domain.NodeSyncStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.NodeSyncStatus, 0, len(s.nodeSync))
	for _, st := range s.nodeSync {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out, nil
}

// --- Users, API Tokens, Audit Logs & Rollback ---

func (s *Store) UpsertUser(_ context.Context, u domain.CPUser) (*domain.CPUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.users[u.UserID]; ok {
		u.CreatedAt = existing.CreatedAt
		if u.PasswordHash == "" {
			u.PasswordHash = existing.PasswordHash
		}
	} else {
		u.CreatedAt = now
	}
	if u.Status == "" {
		u.Status = "ACTIVE"
	}
	u.UpdatedAt = now
	s.users[u.UserID] = u
	cp := u
	cp.PasswordHash = ""
	return &cp, nil
}

func (s *Store) GetUserByUsername(_ context.Context, username string) (*domain.CPUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if u.Username == username {
			cp := u
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *Store) GetUserByID(_ context.Context, userID string) (*domain.CPUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[userID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := u
	return &cp, nil
}

func (s *Store) ListUsers(context.Context) ([]domain.CPUser, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]domain.CPUser, 0, len(s.users))
	for _, u := range s.users {
		u.PasswordHash = ""
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (s *Store) ListUserTeamRoles(_ context.Context, userID string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	roles := make(map[string]string)
	for _, m := range s.members {
		if m.UserID == userID && m.Status == "STATUS_ACTIVE" {
			roles[m.TeamID] = m.Role
		}
	}
	return roles, nil
}

func (s *Store) CreateAPIToken(_ context.Context, tok domain.APIToken) (*domain.APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok.CreatedAt = time.Now().UTC()
	plain := tok.Token
	stored := tok
	stored.Token = ""
	stored.TokenHash = append([]byte(nil), tok.TokenHash...)
	s.apiTokens[tok.TokenID] = stored
	out := stored
	out.TokenHash = nil
	out.Token = plain
	return &out, nil
}

func (s *Store) GetAPITokenByHash(_ context.Context, hash []byte) (*domain.APIToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, tok := range s.apiTokens {
		if len(tok.TokenHash) == len(hash) && subtle.ConstantTimeCompare(tok.TokenHash, hash) == 1 {
			cp := tok
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *Store) ListAPITokens(_ context.Context, userID string) ([]domain.APIToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []domain.APIToken
	for _, tok := range s.apiTokens {
		if userID == "" || tok.UserID == userID {
			cp := tok
			cp.TokenHash = nil
			cp.Token = ""
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) RevokeAPIToken(_ context.Context, tokenID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.apiTokens[tokenID]
	if !ok || (userID != "" && tok.UserID != userID) {
		return store.ErrNotFound
	}
	now := time.Now().UTC()
	tok.RevokedAt = &now
	s.apiTokens[tokenID] = tok
	return nil
}

func (s *Store) AppendAuditLog(_ context.Context, entry domain.AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry.AuditID = int64(len(s.auditLogs) + 1)
	if entry.OccurredAt.IsZero() {
		entry.OccurredAt = time.Now().UTC()
	}
	s.auditLogs = append(s.auditLogs, entry)
	return nil
}

func (s *Store) ListAuditLogs(_ context.Context, teamID string, limit int) ([]domain.AuditLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 100
	}
	var out []domain.AuditLog
	for i := len(s.auditLogs) - 1; i >= 0 && len(out) < limit; i-- {
		a := s.auditLogs[i]
		if teamID == "" || a.TeamID == teamID {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *Store) RollbackToRevision(_ context.Context, revision int64, actor string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, ok := s.revBundles[revision]
	if !ok {
		return 0, fmt.Errorf("%w: revision %d", store.ErrNotFound, revision)
	}
	s.teams = make(map[string]domain.Team, len(snap.Teams))
	for _, t := range snap.Teams {
		s.teams[t.TeamID] = t
	}
	s.members = make(map[string]domain.TeamMember, len(snap.TeamMembers))
	for _, m := range snap.TeamMembers {
		s.members[memberKey(m.TeamID, m.MemberID)] = m
	}
	s.virtualKeys = make(map[string]domain.VirtualKey, len(snap.VirtualKeys))
	for _, vk := range snap.VirtualKeys {
		s.virtualKeys[vk.KeyID] = vk
	}
	s.clusters = make(map[string]domain.Cluster, len(snap.Clusters))
	for _, c := range snap.Clusters {
		s.clusters[c.Name] = c
	}
	s.pools = make(map[string]domain.ProviderPool, len(snap.ProviderPools))
	for _, p := range snap.ProviderPools {
		s.pools[p.Name] = p
	}
	s.fallbacks = make(map[string]domain.FallbackPolicy, len(snap.FallbackPolicies))
	for _, f := range snap.FallbackPolicies {
		s.fallbacks[f.Name] = f
	}
	s.rateLimits = make(map[string]domain.RateLimitPolicy, len(snap.RateLimitPolicies))
	for _, r := range snap.RateLimitPolicies {
		s.rateLimits[r.Name] = r
	}
	s.quotas = make(map[string]domain.QuotaPolicy, len(snap.QuotaPolicies))
	for _, q := range snap.QuotaPolicies {
		s.quotas[q.Name] = q
	}
	s.routes = make(map[string]domain.RouteConfig, len(snap.RouteConfigs))
	for _, rt := range snap.RouteConfigs {
		s.routes[rt.Name] = rt
	}
	s.listeners = make(map[string]domain.Listener, len(snap.Listeners))
	for _, l := range snap.Listeners {
		s.listeners[l.Name] = cloneListener(l)
	}
	s.routeGroups = make(map[string]routegroup.Group, len(snap.RouteGroups))
	for _, rg := range snap.RouteGroups {
		s.routeGroups[routeGroupKey(rg.TeamID, rg.ID)] = rg.Clone()
	}
	s.nodeGrants = make(map[string]domain.NodeGrant, len(snap.NodeGrants))
	for _, g := range snap.NodeGrants {
		s.nodeGrants[g.GrantID] = g
	}
	newRev := s.bumpRevisionLocked(actor, "ROLLBACK", fmt.Sprintf("rollback to revision %d", revision))
	return newRev, nil
}
