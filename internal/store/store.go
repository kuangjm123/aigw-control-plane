// Package store defines the authoritative persistence boundary for
// aigw-control-plane configuration, encrypted secrets, revisions, and node sync
// status.
package store

import (
	"context"
	"errors"
	"time"

	"go-voy/pkg/routegroup"

	"aigw-control-plane/internal/domain"
)

var (
	ErrNotFound   = errors.New("store: resource not found")
	ErrConflict   = errors.New("store: version conflict or already exists")
	ErrReferenced = errors.New("store: resource is still referenced")
)

// ConfigStore is implemented by PostgresStore and MemoryStore.
type ConfigStore interface {
	// Consistent snapshot & change notifications
	LoadFullBundle(ctx context.Context) (*domain.FullConfigBundle, error)
	LatestRevision(ctx context.Context) (int64, error)
	ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error)

	// Teams & Members
	ListTeams(ctx context.Context) ([]domain.Team, error)
	GetTeam(ctx context.Context, teamID string) (*domain.Team, error)
	UpsertTeam(ctx context.Context, t domain.Team, actor string) (*domain.Team, error)
	DeleteTeam(ctx context.Context, teamID, actor string) error

	ListTeamMembers(ctx context.Context, teamID string) ([]domain.TeamMember, error)
	UpsertTeamMember(ctx context.Context, m domain.TeamMember, actor string) (*domain.TeamMember, error)
	DeleteTeamMember(ctx context.Context, teamID, memberID, actor string) error

	// VirtualKeys (plaintext token never stored)
	ListVirtualKeys(ctx context.Context, teamID string) ([]domain.VirtualKey, error)
	GetVirtualKey(ctx context.Context, keyID string) (*domain.VirtualKey, error)
	UpsertVirtualKey(ctx context.Context, vk domain.VirtualKey, actor string) (*domain.VirtualKey, error)
	DeleteVirtualKey(ctx context.Context, keyID, actor string) error

	// Secrets (encrypted versions)
	ListSecrets(ctx context.Context) ([]domain.SecretMeta, error)
	GetSecret(ctx context.Context, name string) (*domain.SecretMeta, error)
	PutSecret(ctx context.Context, meta domain.SecretMeta, ver domain.SecretVersion, actor string) (*domain.SecretMeta, error)
	DeleteSecret(ctx context.Context, name, actor string) error

	// Clusters & Endpoints
	ListClusters(ctx context.Context) ([]domain.Cluster, error)
	GetCluster(ctx context.Context, name string) (*domain.Cluster, error)
	UpsertCluster(ctx context.Context, c domain.Cluster, actor string) (*domain.Cluster, error)
	DeleteCluster(ctx context.Context, name, actor string) error

	// ProviderPools
	ListProviderPools(ctx context.Context) ([]domain.ProviderPool, error)
	GetProviderPool(ctx context.Context, name string) (*domain.ProviderPool, error)
	UpsertProviderPool(ctx context.Context, p domain.ProviderPool, actor string) (*domain.ProviderPool, error)
	DeleteProviderPool(ctx context.Context, name, actor string) error

	// FallbackPolicies
	ListFallbackPolicies(ctx context.Context) ([]domain.FallbackPolicy, error)
	GetFallbackPolicy(ctx context.Context, name string) (*domain.FallbackPolicy, error)
	UpsertFallbackPolicy(ctx context.Context, f domain.FallbackPolicy, actor string) (*domain.FallbackPolicy, error)
	DeleteFallbackPolicy(ctx context.Context, name, actor string) error

	// RateLimitPolicies
	ListRateLimitPolicies(ctx context.Context) ([]domain.RateLimitPolicy, error)
	GetRateLimitPolicy(ctx context.Context, name string) (*domain.RateLimitPolicy, error)
	UpsertRateLimitPolicy(ctx context.Context, r domain.RateLimitPolicy, actor string) (*domain.RateLimitPolicy, error)
	DeleteRateLimitPolicy(ctx context.Context, name, actor string) error

	// QuotaPolicies
	ListQuotaPolicies(ctx context.Context) ([]domain.QuotaPolicy, error)
	GetQuotaPolicy(ctx context.Context, name string) (*domain.QuotaPolicy, error)
	UpsertQuotaPolicy(ctx context.Context, q domain.QuotaPolicy, actor string) (*domain.QuotaPolicy, error)
	DeleteQuotaPolicy(ctx context.Context, name, actor string) error

	// RouteConfigs
	ListRouteConfigs(ctx context.Context) ([]domain.RouteConfig, error)
	GetRouteConfig(ctx context.Context, name string) (*domain.RouteConfig, error)
	UpsertRouteConfig(ctx context.Context, r domain.RouteConfig, actor string) (*domain.RouteConfig, error)
	DeleteRouteConfig(ctx context.Context, name, actor string) error

	// Listeners (dynamic LDS ingress listeners)
	ListListeners(ctx context.Context) ([]domain.Listener, error)
	GetListener(ctx context.Context, name string) (*domain.Listener, error)
	UpsertListener(ctx context.Context, l domain.Listener, actor string) (*domain.Listener, error)
	DeleteListener(ctx context.Context, name, actor string) error

	// RouteGroups, Git-style version history, and 7-day RouteTraces
	ListRouteGroups(ctx context.Context, teamID string) ([]routegroup.Group, error)
	GetRouteGroup(ctx context.Context, teamID, id string) (*routegroup.Group, error)
	UpsertRouteGroup(ctx context.Context, g routegroup.Group, actor, summary string) (*routegroup.Group, error)
	DeleteRouteGroup(ctx context.Context, teamID, id, actor string) error
	ListRouteGroupHistory(ctx context.Context, teamID, id string, limit int) ([]routegroup.GroupVersion, error)
	RollbackRouteGroup(ctx context.Context, teamID, id string, version int64, actor string) (*routegroup.Group, error)
	AppendRouteTrace(ctx context.Context, tr routegroup.RouteTrace) (uint64, error)
	ListRouteTraces(ctx context.Context, teamID, groupID string, since time.Time, limit int) ([]routegroup.RouteTrace, error)

	// NodeGrants & NodeSyncStatus
	ListNodeGrants(ctx context.Context) ([]domain.NodeGrant, error)
	GetNodeGrant(ctx context.Context, grantID string) (*domain.NodeGrant, error)
	UpsertNodeGrant(ctx context.Context, g domain.NodeGrant, actor string) (*domain.NodeGrant, error)
	DeleteNodeGrant(ctx context.Context, grantID, actor string) error

	UpsertNodeSyncStatus(ctx context.Context, st domain.NodeSyncStatus) error
	ListNodeSyncStatus(ctx context.Context) ([]domain.NodeSyncStatus, error)

	// Users, API Tokens, Audit Logs & Rollback (C3)
	UpsertUser(ctx context.Context, u domain.CPUser) (*domain.CPUser, error)
	GetUserByUsername(ctx context.Context, username string) (*domain.CPUser, error)
	GetUserByID(ctx context.Context, userID string) (*domain.CPUser, error)
	ListUsers(ctx context.Context) ([]domain.CPUser, error)
	ListUserTeamRoles(ctx context.Context, userID string) (map[string]string, error)

	CreateAPIToken(ctx context.Context, tok domain.APIToken) (*domain.APIToken, error)
	GetAPITokenByHash(ctx context.Context, hash []byte) (*domain.APIToken, error)
	ListAPITokens(ctx context.Context, userID string) ([]domain.APIToken, error)
	RevokeAPIToken(ctx context.Context, tokenID, userID string) error

	AppendAuditLog(ctx context.Context, log domain.AuditLog) error
	ListAuditLogs(ctx context.Context, teamID string, limit int) ([]domain.AuditLog, error)

	RollbackToRevision(ctx context.Context, revision int64, actor string) (int64, error)
}
