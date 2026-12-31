// Package postgres implements store.ConfigStore backed by PostgreSQL with
// atomic config_revisions tracking and PG LISTEN/NOTIFY change propagation.
package postgres

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
)

//go:embed migrations/001_init.sql
var initSchemaSQL string

//go:embed migrations/002_auth_audit.sql
var authAuditSchemaSQL string

//go:embed migrations/003_vk_encrypted_token.sql
var vkEncryptedTokenSchemaSQL string

//go:embed migrations/004_listeners.sql
var listenersSchemaSQL string

const notifyChannel = "aigw_config_changed"

// Store implements store.ConfigStore on PostgreSQL.
type Store struct {
	db  *sql.DB
	dsn string
}

// New wraps an open *sql.DB and optional DSN (used for LISTEN/NOTIFY).
func New(db *sql.DB, dsn string) *Store {
	return &Store{db: db, dsn: dsn}
}

// InitSchema applies the embedded DDL migrations idempotently.
func (s *Store) InitSchema(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, initSchemaSQL); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, authAuditSchemaSQL); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, vkEncryptedTokenSchemaSQL); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, listenersSchemaSQL)
	return err
}

// ListenChanges listens on PostgreSQL `aigw_config_changed` notifications and
// forwards parsed revisions to the returned channel until ctx is canceled.
func (s *Store) ListenChanges(ctx context.Context) (<-chan int64, error) {
	if s.dsn == "" {
		return nil, errors.New("postgres: dsn is required for LISTEN")
	}
	ch := make(chan int64, 32)
	go func() {
		defer close(ch)
		for {
			if ctx.Err() != nil {
				return
			}
			conn, err := pgx.Connect(ctx, s.dsn)
			if err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
					continue
				}
			}
			if _, err := conn.Exec(ctx, "LISTEN "+notifyChannel); err != nil {
				_ = conn.Close(context.Background())
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
					continue
				}
			}
			for {
				notif, err := conn.WaitForNotification(ctx)
				if err != nil {
					_ = conn.Close(context.Background())
					break
				}
				rev, _ := strconv.ParseInt(notif.Payload, 10, 64)
				select {
				case ch <- rev:
				default:
				}
			}
		}
	}()
	return ch, nil
}

type pgSnapshotVK struct {
	domain.VirtualKey
	VerifierDigest []byte `json:"verifier_digest"`
}

type pgSnapshotBundle struct {
	Teams             []domain.Team            `json:"teams"`
	TeamMembers       []domain.TeamMember      `json:"team_members"`
	VirtualKeys       []pgSnapshotVK           `json:"virtual_keys"`
	Clusters          []domain.Cluster         `json:"clusters"`
	ProviderPools     []domain.ProviderPool    `json:"provider_pools"`
	FallbackPolicies  []domain.FallbackPolicy  `json:"fallback_policies"`
	RateLimitPolicies []domain.RateLimitPolicy `json:"rate_limit_policies"`
	QuotaPolicies     []domain.QuotaPolicy     `json:"quota_policies"`
	RouteConfigs      []domain.RouteConfig     `json:"route_configs"`
	Listeners         []domain.Listener        `json:"listeners"`
	NodeGrants        []domain.NodeGrant       `json:"node_grants"`
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func captureSnapshotJSONTx(ctx context.Context, tx *sql.Tx) ([]byte, error) {
	b := pgSnapshotBundle{}
	var err error
	if b.Teams, err = queryTeams(ctx, tx); err != nil {
		return nil, err
	}
	if b.TeamMembers, err = queryTeamMembers(ctx, tx, ""); err != nil {
		return nil, err
	}
	vks, err := queryVirtualKeys(ctx, tx, "", true)
	if err != nil {
		return nil, err
	}
	b.VirtualKeys = make([]pgSnapshotVK, len(vks))
	for i, vk := range vks {
		b.VirtualKeys[i] = pgSnapshotVK{VirtualKey: vk, VerifierDigest: vk.VerifierDigest}
	}
	if b.Clusters, err = queryClusters(ctx, tx); err != nil {
		return nil, err
	}
	if b.ProviderPools, err = queryPools(ctx, tx); err != nil {
		return nil, err
	}
	if b.FallbackPolicies, err = queryFallbacks(ctx, tx); err != nil {
		return nil, err
	}
	if b.RateLimitPolicies, err = queryRateLimits(ctx, tx); err != nil {
		return nil, err
	}
	if b.QuotaPolicies, err = queryQuotas(ctx, tx); err != nil {
		return nil, err
	}
	if b.RouteConfigs, err = queryRoutes(ctx, tx); err != nil {
		return nil, err
	}
	if b.Listeners, err = queryListeners(ctx, tx); err != nil {
		return nil, err
	}
	if b.NodeGrants, err = queryNodeGrants(ctx, tx); err != nil {
		return nil, err
	}
	return json.Marshal(b)
}

func bumpRevisionTx(ctx context.Context, tx *sql.Tx, actor, source, summary string) (int64, error) {
	if source == "" {
		source = "UI_API"
	}
	snapJSON, err := captureSnapshotJSONTx(ctx, tx)
	if err != nil {
		return 0, fmt.Errorf("capture snapshot bundle: %w", err)
	}
	var rev int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO config_revisions (actor, source, summary, snapshot_bundle_json)
		VALUES ($1, $2, $3, $4::jsonb)
		RETURNING revision
	`, actor, source, summary, string(snapJSON)).Scan(&rev); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_notify($1, $2)`, notifyChannel, strconv.FormatInt(rev, 10)); err != nil {
		return 0, err
	}
	return rev, nil
}

func (s *Store) LatestRevision(ctx context.Context) (int64, error) {
	var rev int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision), 0) FROM config_revisions`).Scan(&rev)
	return rev, err
}

func (s *Store) ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT revision, actor, source, summary, created_at
		FROM config_revisions
		ORDER BY revision DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ConfigRevision
	for rows.Next() {
		var r domain.ConfigRevision
		if err := rows.Scan(&r.Revision, &r.Actor, &r.Source, &r.Summary, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) LoadFullBundle(ctx context.Context) (*domain.FullConfigBundle, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	b := &domain.FullConfigBundle{
		SecretVersions: make(map[string]domain.SecretVersion),
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision), 0) FROM config_revisions`).Scan(&b.Revision); err != nil {
		return nil, err
	}

	var qErr error
	if b.Teams, qErr = queryTeams(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.TeamMembers, qErr = queryTeamMembers(ctx, tx, ""); qErr != nil {
		return nil, qErr
	}
	if b.VirtualKeys, qErr = queryVirtualKeys(ctx, tx, "", true); qErr != nil {
		return nil, qErr
	}
	if b.Secrets, qErr = querySecrets(ctx, tx); qErr != nil {
		return nil, qErr
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT sv.secret_name, sv.version, sv.key_id, sv.nonce, sv.ciphertext, sv.payload_sha256,
		       sv.cert_subject, sv.cert_not_before, sv.cert_not_after, sv.status, sv.created_by, sv.created_at
		FROM secret_versions sv
		JOIN secrets s ON s.name = sv.secret_name AND s.active_version = sv.version
		WHERE sv.status = 'ACTIVE'
	`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sv domain.SecretVersion
		var nb, na sql.NullTime
		if err := rows.Scan(&sv.SecretName, &sv.Version, &sv.KeyID, &sv.Nonce, &sv.Ciphertext, &sv.PayloadSHA256,
			&sv.CertSubject, &nb, &na, &sv.Status, &sv.CreatedBy, &sv.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if nb.Valid {
			t := nb.Time
			sv.CertNotBefore = &t
		}
		if na.Valid {
			t := na.Time
			sv.CertNotAfter = &t
		}
		b.SecretVersions[sv.SecretName] = sv
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	if b.Clusters, qErr = queryClusters(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.ProviderPools, qErr = queryPools(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.FallbackPolicies, qErr = queryFallbacks(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.RateLimitPolicies, qErr = queryRateLimits(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.QuotaPolicies, qErr = queryQuotas(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.RouteConfigs, qErr = queryRoutes(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.Listeners, qErr = queryListeners(ctx, tx); qErr != nil {
		return nil, qErr
	}
	if b.RouteGroups, qErr = queryRouteGroups(ctx, tx, ""); qErr != nil {
		return nil, qErr
	}
	if b.NodeGrants, qErr = queryNodeGrants(ctx, tx); qErr != nil {
		return nil, qErr
	}
	return b, tx.Commit()
}

type queryable interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// --- Teams ---

func queryTeams(ctx context.Context, q queryable) ([]domain.Team, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT team_id, display_name, status, COALESCE(priority,'PRIORITY_P1_NORMAL'),
		       rate_limit_policies, quota_policies,
		       source, source_ref, version, created_at, updated_at
		FROM teams ORDER BY team_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Team
	for rows.Next() {
		var t domain.Team
		var rls, qs pgTextArray
		if err := rows.Scan(&t.TeamID, &t.DisplayName, &t.Status, &t.Priority,
			&rls, &qs,
			&t.Source, &t.SourceRef, &t.Version, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		t.RateLimitPolicies = []string(rls)
		t.QuotaPolicies = []string(qs)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) ListTeams(ctx context.Context) ([]domain.Team, error) {
	return queryTeams(ctx, s.db)
}

func (s *Store) GetTeam(ctx context.Context, teamID string) (*domain.Team, error) {
	var t domain.Team
	var rls, qs pgTextArray
	err := s.db.QueryRowContext(ctx, `
		SELECT team_id, display_name, status, COALESCE(priority,'PRIORITY_P1_NORMAL'),
		       rate_limit_policies, quota_policies,
		       source, source_ref, version, created_at, updated_at
		FROM teams WHERE team_id = $1
	`, teamID).Scan(&t.TeamID, &t.DisplayName, &t.Status, &t.Priority,
		&rls, &qs,
		&t.Source, &t.SourceRef, &t.Version, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.RateLimitPolicies = []string(rls)
	t.QuotaPolicies = []string(qs)
	return &t, nil
}

func (s *Store) UpsertTeam(ctx context.Context, t domain.Team, actor string) (*domain.Team, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if t.Source == "" {
		t.Source = "UI_API"
	}
	if t.Priority == "" {
		t.Priority = "PRIORITY_P1_NORMAL"
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO teams (team_id, display_name, status, priority, rate_limit_policies, quota_policies, source, source_ref, version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1)
		ON CONFLICT (team_id) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			status = EXCLUDED.status,
			priority = EXCLUDED.priority,
			rate_limit_policies = EXCLUDED.rate_limit_policies,
			quota_policies = EXCLUDED.quota_policies,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = teams.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, t.TeamID, t.DisplayName, t.Status, t.Priority, nonNilStrings(t.RateLimitPolicies), nonNilStrings(t.QuotaPolicies),
		t.Source, t.SourceRef).
		Scan(&t.Version, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, t.Source, "upsert team "+t.TeamID); err != nil {
		return nil, err
	}
	return &t, tx.Commit()
}

func (s *Store) DeleteTeam(ctx context.Context, teamID, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM teams WHERE team_id = $1`, teamID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete team "+teamID); err != nil {
		return err
	}
	return tx.Commit()
}

// --- TeamMembers ---

func queryTeamMembers(ctx context.Context, q queryable, teamID string) ([]domain.TeamMember, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if teamID == "" {
		rows, err = q.QueryContext(ctx, `
			SELECT team_id, member_id, COALESCE(user_id,''), role, status,
			       rate_limit_policies, quota_policies, source, source_ref, version, created_at, updated_at
			FROM team_members ORDER BY team_id, member_id
		`)
	} else {
		rows, err = q.QueryContext(ctx, `
			SELECT team_id, member_id, COALESCE(user_id,''), role, status,
			       rate_limit_policies, quota_policies, source, source_ref, version, created_at, updated_at
			FROM team_members WHERE team_id = $1 ORDER BY member_id
		`, teamID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.TeamMember
	for rows.Next() {
		var m domain.TeamMember
		var rls, qs pgTextArray
		if err := rows.Scan(&m.TeamID, &m.MemberID, &m.UserID, &m.Role, &m.Status,
			&rls, &qs, &m.Source, &m.SourceRef, &m.Version, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		m.RateLimitPolicies = []string(rls)
		m.QuotaPolicies = []string(qs)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) ListTeamMembers(ctx context.Context, teamID string) ([]domain.TeamMember, error) {
	return queryTeamMembers(ctx, s.db, teamID)
}

func (s *Store) UpsertTeamMember(ctx context.Context, m domain.TeamMember, actor string) (*domain.TeamMember, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if m.Source == "" {
		m.Source = "UI_API"
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO team_members (team_id, member_id, user_id, role, status, rate_limit_policies, quota_policies, source, source_ref, version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,1)
		ON CONFLICT (team_id, member_id) DO UPDATE SET
			user_id = EXCLUDED.user_id,
			role = EXCLUDED.role,
			status = EXCLUDED.status,
			rate_limit_policies = EXCLUDED.rate_limit_policies,
			quota_policies = EXCLUDED.quota_policies,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = team_members.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, m.TeamID, m.MemberID, m.UserID, m.Role, m.Status, nonNilStrings(m.RateLimitPolicies), nonNilStrings(m.QuotaPolicies), m.Source, m.SourceRef).
		Scan(&m.Version, &m.CreatedAt, &m.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, m.Source, "upsert team_member "+m.TeamID+"/"+m.MemberID); err != nil {
		return nil, err
	}
	return &m, tx.Commit()
}

func (s *Store) DeleteTeamMember(ctx context.Context, teamID, memberID, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM team_members WHERE team_id = $1 AND member_id = $2`, teamID, memberID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete team_member "+teamID+"/"+memberID); err != nil {
		return err
	}
	return tx.Commit()
}

// --- VirtualKeys ---

func queryVirtualKeys(ctx context.Context, q queryable, teamID string, includeDigest bool) ([]domain.VirtualKey, error) {
	var (
		rows *sql.Rows
		err  error
	)
	query := `
		SELECT key_id, display_name, team_id, member_id, status, verifier_algorithm, verifier_version,
		       verifier_secret_name, verifier_digest, COALESCE(token_key_id,''), token_nonce, token_ciphertext,
		       allowed_models, allowed_routes,
		       rate_limit_policies, COALESCE(priority_override,''), lifetime_budget_micros,
		       expires_at, version, created_at, updated_at
		FROM virtual_keys`
	if teamID != "" {
		rows, err = q.QueryContext(ctx, query+` WHERE team_id = $1 ORDER BY key_id`, teamID)
	} else {
		rows, err = q.QueryContext(ctx, query+` ORDER BY key_id`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.VirtualKey
	for rows.Next() {
		var vk domain.VirtualKey
		var digest, tokNonce, tokCT []byte
		var tokKeyID string
		var exp sql.NullTime
		var lifetimeBudget sql.NullInt64
		var allowedModels, allowedRoutes, rlPols pgTextArray
		if err := rows.Scan(&vk.KeyID, &vk.DisplayName, &vk.TeamID, &vk.MemberID, &vk.Status,
			&vk.VerifierAlgorithm, &vk.VerifierVersion, &vk.VerifierSecretName, &digest,
			&tokKeyID, &tokNonce, &tokCT,
			&allowedModels, &allowedRoutes,
			&rlPols, &vk.PriorityOverride, &lifetimeBudget,
			&exp, &vk.Version, &vk.CreatedAt, &vk.UpdatedAt); err != nil {
			return nil, err
		}
		vk.AllowedModels = []string(allowedModels)
		vk.AllowedRoutes = []string(allowedRoutes)
		vk.RateLimitPolicies = []string(rlPols)
		vk.HasTokenVault = len(tokCT) > 0
		if lifetimeBudget.Valid && lifetimeBudget.Int64 > 0 {
			v := uint64(lifetimeBudget.Int64)
			vk.LifetimeBudgetMicros = &v
		}
		if includeDigest {
			vk.VerifierDigest = digest
		}
		if exp.Valid {
			t := exp.Time
			vk.ExpiresAt = &t
		}
		out = append(out, vk)
	}
	return out, rows.Err()
}

func (s *Store) ListVirtualKeys(ctx context.Context, teamID string) ([]domain.VirtualKey, error) {
	return queryVirtualKeys(ctx, s.db, teamID, false)
}

func (s *Store) GetVirtualKey(ctx context.Context, keyID string) (*domain.VirtualKey, error) {
	var vk domain.VirtualKey
	var exp sql.NullTime
	var lifetimeBudget sql.NullInt64
	var allowedModels, allowedRoutes, rlPols pgTextArray
	err := s.db.QueryRowContext(ctx, `
		SELECT key_id, display_name, team_id, member_id, status, verifier_algorithm, verifier_version,
		       verifier_secret_name, verifier_digest, COALESCE(token_key_id,''), token_nonce, token_ciphertext,
		       allowed_models, allowed_routes,
		       rate_limit_policies, COALESCE(priority_override,''), lifetime_budget_micros,
		       expires_at, version, created_at, updated_at
		FROM virtual_keys WHERE key_id = $1
	`, keyID).Scan(&vk.KeyID, &vk.DisplayName, &vk.TeamID, &vk.MemberID, &vk.Status,
		&vk.VerifierAlgorithm, &vk.VerifierVersion, &vk.VerifierSecretName, &vk.VerifierDigest,
		&vk.TokenKeyID, &vk.TokenNonce, &vk.TokenCiphertext,
		&allowedModels, &allowedRoutes,
		&rlPols, &vk.PriorityOverride, &lifetimeBudget,
		&exp, &vk.Version, &vk.CreatedAt, &vk.UpdatedAt)
	vk.AllowedModels = []string(allowedModels)
	vk.AllowedRoutes = []string(allowedRoutes)
	vk.RateLimitPolicies = []string(rlPols)
	vk.HasTokenVault = len(vk.TokenCiphertext) > 0
	if lifetimeBudget.Valid && lifetimeBudget.Int64 > 0 {
		v := uint64(lifetimeBudget.Int64)
		vk.LifetimeBudgetMicros = &v
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if exp.Valid {
		t := exp.Time
		vk.ExpiresAt = &t
	}
	return &vk, nil
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Store) UpsertVirtualKey(ctx context.Context, vk domain.VirtualKey, actor string) (*domain.VirtualKey, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	plainToken := vk.Token
	err = tx.QueryRowContext(ctx, `
		INSERT INTO virtual_keys (
			key_id, display_name, team_id, member_id, status, verifier_algorithm, verifier_version,
			verifier_secret_name, verifier_digest, token_key_id, token_nonce, token_ciphertext,
			allowed_models, allowed_routes, rate_limit_policies, priority_override, lifetime_budget_micros, expires_at, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,1)
		ON CONFLICT (key_id) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			status = EXCLUDED.status,
			verifier_algorithm = EXCLUDED.verifier_algorithm,
			verifier_version = EXCLUDED.verifier_version,
			verifier_secret_name = EXCLUDED.verifier_secret_name,
			verifier_digest = EXCLUDED.verifier_digest,
			token_key_id = CASE WHEN EXCLUDED.token_ciphertext IS NOT NULL THEN EXCLUDED.token_key_id ELSE virtual_keys.token_key_id END,
			token_nonce = CASE WHEN EXCLUDED.token_ciphertext IS NOT NULL THEN EXCLUDED.token_nonce ELSE virtual_keys.token_nonce END,
			token_ciphertext = CASE WHEN EXCLUDED.token_ciphertext IS NOT NULL THEN EXCLUDED.token_ciphertext ELSE virtual_keys.token_ciphertext END,
			allowed_models = EXCLUDED.allowed_models,
			allowed_routes = EXCLUDED.allowed_routes,
			rate_limit_policies = EXCLUDED.rate_limit_policies,
			priority_override = EXCLUDED.priority_override,
			lifetime_budget_micros = EXCLUDED.lifetime_budget_micros,
			expires_at = EXCLUDED.expires_at,
			version = virtual_keys.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at, (token_ciphertext IS NOT NULL)
	`, vk.KeyID, vk.DisplayName, vk.TeamID, vk.MemberID, vk.Status, vk.VerifierAlgorithm, vk.VerifierVersion,
		vk.VerifierSecretName, vk.VerifierDigest, vk.TokenKeyID, vk.TokenNonce, vk.TokenCiphertext,
		nonNilStrings(vk.AllowedModels), nonNilStrings(vk.AllowedRoutes),
		nonNilStrings(vk.RateLimitPolicies), vk.PriorityOverride, vk.LifetimeBudgetMicros, vk.ExpiresAt).
		Scan(&vk.Version, &vk.CreatedAt, &vk.UpdatedAt, &vk.HasTokenVault)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "upsert virtual_key "+vk.KeyID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	vk.VerifierDigest = nil
	vk.TokenKeyID = ""
	vk.TokenNonce = nil
	vk.TokenCiphertext = nil
	vk.Token = plainToken
	return &vk, nil
}

func (s *Store) DeleteVirtualKey(ctx context.Context, keyID, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM virtual_keys WHERE key_id = $1`, keyID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete virtual_key "+keyID); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Secrets ---

func querySecrets(ctx context.Context, q queryable) ([]domain.SecretMeta, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT s.name, s.kind, s.purpose, COALESCE(s.owner_team_id,''), s.description,
		       s.active_version, sv.payload_sha256, sv.cert_subject, sv.cert_not_before, sv.cert_not_after,
		       sv.status, s.source, s.source_ref, s.created_at, s.updated_at
		FROM secrets s
		JOIN secret_versions sv ON sv.secret_name = s.name AND sv.version = s.active_version
		ORDER BY s.name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SecretMeta
	for rows.Next() {
		var m domain.SecretMeta
		var nb, na sql.NullTime
		if err := rows.Scan(&m.Name, &m.Kind, &m.Purpose, &m.OwnerTeamID, &m.Description,
			&m.ActiveVersion, &m.PayloadSHA256, &m.CertSubject, &nb, &na, &m.Status,
			&m.Source, &m.SourceRef, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		if nb.Valid {
			t := nb.Time
			m.CertNotBefore = &t
		}
		if na.Valid {
			t := na.Time
			m.CertNotAfter = &t
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) ListSecrets(ctx context.Context) ([]domain.SecretMeta, error) {
	return querySecrets(ctx, s.db)
}

func (s *Store) GetSecret(ctx context.Context, name string) (*domain.SecretMeta, error) {
	var m domain.SecretMeta
	var nb, na sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT s.name, s.kind, s.purpose, COALESCE(s.owner_team_id,''), s.description,
		       s.active_version, sv.payload_sha256, sv.cert_subject, sv.cert_not_before, sv.cert_not_after,
		       sv.status, s.source, s.source_ref, s.created_at, s.updated_at
		FROM secrets s
		JOIN secret_versions sv ON sv.secret_name = s.name AND sv.version = s.active_version
		WHERE s.name = $1
	`, name).Scan(&m.Name, &m.Kind, &m.Purpose, &m.OwnerTeamID, &m.Description,
		&m.ActiveVersion, &m.PayloadSHA256, &m.CertSubject, &nb, &na, &m.Status,
		&m.Source, &m.SourceRef, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if nb.Valid {
		t := nb.Time
		m.CertNotBefore = &t
	}
	if na.Valid {
		t := na.Time
		m.CertNotAfter = &t
	}
	return &m, nil
}

func (s *Store) PutSecret(ctx context.Context, meta domain.SecretMeta, ver domain.SecretVersion, actor string) (*domain.SecretMeta, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if meta.Source == "" {
		meta.Source = "UI_API"
	}
	var curVer int
	err = tx.QueryRowContext(ctx, `SELECT active_version FROM secrets WHERE name = $1 FOR UPDATE`, meta.Name).Scan(&curVer)
	if errors.Is(err, sql.ErrNoRows) {
		meta.ActiveVersion = 1
		err = tx.QueryRowContext(ctx, `
			INSERT INTO secrets (name, kind, purpose, owner_team_id, description, active_version, source, source_ref)
			VALUES ($1,$2,$3,$4,$5,1,$6,$7)
			RETURNING created_at, updated_at
		`, meta.Name, string(meta.Kind), string(meta.Purpose), nullableStr(meta.OwnerTeamID),
			meta.Description, meta.Source, meta.SourceRef).Scan(&meta.CreatedAt, &meta.UpdatedAt)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		meta.ActiveVersion = curVer + 1
		err = tx.QueryRowContext(ctx, `
			UPDATE secrets SET description=$2, active_version=$3, source=$4, source_ref=$5, updated_at=NOW()
			WHERE name=$1
			RETURNING created_at, updated_at
		`, meta.Name, meta.Description, meta.ActiveVersion, meta.Source, meta.SourceRef).Scan(&meta.CreatedAt, &meta.UpdatedAt)
		if err != nil {
			return nil, err
		}
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO secret_versions (
			secret_name, version, key_id, nonce, ciphertext, payload_sha256,
			cert_not_before, cert_not_after, cert_subject, status, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'ACTIVE',$10)
	`, meta.Name, meta.ActiveVersion, ver.KeyID, ver.Nonce, ver.Ciphertext, ver.PayloadSHA256,
		ver.CertNotBefore, ver.CertNotAfter, ver.CertSubject, actor)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, meta.Source, fmt.Sprintf("put secret %s v%d", meta.Name, meta.ActiveVersion)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	meta.PayloadSHA256 = ver.PayloadSHA256
	meta.CertSubject = ver.CertSubject
	meta.CertNotBefore = ver.CertNotBefore
	meta.CertNotAfter = ver.CertNotAfter
	meta.Status = "ACTIVE"
	return &meta, nil
}

func (s *Store) DeleteSecret(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete secret "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Clusters ---

func queryClusters(ctx context.Context, q queryable) ([]domain.Cluster, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT name, discovery_type, eds_service_name, lb_policy, connect_timeout_ms, max_connections,
		       max_requests_per_conn, tls_enabled, tls_sni, COALESCE(tls_client_cert_secret,''), COALESCE(tls_validation_secret,''),
		       ai_provider, ai_base_url, ai_api_style, ai_supports_streaming, endpoints_json,
		       source, source_ref, version, created_at, updated_at
		FROM clusters ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Cluster
	for rows.Next() {
		var c domain.Cluster
		var epsRaw []byte
		if err := rows.Scan(&c.Name, &c.DiscoveryType, &c.EDSServiceName, &c.LBPolicy, &c.ConnectTimeoutMs,
			&c.MaxConnections, &c.MaxRequestsPerConn, &c.TLSEnabled, &c.TLSSNI, &c.TLSClientCertSecret,
			&c.TLSValidationSecret, &c.AIProvider, &c.AIBaseURL, &c.AIAPIStyle, &c.AISupportsStreaming,
			&epsRaw, &c.Source, &c.SourceRef, &c.Version, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		if len(epsRaw) > 0 {
			_ = json.Unmarshal(epsRaw, &c.Endpoints)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListClusters(ctx context.Context) ([]domain.Cluster, error) {
	return queryClusters(ctx, s.db)
}

func (s *Store) GetCluster(ctx context.Context, name string) (*domain.Cluster, error) {
	var c domain.Cluster
	var epsRaw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT name, discovery_type, eds_service_name, lb_policy, connect_timeout_ms, max_connections,
		       max_requests_per_conn, tls_enabled, tls_sni, COALESCE(tls_client_cert_secret,''), COALESCE(tls_validation_secret,''),
		       ai_provider, ai_base_url, ai_api_style, ai_supports_streaming, endpoints_json,
		       source, source_ref, version, created_at, updated_at
		FROM clusters WHERE name = $1
	`, name).Scan(&c.Name, &c.DiscoveryType, &c.EDSServiceName, &c.LBPolicy, &c.ConnectTimeoutMs,
		&c.MaxConnections, &c.MaxRequestsPerConn, &c.TLSEnabled, &c.TLSSNI, &c.TLSClientCertSecret,
		&c.TLSValidationSecret, &c.AIProvider, &c.AIBaseURL, &c.AIAPIStyle, &c.AISupportsStreaming,
		&epsRaw, &c.Source, &c.SourceRef, &c.Version, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(epsRaw) > 0 {
		_ = json.Unmarshal(epsRaw, &c.Endpoints)
	}
	return &c, nil
}

func (s *Store) UpsertCluster(ctx context.Context, c domain.Cluster, actor string) (*domain.Cluster, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if c.Source == "" {
		c.Source = "UI_API"
	}
	epsJSON, _ := json.Marshal(c.Endpoints)
	err = tx.QueryRowContext(ctx, `
		INSERT INTO clusters (
			name, discovery_type, eds_service_name, lb_policy, connect_timeout_ms, max_connections,
			max_requests_per_conn, tls_enabled, tls_sni, tls_client_cert_secret, tls_validation_secret,
			ai_provider, ai_base_url, ai_api_style, ai_supports_streaming, endpoints_json, source, source_ref, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,1)
		ON CONFLICT (name) DO UPDATE SET
			discovery_type = EXCLUDED.discovery_type,
			eds_service_name = EXCLUDED.eds_service_name,
			lb_policy = EXCLUDED.lb_policy,
			connect_timeout_ms = EXCLUDED.connect_timeout_ms,
			max_connections = EXCLUDED.max_connections,
			max_requests_per_conn = EXCLUDED.max_requests_per_conn,
			tls_enabled = EXCLUDED.tls_enabled,
			tls_sni = EXCLUDED.tls_sni,
			tls_client_cert_secret = EXCLUDED.tls_client_cert_secret,
			tls_validation_secret = EXCLUDED.tls_validation_secret,
			ai_provider = EXCLUDED.ai_provider,
			ai_base_url = EXCLUDED.ai_base_url,
			ai_api_style = EXCLUDED.ai_api_style,
			ai_supports_streaming = EXCLUDED.ai_supports_streaming,
			endpoints_json = EXCLUDED.endpoints_json,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = clusters.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, c.Name, c.DiscoveryType, c.EDSServiceName, c.LBPolicy, c.ConnectTimeoutMs, c.MaxConnections,
		c.MaxRequestsPerConn, c.TLSEnabled, c.TLSSNI, nullableStr(c.TLSClientCertSecret), nullableStr(c.TLSValidationSecret),
		c.AIProvider, c.AIBaseURL, c.AIAPIStyle, c.AISupportsStreaming, string(epsJSON), c.Source, c.SourceRef).
		Scan(&c.Version, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, c.Source, "upsert cluster "+c.Name); err != nil {
		return nil, err
	}
	return &c, tx.Commit()
}

func (s *Store) DeleteCluster(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM clusters WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete cluster "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- ProviderPools ---

func queryPools(ctx context.Context, q queryable) ([]domain.ProviderPool, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT name, selection, targets_json, cooldown_json, source, source_ref, version, created_at, updated_at
		FROM provider_pools ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ProviderPool
	for rows.Next() {
		var p domain.ProviderPool
		var targetsRaw, cdRaw []byte
		if err := rows.Scan(&p.Name, &p.Selection, &targetsRaw, &cdRaw, &p.Source, &p.SourceRef, &p.Version, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(targetsRaw, &p.Targets)
		if len(cdRaw) > 0 && string(cdRaw) != "null" {
			var cd domain.CooldownConfig
			if json.Unmarshal(cdRaw, &cd) == nil {
				p.Cooldown = &cd
			}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListProviderPools(ctx context.Context) ([]domain.ProviderPool, error) {
	return queryPools(ctx, s.db)
}

func (s *Store) GetProviderPool(ctx context.Context, name string) (*domain.ProviderPool, error) {
	var p domain.ProviderPool
	var targetsRaw, cdRaw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT name, selection, targets_json, cooldown_json, source, source_ref, version, created_at, updated_at
		FROM provider_pools WHERE name = $1
	`, name).Scan(&p.Name, &p.Selection, &targetsRaw, &cdRaw, &p.Source, &p.SourceRef, &p.Version, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(targetsRaw, &p.Targets)
	if len(cdRaw) > 0 && string(cdRaw) != "null" {
		var cd domain.CooldownConfig
		if json.Unmarshal(cdRaw, &cd) == nil {
			p.Cooldown = &cd
		}
	}
	return &p, nil
}

func (s *Store) UpsertProviderPool(ctx context.Context, p domain.ProviderPool, actor string) (*domain.ProviderPool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if p.Source == "" {
		p.Source = "UI_API"
	}
	targetsJSON, _ := json.Marshal(p.Targets)
	var cdJSON []byte
	if p.Cooldown != nil {
		cdJSON, _ = json.Marshal(p.Cooldown)
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO provider_pools (name, selection, targets_json, cooldown_json, source, source_ref, version)
		VALUES ($1,$2,$3,$4,$5,$6,1)
		ON CONFLICT (name) DO UPDATE SET
			selection = EXCLUDED.selection,
			targets_json = EXCLUDED.targets_json,
			cooldown_json = EXCLUDED.cooldown_json,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = provider_pools.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, p.Name, p.Selection, string(targetsJSON), nullableStr(string(cdJSON)), p.Source, p.SourceRef).
		Scan(&p.Version, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, p.Source, "upsert provider_pool "+p.Name); err != nil {
		return nil, err
	}
	return &p, tx.Commit()
}

func (s *Store) DeleteProviderPool(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM provider_pools WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete provider_pool "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- FallbackPolicies ---

func queryFallbacks(ctx context.Context, q queryable) ([]domain.FallbackPolicy, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT name, triggers, target_refs, max_attempts, total_timeout_ms, per_try_timeout_ms,
		       respect_retry_after, max_retry_after_ms, allow_retry_non_idempotent, retriable_status_codes,
		       source, source_ref, version, created_at, updated_at
		FROM fallback_policies ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.FallbackPolicy
	for rows.Next() {
		var f domain.FallbackPolicy
		var tt, pt, mr sql.NullInt64
		var triggers, targetRefs pgTextArray
		var codes pgInt32Array
		if err := rows.Scan(&f.Name, &triggers, &targetRefs, &f.MaxAttempts, &tt, &pt,
			&f.RespectRetryAfter, &mr, &f.AllowRetryNonIdempotent, &codes,
			&f.Source, &f.SourceRef, &f.Version, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, err
		}
		f.Triggers = []string(triggers)
		f.TargetRefs = []string(targetRefs)
		if tt.Valid {
			v := tt.Int64
			f.TotalTimeoutMs = &v
		}
		if pt.Valid {
			v := pt.Int64
			f.PerTryTimeoutMs = &v
		}
		if mr.Valid {
			v := mr.Int64
			f.MaxRetryAfterMs = &v
		}
		for _, c := range codes {
			f.RetriableStatusCodes = append(f.RetriableStatusCodes, uint32(c))
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) ListFallbackPolicies(ctx context.Context) ([]domain.FallbackPolicy, error) {
	return queryFallbacks(ctx, s.db)
}

func (s *Store) GetFallbackPolicy(ctx context.Context, name string) (*domain.FallbackPolicy, error) {
	var f domain.FallbackPolicy
	var tt, pt, mr sql.NullInt64
	var triggers, targetRefs pgTextArray
	var codes pgInt32Array
	err := s.db.QueryRowContext(ctx, `
		SELECT name, triggers, target_refs, max_attempts, total_timeout_ms, per_try_timeout_ms,
		       respect_retry_after, max_retry_after_ms, allow_retry_non_idempotent, retriable_status_codes,
		       source, source_ref, version, created_at, updated_at
		FROM fallback_policies WHERE name = $1
	`, name).Scan(&f.Name, &triggers, &targetRefs, &f.MaxAttempts, &tt, &pt,
		&f.RespectRetryAfter, &mr, &f.AllowRetryNonIdempotent, &codes,
		&f.Source, &f.SourceRef, &f.Version, &f.CreatedAt, &f.UpdatedAt)
	f.Triggers = []string(triggers)
	f.TargetRefs = []string(targetRefs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if tt.Valid {
		v := tt.Int64
		f.TotalTimeoutMs = &v
	}
	if pt.Valid {
		v := pt.Int64
		f.PerTryTimeoutMs = &v
	}
	if mr.Valid {
		v := mr.Int64
		f.MaxRetryAfterMs = &v
	}
	for _, c := range codes {
		f.RetriableStatusCodes = append(f.RetriableStatusCodes, uint32(c))
	}
	return &f, nil
}

func (s *Store) UpsertFallbackPolicy(ctx context.Context, f domain.FallbackPolicy, actor string) (*domain.FallbackPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if f.Source == "" {
		f.Source = "UI_API"
	}
	codes := make([]int32, 0, len(f.RetriableStatusCodes))
	for _, c := range f.RetriableStatusCodes {
		codes = append(codes, int32(c))
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO fallback_policies (
			name, triggers, target_refs, max_attempts, total_timeout_ms, per_try_timeout_ms,
			respect_retry_after, max_retry_after_ms, allow_retry_non_idempotent, retriable_status_codes,
			source, source_ref, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,1)
		ON CONFLICT (name) DO UPDATE SET
			triggers = EXCLUDED.triggers,
			target_refs = EXCLUDED.target_refs,
			max_attempts = EXCLUDED.max_attempts,
			total_timeout_ms = EXCLUDED.total_timeout_ms,
			per_try_timeout_ms = EXCLUDED.per_try_timeout_ms,
			respect_retry_after = EXCLUDED.respect_retry_after,
			max_retry_after_ms = EXCLUDED.max_retry_after_ms,
			allow_retry_non_idempotent = EXCLUDED.allow_retry_non_idempotent,
			retriable_status_codes = EXCLUDED.retriable_status_codes,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = fallback_policies.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, f.Name, nonNilStrings(f.Triggers), nonNilStrings(f.TargetRefs), f.MaxAttempts, f.TotalTimeoutMs, f.PerTryTimeoutMs,
		f.RespectRetryAfter, f.MaxRetryAfterMs, f.AllowRetryNonIdempotent, codes, f.Source, f.SourceRef).
		Scan(&f.Version, &f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, f.Source, "upsert fallback_policy "+f.Name); err != nil {
		return nil, err
	}
	return &f, tx.Commit()
}

func (s *Store) DeleteFallbackPolicy(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM fallback_policies WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete fallback_policy "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- RateLimitPolicies ---

func queryRateLimits(ctx context.Context, q queryable) ([]domain.RateLimitPolicy, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT name, qpm, burst, tpm, concurrency, failure_mode, operation_timeout_ms,
		       estimation, backend, model_match_json, COALESCE(enforcement_mode,'ENFORCEMENT_ENFORCE'),
		       source, source_ref, version, created_at, updated_at
		FROM rate_limit_policies ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.RateLimitPolicy
	for rows.Next() {
		var r domain.RateLimitPolicy
		var qpm, burst, tpm, opMs sql.NullInt64
		var conc sql.NullInt32
		var mmRaw []byte
		if err := rows.Scan(&r.Name, &qpm, &burst, &tpm, &conc, &r.FailureMode, &opMs,
			&r.Estimation, &r.Backend, &mmRaw, &r.EnforcementMode, &r.Source, &r.SourceRef, &r.Version, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		if qpm.Valid {
			v := uint64(qpm.Int64)
			r.QPM = &v
		}
		if burst.Valid {
			v := uint64(burst.Int64)
			r.Burst = &v
		}
		if tpm.Valid {
			v := uint64(tpm.Int64)
			r.TPM = &v
		}
		if conc.Valid {
			v := uint32(conc.Int32)
			r.Concurrency = &v
		}
		if opMs.Valid {
			v := opMs.Int64
			r.OperationTimeoutMs = &v
		}
		if len(mmRaw) > 0 && string(mmRaw) != "null" {
			var mm domain.ModelMatch
			if json.Unmarshal(mmRaw, &mm) == nil {
				r.ModelMatch = &mm
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListRateLimitPolicies(ctx context.Context) ([]domain.RateLimitPolicy, error) {
	return queryRateLimits(ctx, s.db)
}

func (s *Store) GetRateLimitPolicy(ctx context.Context, name string) (*domain.RateLimitPolicy, error) {
	var r domain.RateLimitPolicy
	var qpm, burst, tpm, opMs sql.NullInt64
	var conc sql.NullInt32
	var mmRaw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT name, qpm, burst, tpm, concurrency, failure_mode, operation_timeout_ms,
		       estimation, backend, model_match_json, COALESCE(enforcement_mode,'ENFORCEMENT_ENFORCE'),
		       source, source_ref, version, created_at, updated_at
		FROM rate_limit_policies WHERE name = $1
	`, name).Scan(&r.Name, &qpm, &burst, &tpm, &conc, &r.FailureMode, &opMs,
		&r.Estimation, &r.Backend, &mmRaw, &r.EnforcementMode, &r.Source, &r.SourceRef, &r.Version, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if qpm.Valid {
		v := uint64(qpm.Int64)
		r.QPM = &v
	}
	if burst.Valid {
		v := uint64(burst.Int64)
		r.Burst = &v
	}
	if tpm.Valid {
		v := uint64(tpm.Int64)
		r.TPM = &v
	}
	if conc.Valid {
		v := uint32(conc.Int32)
		r.Concurrency = &v
	}
	if opMs.Valid {
		v := opMs.Int64
		r.OperationTimeoutMs = &v
	}
	if len(mmRaw) > 0 && string(mmRaw) != "null" {
		var mm domain.ModelMatch
		if json.Unmarshal(mmRaw, &mm) == nil {
			r.ModelMatch = &mm
		}
	}
	return &r, nil
}

func (s *Store) UpsertRateLimitPolicy(ctx context.Context, r domain.RateLimitPolicy, actor string) (*domain.RateLimitPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if r.Source == "" {
		r.Source = "UI_API"
	}
	if r.EnforcementMode == "" {
		r.EnforcementMode = "ENFORCEMENT_ENFORCE"
	}
	var mmJSON []byte
	if r.ModelMatch != nil {
		mmJSON, _ = json.Marshal(r.ModelMatch)
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO rate_limit_policies (
			name, qpm, burst, tpm, concurrency, failure_mode, operation_timeout_ms, estimation, backend, model_match_json, enforcement_mode, source, source_ref, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,1)
		ON CONFLICT (name) DO UPDATE SET
			qpm = EXCLUDED.qpm,
			burst = EXCLUDED.burst,
			tpm = EXCLUDED.tpm,
			concurrency = EXCLUDED.concurrency,
			failure_mode = EXCLUDED.failure_mode,
			operation_timeout_ms = EXCLUDED.operation_timeout_ms,
			estimation = EXCLUDED.estimation,
			backend = EXCLUDED.backend,
			model_match_json = EXCLUDED.model_match_json,
			enforcement_mode = EXCLUDED.enforcement_mode,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = rate_limit_policies.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, r.Name, r.QPM, r.Burst, r.TPM, r.Concurrency, r.FailureMode, r.OperationTimeoutMs, r.Estimation, r.Backend,
		nullableStr(string(mmJSON)), r.EnforcementMode, r.Source, r.SourceRef).
		Scan(&r.Version, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, r.Source, "upsert rate_limit_policy "+r.Name); err != nil {
		return nil, err
	}
	return &r, tx.Commit()
}

func (s *Store) DeleteRateLimitPolicy(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM rate_limit_policies WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete rate_limit_policy "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- QuotaPolicies ---

func queryQuotas(ctx context.Context, q queryable) ([]domain.QuotaPolicy, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT name, period, timezone, unit, currency, hard_limit, soft_limit, max_reservation,
		       failure_mode, COALESCE(enforcement_mode,'ENFORCEMENT_ENFORCE'),
		       allow_bounded_overdraft_on_failure, total_overdraft_budget,
		       source, source_ref, version, created_at, updated_at
		FROM quota_policies ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.QuotaPolicy
	for rows.Next() {
		var qp domain.QuotaPolicy
		var soft, overdraft sql.NullInt64
		if err := rows.Scan(&qp.Name, &qp.Period, &qp.Timezone, &qp.Unit, &qp.Currency, &qp.HardLimit,
			&soft, &qp.MaxReservation, &qp.FailureMode, &qp.EnforcementMode,
			&qp.AllowBoundedOverdraftOnFailure, &overdraft,
			&qp.Source, &qp.SourceRef, &qp.Version, &qp.CreatedAt, &qp.UpdatedAt); err != nil {
			return nil, err
		}
		if soft.Valid {
			v := uint64(soft.Int64)
			qp.SoftLimit = &v
		}
		if overdraft.Valid {
			v := uint64(overdraft.Int64)
			qp.TotalOverdraftBudget = &v
		}
		out = append(out, qp)
	}
	return out, rows.Err()
}

func (s *Store) ListQuotaPolicies(ctx context.Context) ([]domain.QuotaPolicy, error) {
	return queryQuotas(ctx, s.db)
}

func (s *Store) GetQuotaPolicy(ctx context.Context, name string) (*domain.QuotaPolicy, error) {
	var qp domain.QuotaPolicy
	var soft, overdraft sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT name, period, timezone, unit, currency, hard_limit, soft_limit, max_reservation,
		       failure_mode, COALESCE(enforcement_mode,'ENFORCEMENT_ENFORCE'),
		       allow_bounded_overdraft_on_failure, total_overdraft_budget,
		       source, source_ref, version, created_at, updated_at
		FROM quota_policies WHERE name = $1
	`, name).Scan(&qp.Name, &qp.Period, &qp.Timezone, &qp.Unit, &qp.Currency, &qp.HardLimit,
		&soft, &qp.MaxReservation, &qp.FailureMode, &qp.EnforcementMode,
		&qp.AllowBoundedOverdraftOnFailure, &overdraft,
		&qp.Source, &qp.SourceRef, &qp.Version, &qp.CreatedAt, &qp.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if soft.Valid {
		v := uint64(soft.Int64)
		qp.SoftLimit = &v
	}
	if overdraft.Valid {
		v := uint64(overdraft.Int64)
		qp.TotalOverdraftBudget = &v
	}
	return &qp, nil
}

func (s *Store) UpsertQuotaPolicy(ctx context.Context, qp domain.QuotaPolicy, actor string) (*domain.QuotaPolicy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if qp.Source == "" {
		qp.Source = "UI_API"
	}
	if qp.EnforcementMode == "" {
		qp.EnforcementMode = "ENFORCEMENT_ENFORCE"
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO quota_policies (
			name, period, timezone, unit, currency, hard_limit, soft_limit, max_reservation,
			failure_mode, enforcement_mode, allow_bounded_overdraft_on_failure, total_overdraft_budget,
			source, source_ref, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,1)
		ON CONFLICT (name) DO UPDATE SET
			period = EXCLUDED.period,
			timezone = EXCLUDED.timezone,
			unit = EXCLUDED.unit,
			currency = EXCLUDED.currency,
			hard_limit = EXCLUDED.hard_limit,
			soft_limit = EXCLUDED.soft_limit,
			max_reservation = EXCLUDED.max_reservation,
			failure_mode = EXCLUDED.failure_mode,
			enforcement_mode = EXCLUDED.enforcement_mode,
			allow_bounded_overdraft_on_failure = EXCLUDED.allow_bounded_overdraft_on_failure,
			total_overdraft_budget = EXCLUDED.total_overdraft_budget,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = quota_policies.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, qp.Name, qp.Period, qp.Timezone, qp.Unit, qp.Currency, qp.HardLimit, qp.SoftLimit, qp.MaxReservation,
		qp.FailureMode, qp.EnforcementMode, qp.AllowBoundedOverdraftOnFailure, qp.TotalOverdraftBudget,
		qp.Source, qp.SourceRef).
		Scan(&qp.Version, &qp.CreatedAt, &qp.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, qp.Source, "upsert quota_policy "+qp.Name); err != nil {
		return nil, err
	}
	return &qp, tx.Commit()
}

func (s *Store) DeleteQuotaPolicy(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM quota_policies WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete quota_policy "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- RouteConfigs ---

func queryRoutes(ctx context.Context, q queryable) ([]domain.RouteConfig, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT name, virtual_hosts_json, source, source_ref, version, created_at, updated_at
		FROM route_configs ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.RouteConfig
	for rows.Next() {
		var r domain.RouteConfig
		var vhRaw []byte
		if err := rows.Scan(&r.Name, &vhRaw, &r.Source, &r.SourceRef, &r.Version, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(vhRaw, &r.VirtualHosts)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListRouteConfigs(ctx context.Context) ([]domain.RouteConfig, error) {
	return queryRoutes(ctx, s.db)
}

func (s *Store) GetRouteConfig(ctx context.Context, name string) (*domain.RouteConfig, error) {
	var r domain.RouteConfig
	var vhRaw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT name, virtual_hosts_json, source, source_ref, version, created_at, updated_at
		FROM route_configs WHERE name = $1
	`, name).Scan(&r.Name, &vhRaw, &r.Source, &r.SourceRef, &r.Version, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(vhRaw, &r.VirtualHosts)
	return &r, nil
}

func (s *Store) UpsertRouteConfig(ctx context.Context, r domain.RouteConfig, actor string) (*domain.RouteConfig, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if r.Source == "" {
		r.Source = "UI_API"
	}
	vhJSON, _ := json.Marshal(r.VirtualHosts)
	err = tx.QueryRowContext(ctx, `
		INSERT INTO route_configs (name, virtual_hosts_json, source, source_ref, version)
		VALUES ($1,$2,$3,$4,1)
		ON CONFLICT (name) DO UPDATE SET
			virtual_hosts_json = EXCLUDED.virtual_hosts_json,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = route_configs.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, r.Name, string(vhJSON), r.Source, r.SourceRef).
		Scan(&r.Version, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, r.Source, "upsert route_config "+r.Name); err != nil {
		return nil, err
	}
	return &r, tx.Commit()
}

func (s *Store) DeleteRouteConfig(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM route_configs WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete route_config "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Listeners ---

func queryListeners(ctx context.Context, q queryable) ([]domain.Listener, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT name, address, port, protocol, route_config_name, server_names,
		       COALESCE(tls_cert_secret, ''), COALESCE(client_ca_secret, ''),
		       require_client_cert, enable_ai_gateway, request_timeout_ms, idle_timeout_ms,
		       max_concurrent_connections, source, source_ref, version, created_at, updated_at
		FROM listeners ORDER BY name
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []domain.Listener
	for rows.Next() {
		var l domain.Listener
		var port int32
		var enableAI bool
		if err := rows.Scan(&l.Name, &l.Address, &port, &l.Protocol, &l.RouteConfigName, (*pgTextArray)(&l.ServerNames),
			&l.TLSCertSecret, &l.ClientCASecret, &l.RequireClientCert, &enableAI,
			&l.RequestTimeoutMs, &l.IdleTimeoutMs, &l.MaxConcurrentConnections,
			&l.Source, &l.SourceRef, &l.Version, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		if port > 0 {
			l.Port = uint32(port)
		}
		l.EnableAIGateway = &enableAI
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) ListListeners(ctx context.Context) ([]domain.Listener, error) {
	return queryListeners(ctx, s.db)
}

func (s *Store) GetListener(ctx context.Context, name string) (*domain.Listener, error) {
	var l domain.Listener
	var port int32
	var enableAI bool
	err := s.db.QueryRowContext(ctx, `
		SELECT name, address, port, protocol, route_config_name, server_names,
		       COALESCE(tls_cert_secret, ''), COALESCE(client_ca_secret, ''),
		       require_client_cert, enable_ai_gateway, request_timeout_ms, idle_timeout_ms,
		       max_concurrent_connections, source, source_ref, version, created_at, updated_at
		FROM listeners WHERE name = $1
	`, name).Scan(&l.Name, &l.Address, &port, &l.Protocol, &l.RouteConfigName, (*pgTextArray)(&l.ServerNames),
		&l.TLSCertSecret, &l.ClientCASecret, &l.RequireClientCert, &enableAI,
		&l.RequestTimeoutMs, &l.IdleTimeoutMs, &l.MaxConcurrentConnections,
		&l.Source, &l.SourceRef, &l.Version, &l.CreatedAt, &l.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if port > 0 {
		l.Port = uint32(port)
	}
	l.EnableAIGateway = &enableAI
	return &l, nil
}

func (s *Store) UpsertListener(ctx context.Context, l domain.Listener, actor string) (*domain.Listener, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if l.Address == "" {
		l.Address = "0.0.0.0"
	}
	if l.Protocol == "" {
		l.Protocol = "HTTP"
	}
	if l.Source == "" {
		l.Source = "UI_API"
	}
	enableAI := true
	if l.EnableAIGateway != nil {
		enableAI = *l.EnableAIGateway
	}
	l.EnableAIGateway = &enableAI
	err = tx.QueryRowContext(ctx, `
		INSERT INTO listeners (
			name, address, port, protocol, route_config_name, server_names,
			tls_cert_secret, client_ca_secret, require_client_cert, enable_ai_gateway,
			request_timeout_ms, idle_timeout_ms, max_concurrent_connections, source, source_ref, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,1)
		ON CONFLICT (name) DO UPDATE SET
			address = EXCLUDED.address,
			port = EXCLUDED.port,
			protocol = EXCLUDED.protocol,
			route_config_name = EXCLUDED.route_config_name,
			server_names = EXCLUDED.server_names,
			tls_cert_secret = EXCLUDED.tls_cert_secret,
			client_ca_secret = EXCLUDED.client_ca_secret,
			require_client_cert = EXCLUDED.require_client_cert,
			enable_ai_gateway = EXCLUDED.enable_ai_gateway,
			request_timeout_ms = EXCLUDED.request_timeout_ms,
			idle_timeout_ms = EXCLUDED.idle_timeout_ms,
			max_concurrent_connections = EXCLUDED.max_concurrent_connections,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = listeners.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, l.Name, l.Address, int32(l.Port), l.Protocol, l.RouteConfigName, nonNilStrings(l.ServerNames),
		nullableStr(l.TLSCertSecret), nullableStr(l.ClientCASecret), l.RequireClientCert, enableAI,
		l.RequestTimeoutMs, l.IdleTimeoutMs, l.MaxConcurrentConnections, l.Source, l.SourceRef).
		Scan(&l.Version, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, l.Source, "upsert listener "+l.Name); err != nil {
		return nil, err
	}
	return &l, tx.Commit()
}

func (s *Store) DeleteListener(ctx context.Context, name, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM listeners WHERE name = $1`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete listener "+name); err != nil {
		return err
	}
	return tx.Commit()
}

// --- NodeGrants & SyncStatus ---

func queryNodeGrants(ctx context.Context, q queryable) ([]domain.NodeGrant, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT grant_id, peer_identity, allowed_node_ids, allowed_teams, allowed_clusters,
		       route_config_names, listener_secrets, description, source, source_ref, version, created_at, updated_at
		FROM node_grants ORDER BY grant_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.NodeGrant
	for rows.Next() {
		var g domain.NodeGrant
		var nodeIDs, teams, clusters, routes, secrets pgTextArray
		if err := rows.Scan(&g.GrantID, &g.PeerIdentity, &nodeIDs, &teams, &clusters,
			&routes, &secrets, &g.Description, &g.Source, &g.SourceRef, &g.Version, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		g.AllowedNodeIDs = []string(nodeIDs)
		g.AllowedTeams = []string(teams)
		g.AllowedClusters = []string(clusters)
		g.RouteConfigNames = []string(routes)
		g.ListenerSecrets = []string(secrets)
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) ListNodeGrants(ctx context.Context) ([]domain.NodeGrant, error) {
	return queryNodeGrants(ctx, s.db)
}

func (s *Store) GetNodeGrant(ctx context.Context, grantID string) (*domain.NodeGrant, error) {
	var g domain.NodeGrant
	var nodeIDs, teams, clusters, routes, secrets pgTextArray
	err := s.db.QueryRowContext(ctx, `
		SELECT grant_id, peer_identity, allowed_node_ids, allowed_teams, allowed_clusters,
		       route_config_names, listener_secrets, description, source, source_ref, version, created_at, updated_at
		FROM node_grants WHERE grant_id = $1
	`, grantID).Scan(&g.GrantID, &g.PeerIdentity, &nodeIDs, &teams, &clusters,
		&routes, &secrets, &g.Description, &g.Source, &g.SourceRef, &g.Version, &g.CreatedAt, &g.UpdatedAt)
	g.AllowedNodeIDs = []string(nodeIDs)
	g.AllowedTeams = []string(teams)
	g.AllowedClusters = []string(clusters)
	g.RouteConfigNames = []string(routes)
	g.ListenerSecrets = []string(secrets)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *Store) UpsertNodeGrant(ctx context.Context, g domain.NodeGrant, actor string) (*domain.NodeGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if g.Source == "" {
		g.Source = "UI_API"
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO node_grants (
			grant_id, peer_identity, allowed_node_ids, allowed_teams, allowed_clusters,
			route_config_names, listener_secrets, description, source, source_ref, version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1)
		ON CONFLICT (grant_id) DO UPDATE SET
			peer_identity = EXCLUDED.peer_identity,
			allowed_node_ids = EXCLUDED.allowed_node_ids,
			allowed_teams = EXCLUDED.allowed_teams,
			allowed_clusters = EXCLUDED.allowed_clusters,
			route_config_names = EXCLUDED.route_config_names,
			listener_secrets = EXCLUDED.listener_secrets,
			description = EXCLUDED.description,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = node_grants.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, g.GrantID, g.PeerIdentity, nonNilStrings(g.AllowedNodeIDs), nonNilStrings(g.AllowedTeams), nonNilStrings(g.AllowedClusters),
		nonNilStrings(g.RouteConfigNames), nonNilStrings(g.ListenerSecrets), g.Description, g.Source, g.SourceRef).
		Scan(&g.Version, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, g.Source, "upsert node_grant "+g.GrantID); err != nil {
		return nil, err
	}
	return &g, tx.Commit()
}

func (s *Store) DeleteNodeGrant(ctx context.Context, grantID, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM node_grants WHERE grant_id = $1`, grantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete node_grant "+grantID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UpsertNodeSyncStatus(ctx context.Context, st domain.NodeSyncStatus) error {
	tsJSON, _ := json.Marshal(st.TypeStates)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO node_sync_status (node_id, node_cluster, peer_identity, cp_instance_id, connected, type_states_json, last_seen_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (node_id) DO UPDATE SET
			node_cluster = EXCLUDED.node_cluster,
			peer_identity = EXCLUDED.peer_identity,
			cp_instance_id = EXCLUDED.cp_instance_id,
			connected = EXCLUDED.connected,
			type_states_json = EXCLUDED.type_states_json,
			last_seen_at = EXCLUDED.last_seen_at
	`, st.NodeID, st.NodeCluster, st.PeerIdentity, st.CPInstanceID, st.Connected, string(tsJSON), st.LastSeenAt)
	return err
}

func (s *Store) ListNodeSyncStatus(ctx context.Context) ([]domain.NodeSyncStatus, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT node_id, node_cluster, peer_identity, cp_instance_id, connected, type_states_json, last_seen_at
		FROM node_sync_status ORDER BY node_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.NodeSyncStatus
	for rows.Next() {
		var st domain.NodeSyncStatus
		var tsRaw []byte
		if err := rows.Scan(&st.NodeID, &st.NodeCluster, &st.PeerIdentity, &st.CPInstanceID, &st.Connected, &tsRaw, &st.LastSeenAt); err != nil {
			return nil, err
		}
		if len(tsRaw) > 0 {
			_ = json.Unmarshal(tsRaw, &st.TypeStates)
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// --- Users, API Tokens, Audit Logs & Rollback ---

func (s *Store) UpsertUser(ctx context.Context, u domain.CPUser) (*domain.CPUser, error) {
	if u.Status == "" {
		u.Status = "ACTIVE"
	}
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO cp_users (user_id, username, email, password_hash, oidc_subject, is_platform_admin, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (user_id) DO UPDATE SET
			email = EXCLUDED.email,
			password_hash = CASE WHEN EXCLUDED.password_hash = '' THEN cp_users.password_hash ELSE EXCLUDED.password_hash END,
			is_platform_admin = EXCLUDED.is_platform_admin,
			status = EXCLUDED.status,
			updated_at = NOW()
		RETURNING created_at, updated_at
	`, u.UserID, u.Username, u.Email, u.PasswordHash, nullableStr(u.OIDCSubject), u.IsPlatformAdmin, u.Status).
		Scan(&u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.PasswordHash = ""
	return &u, nil
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*domain.CPUser, error) {
	var u domain.CPUser
	err := s.db.QueryRowContext(ctx, `
		SELECT user_id, username, email, password_hash, COALESCE(oidc_subject,''), is_platform_admin, status, created_at, updated_at
		FROM cp_users WHERE username = $1
	`, username).Scan(&u.UserID, &u.Username, &u.Email, &u.PasswordHash, &u.OIDCSubject, &u.IsPlatformAdmin, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) GetUserByID(ctx context.Context, userID string) (*domain.CPUser, error) {
	var u domain.CPUser
	err := s.db.QueryRowContext(ctx, `
		SELECT user_id, username, email, password_hash, COALESCE(oidc_subject,''), is_platform_admin, status, created_at, updated_at
		FROM cp_users WHERE user_id = $1
	`, userID).Scan(&u.UserID, &u.Username, &u.Email, &u.PasswordHash, &u.OIDCSubject, &u.IsPlatformAdmin, &u.Status, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) ListUsers(ctx context.Context) ([]domain.CPUser, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, username, email, COALESCE(oidc_subject,''), is_platform_admin, status, created_at, updated_at
		FROM cp_users ORDER BY username
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.CPUser
	for rows.Next() {
		var u domain.CPUser
		if err := rows.Scan(&u.UserID, &u.Username, &u.Email, &u.OIDCSubject, &u.IsPlatformAdmin, &u.Status, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) ListUserTeamRoles(ctx context.Context, userID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT team_id, role FROM team_members WHERE user_id = $1 AND status = 'STATUS_ACTIVE'
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := make(map[string]string)
	for rows.Next() {
		var tid, role string
		if err := rows.Scan(&tid, &role); err != nil {
			return nil, err
		}
		roles[tid] = role
	}
	return roles, rows.Err()
}

func (s *Store) CreateAPIToken(ctx context.Context, tok domain.APIToken) (*domain.APIToken, error) {
	plain := tok.Token
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO cp_api_tokens (token_id, user_id, name, token_hash, scopes, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING created_at
	`, tok.TokenID, tok.UserID, tok.Name, tok.TokenHash, nonNilStrings(tok.Scopes), tok.ExpiresAt).Scan(&tok.CreatedAt)
	if err != nil {
		return nil, err
	}
	tok.TokenHash = nil
	tok.Token = plain
	return &tok, nil
}

func (s *Store) GetAPITokenByHash(ctx context.Context, hash []byte) (*domain.APIToken, error) {
	var tok domain.APIToken
	var exp, lastUsed, revoked sql.NullTime
	var scopes pgTextArray
	err := s.db.QueryRowContext(ctx, `
		SELECT token_id, user_id, name, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
		FROM cp_api_tokens WHERE token_hash = $1
	`, hash).Scan(&tok.TokenID, &tok.UserID, &tok.Name, &tok.TokenHash, &scopes, &exp, &lastUsed, &revoked, &tok.CreatedAt)
	tok.Scopes = []string(scopes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if exp.Valid {
		t := exp.Time
		tok.ExpiresAt = &t
	}
	if lastUsed.Valid {
		t := lastUsed.Time
		tok.LastUsedAt = &t
	}
	if revoked.Valid {
		t := revoked.Time
		tok.RevokedAt = &t
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE cp_api_tokens SET last_used_at = NOW() WHERE token_id = $1`, tok.TokenID)
	return &tok, nil
}

func (s *Store) ListAPITokens(ctx context.Context, userID string) ([]domain.APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT token_id, user_id, name, scopes, expires_at, last_used_at, revoked_at, created_at
		FROM cp_api_tokens WHERE ($1 = '' OR user_id = $1) ORDER BY created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.APIToken
	for rows.Next() {
		var tok domain.APIToken
		var exp, lastUsed, revoked sql.NullTime
		var scopes pgTextArray
		if err := rows.Scan(&tok.TokenID, &tok.UserID, &tok.Name, &scopes, &exp, &lastUsed, &revoked, &tok.CreatedAt); err != nil {
			return nil, err
		}
		tok.Scopes = []string(scopes)
		if exp.Valid {
			t := exp.Time
			tok.ExpiresAt = &t
		}
		if lastUsed.Valid {
			t := lastUsed.Time
			tok.LastUsedAt = &t
		}
		if revoked.Valid {
			t := revoked.Time
			tok.RevokedAt = &t
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

func (s *Store) RevokeAPIToken(ctx context.Context, tokenID, userID string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE cp_api_tokens SET revoked_at = NOW() WHERE token_id = $1 AND ($2 = '' OR user_id = $2) AND revoked_at IS NULL
	`, tokenID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) AppendAuditLog(ctx context.Context, entry domain.AuditLog) error {
	diffJSON, _ := json.Marshal(entry.DiffRedacted)
	if string(diffJSON) == "null" {
		diffJSON = []byte("{}")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (actor_user_id, actor_type, team_id, action, resource_type, resource_id, source_ip, diff_redacted, result)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
	`, entry.ActorUserID, entry.ActorType, entry.TeamID, entry.Action, entry.ResourceType, entry.ResourceID, entry.SourceIP, string(diffJSON), entry.Result)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, teamID string, limit int) ([]domain.AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT audit_id, occurred_at, actor_user_id, actor_type, team_id, action, resource_type, resource_id, source_ip, diff_redacted, result
		FROM audit_logs WHERE ($1 = '' OR team_id = $1) ORDER BY audit_id DESC LIMIT $2
	`, teamID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AuditLog
	for rows.Next() {
		var a domain.AuditLog
		var diffRaw []byte
		if err := rows.Scan(&a.AuditID, &a.OccurredAt, &a.ActorUserID, &a.ActorType, &a.TeamID, &a.Action,
			&a.ResourceType, &a.ResourceID, &a.SourceIP, &diffRaw, &a.Result); err != nil {
			return nil, err
		}
		if len(diffRaw) > 0 {
			_ = json.Unmarshal(diffRaw, &a.DiffRedacted)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) RollbackToRevision(ctx context.Context, revision int64, actor string) (int64, error) {
	var rawSnap sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT snapshot_bundle_json::text FROM config_revisions WHERE revision = $1`, revision).Scan(&rawSnap)
	if errors.Is(err, sql.ErrNoRows) || !rawSnap.Valid || strings.TrimSpace(rawSnap.String) == "" {
		return 0, fmt.Errorf("%w: revision %d snapshot not available", store.ErrNotFound, revision)
	}
	if err != nil {
		return 0, err
	}
	var snap pgSnapshotBundle
	if err := json.Unmarshal([]byte(rawSnap.String), &snap); err != nil {
		return 0, fmt.Errorf("decode revision %d snapshot: %w", revision, err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// Clear mutable config tables in FK-safe dependency order (preserving secrets, users, and secret-owned teams).
	for _, tbl := range []string{
		"listeners",
		"route_configs",
		"fallback_policies",
		"provider_pools",
		"virtual_keys",
		"team_members",
		"node_grants",
		"clusters",
		"rate_limit_policies",
		"quota_policies",
	} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+tbl); err != nil {
			return 0, fmt.Errorf("rollback clear %s: %w", tbl, err)
		}
	}

	// Re-insert/upsert teams without violating secrets.owner_team_id FK.
	teamIDs := make([]string, 0, len(snap.Teams))
	for _, t := range snap.Teams {
		teamIDs = append(teamIDs, t.TeamID)
		prio := t.Priority
		if prio == "" {
			prio = "PRIORITY_P1_NORMAL"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO teams (team_id, display_name, status, priority, rate_limit_policies, quota_policies, source, source_ref, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (team_id) DO UPDATE SET
				display_name = EXCLUDED.display_name,
				status = EXCLUDED.status,
				priority = EXCLUDED.priority,
				rate_limit_policies = EXCLUDED.rate_limit_policies,
				quota_policies = EXCLUDED.quota_policies,
				source = EXCLUDED.source,
				source_ref = EXCLUDED.source_ref,
				version = EXCLUDED.version,
				updated_at = NOW()
		`, t.TeamID, t.DisplayName, t.Status, prio, nonNilStrings(t.RateLimitPolicies), nonNilStrings(t.QuotaPolicies), defaultSource(t.Source), t.SourceRef, max(int64(1), t.Version)); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM teams
		WHERE NOT (team_id = ANY($1))
		  AND team_id NOT IN (SELECT DISTINCT owner_team_id FROM secrets WHERE owner_team_id IS NOT NULL)
	`, nonNilStrings(teamIDs)); err != nil {
		return 0, fmt.Errorf("rollback prune teams: %w", err)
	}
	for _, m := range snap.TeamMembers {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO team_members (team_id, member_id, user_id, role, status, rate_limit_policies, quota_policies, source, source_ref, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		`, m.TeamID, m.MemberID, m.UserID, m.Role, m.Status, nonNilStrings(m.RateLimitPolicies), nonNilStrings(m.QuotaPolicies), defaultSource(m.Source), m.SourceRef, max(int64(1), m.Version)); err != nil {
			return 0, err
		}
	}
	for _, rl := range snap.RateLimitPolicies {
		var mmJSON []byte
		if rl.ModelMatch != nil {
			mmJSON, _ = json.Marshal(rl.ModelMatch)
		}
		enf := rl.EnforcementMode
		if enf == "" {
			enf = "ENFORCEMENT_ENFORCE"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rate_limit_policies (name, qpm, burst, tpm, concurrency, failure_mode, operation_timeout_ms, estimation, backend, model_match_json, enforcement_mode, source, source_ref, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		`, rl.Name, rl.QPM, rl.Burst, rl.TPM, rl.Concurrency, rl.FailureMode, rl.OperationTimeoutMs, rl.Estimation, rl.Backend, nullableStr(string(mmJSON)), enf, defaultSource(rl.Source), rl.SourceRef, max(int64(1), rl.Version)); err != nil {
			return 0, err
		}
	}
	for _, qp := range snap.QuotaPolicies {
		enf := qp.EnforcementMode
		if enf == "" {
			enf = "ENFORCEMENT_ENFORCE"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO quota_policies (name, period, timezone, unit, currency, hard_limit, soft_limit, max_reservation, failure_mode, enforcement_mode, allow_bounded_overdraft_on_failure, total_overdraft_budget, source, source_ref, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		`, qp.Name, qp.Period, qp.Timezone, qp.Unit, qp.Currency, qp.HardLimit, qp.SoftLimit, qp.MaxReservation, qp.FailureMode, enf, qp.AllowBoundedOverdraftOnFailure, qp.TotalOverdraftBudget, defaultSource(qp.Source), qp.SourceRef, max(int64(1), qp.Version)); err != nil {
			return 0, err
		}
	}
	for _, c := range snap.Clusters {
		epJSON, _ := json.Marshal(c.Endpoints)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO clusters (name, discovery_type, eds_service_name, lb_policy, connect_timeout_ms, max_connections, max_requests_per_conn, tls_enabled, tls_sni, tls_client_cert_secret, tls_validation_secret, ai_provider, ai_base_url, ai_api_style, ai_supports_streaming, endpoints_json, source, source_ref, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::jsonb,$17,$18,$19)
		`, c.Name, c.DiscoveryType, c.EDSServiceName, c.LBPolicy, c.ConnectTimeoutMs, c.MaxConnections, c.MaxRequestsPerConn, c.TLSEnabled, c.TLSSNI, nullableStr(c.TLSClientCertSecret), nullableStr(c.TLSValidationSecret), c.AIProvider, c.AIBaseURL, c.AIAPIStyle, c.AISupportsStreaming, string(epJSON), defaultSource(c.Source), c.SourceRef, max(int64(1), c.Version)); err != nil {
			return 0, err
		}
	}
	for _, vk := range snap.VirtualKeys {
		digest := vk.VerifierDigest
		if len(digest) != 32 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO virtual_keys (key_id, display_name, team_id, member_id, status, verifier_algorithm, verifier_version, verifier_secret_name, verifier_digest, allowed_models, allowed_routes, rate_limit_policies, priority_override, lifetime_budget_micros, expires_at, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		`, vk.KeyID, vk.DisplayName, vk.TeamID, vk.MemberID, vk.Status, vk.VerifierAlgorithm, vk.VerifierVersion, vk.VerifierSecretName, digest, nonNilStrings(vk.AllowedModels), nonNilStrings(vk.AllowedRoutes), nonNilStrings(vk.RateLimitPolicies), vk.PriorityOverride, vk.LifetimeBudgetMicros, vk.ExpiresAt, max(int64(1), vk.Version)); err != nil {
			return 0, err
		}
	}
	for _, p := range snap.ProviderPools {
		tJSON, _ := json.Marshal(p.Targets)
		var cdArg any
		if p.Cooldown != nil {
			b, _ := json.Marshal(p.Cooldown)
			cdArg = string(b)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO provider_pools (name, selection, targets_json, cooldown_json, source, source_ref, version)
			VALUES ($1,$2,$3::jsonb,$4::jsonb,$5,$6,$7)
		`, p.Name, p.Selection, string(tJSON), cdArg, defaultSource(p.Source), p.SourceRef, max(int64(1), p.Version)); err != nil {
			return 0, err
		}
	}
	for _, f := range snap.FallbackPolicies {
		codes := make([]int32, 0, len(f.RetriableStatusCodes))
		for _, c := range f.RetriableStatusCodes {
			codes = append(codes, int32(c))
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO fallback_policies (name, triggers, target_refs, max_attempts, total_timeout_ms, per_try_timeout_ms, respect_retry_after, max_retry_after_ms, allow_retry_non_idempotent, retriable_status_codes, source, source_ref, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		`, f.Name, nonNilStrings(f.Triggers), nonNilStrings(f.TargetRefs), f.MaxAttempts, f.TotalTimeoutMs, f.PerTryTimeoutMs, f.RespectRetryAfter, f.MaxRetryAfterMs, f.AllowRetryNonIdempotent, codes, defaultSource(f.Source), f.SourceRef, max(int64(1), f.Version)); err != nil {
			return 0, err
		}
	}
	for _, rc := range snap.RouteConfigs {
		vhJSON, _ := json.Marshal(rc.VirtualHosts)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_configs (name, virtual_hosts_json, source, source_ref, version)
			VALUES ($1,$2::jsonb,$3,$4,$5)
		`, rc.Name, string(vhJSON), defaultSource(rc.Source), rc.SourceRef, max(int64(1), rc.Version)); err != nil {
			return 0, err
		}
	}
	for _, l := range snap.Listeners {
		enableAI := true
		if l.EnableAIGateway != nil {
			enableAI = *l.EnableAIGateway
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO listeners (
				name, address, port, protocol, route_config_name, server_names,
				tls_cert_secret, client_ca_secret, require_client_cert, enable_ai_gateway,
				request_timeout_ms, idle_timeout_ms, max_concurrent_connections, source, source_ref, version
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		`, l.Name, l.Address, int32(l.Port), l.Protocol, l.RouteConfigName, nonNilStrings(l.ServerNames),
			nullableStr(l.TLSCertSecret), nullableStr(l.ClientCASecret), l.RequireClientCert, enableAI,
			l.RequestTimeoutMs, l.IdleTimeoutMs, l.MaxConcurrentConnections, defaultSource(l.Source), l.SourceRef, max(int64(1), l.Version)); err != nil {
			return 0, err
		}
	}
	for _, g := range snap.NodeGrants {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO node_grants (grant_id, peer_identity, allowed_node_ids, allowed_teams, allowed_clusters, route_config_names, listener_secrets, description, source, source_ref, version)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		`, g.GrantID, g.PeerIdentity, nonNilStrings(g.AllowedNodeIDs), nonNilStrings(g.AllowedTeams), nonNilStrings(g.AllowedClusters), nonNilStrings(g.RouteConfigNames), nonNilStrings(g.ListenerSecrets), g.Description, defaultSource(g.Source), g.SourceRef, max(int64(1), g.Version)); err != nil {
			return 0, err
		}
	}

	newRev, err := bumpRevisionTx(ctx, tx, actor, "ROLLBACK", fmt.Sprintf("rollback to revision %d", revision))
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return newRev, nil
}

func defaultSource(s string) string {
	if s == "" {
		return "UI_API"
	}
	return s
}
