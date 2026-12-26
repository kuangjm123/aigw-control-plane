package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-voy/pkg/routegroup"

	"aigw-control-plane/internal/store"
)

func routeGroupKey(teamID, id string) string {
	t := strings.TrimSpace(teamID)
	i := strings.TrimSpace(id)
	if t == "" {
		return i
	}
	return t + "/" + i
}

func queryRouteGroups(ctx context.Context, q queryable, teamID string) ([]routegroup.Group, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, team_id, spec_json, source, source_ref, version, created_at, updated_at
		FROM route_groups
		WHERE ($1 = '' OR team_id = '' OR team_id = $1)
		ORDER BY team_id ASC, id ASC
	`, strings.TrimSpace(teamID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []routegroup.Group
	for rows.Next() {
		var (
			id, tid, src, srcRef string
			specRaw              []byte
			ver                  int64
			createdAt, updatedAt time.Time
		)
		if err := rows.Scan(&id, &tid, &specRaw, &src, &srcRef, &ver, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		var g routegroup.Group
		if err := json.Unmarshal(specRaw, &g); err != nil {
			return nil, fmt.Errorf("decode route_group %q: %w", id, err)
		}
		g.ID = id
		g.TeamID = tid
		g.Source = src
		g.SourceRef = srcRef
		g.Version = ver
		g.CreatedAt = createdAt
		g.UpdatedAt = updatedAt
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) ListRouteGroups(ctx context.Context, teamID string) ([]routegroup.Group, error) {
	return queryRouteGroups(ctx, s.db, teamID)
}

func (s *Store) GetRouteGroup(ctx context.Context, teamID, id string) (*routegroup.Group, error) {
	key := routeGroupKey(teamID, id)
	var (
		gid, tid, src, srcRef string
		specRaw               []byte
		ver                   int64
		createdAt, updatedAt  time.Time
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, team_id, spec_json, source, source_ref, version, created_at, updated_at
		FROM route_groups WHERE storage_key = $1
	`, key).Scan(&gid, &tid, &specRaw, &src, &srcRef, &ver, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var g routegroup.Group
	if err := json.Unmarshal(specRaw, &g); err != nil {
		return nil, err
	}
	g.ID = gid
	g.TeamID = tid
	g.Source = src
	g.SourceRef = srcRef
	g.Version = ver
	g.CreatedAt = createdAt
	g.UpdatedAt = updatedAt
	return &g, nil
}

func (s *Store) UpsertRouteGroup(ctx context.Context, g routegroup.Group, actor, summary string) (*routegroup.Group, error) {
	if err := routegroup.ValidateGroup(&g); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	existingAll, err := queryRouteGroups(ctx, tx, g.TeamID)
	if err != nil {
		return nil, err
	}
	dagMap := make(map[string]*routegroup.Group, len(existingAll)+1)
	var prevPtr *routegroup.Group
	for i := range existingAll {
		cp := existingAll[i].Clone()
		dagMap[cp.ID] = &cp
		if cp.TeamID == g.TeamID && cp.ID == g.ID {
			p := cp.Clone()
			prevPtr = &p
		}
	}
	cand := g.Clone()
	dagMap[cand.ID] = &cand
	if err := routegroup.ValidateDAG(dagMap); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	recordHistory := true
	if prevPtr != nil && routegroup.SameVersion(*prevPtr, g) {
		recordHistory = false
	}
	routegroup.ApplyTransitionStamps(prevPtr, &g, now)
	if g.Source == "" {
		g.Source = "UI_API"
	}
	specBytes, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	key := routeGroupKey(g.TeamID, g.ID)
	err = tx.QueryRowContext(ctx, `
		INSERT INTO route_groups (storage_key, id, team_id, spec_json, source, source_ref, version)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6, 1)
		ON CONFLICT (storage_key) DO UPDATE SET
			spec_json = EXCLUDED.spec_json,
			source = EXCLUDED.source,
			source_ref = EXCLUDED.source_ref,
			version = route_groups.version + 1,
			updated_at = NOW()
		RETURNING version, created_at, updated_at
	`, key, g.ID, g.TeamID, string(specBytes), g.Source, g.SourceRef).
		Scan(&g.Version, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, err
	}

	if recordHistory {
		if summary == "" {
			if prevPtr == nil {
				summary = "create route group " + g.ID
			} else {
				summary = "update route group " + g.ID
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_group_history (storage_key, group_id, team_id, version, actor, summary, spec_json, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
			ON CONFLICT (storage_key, version) DO NOTHING
		`, key, g.ID, g.TeamID, g.Version, actor, summary, string(specBytes), now); err != nil {
			return nil, err
		}
		// Retain at most MaxVersionsPerGroup (50) snapshots per group.
		_, _ = tx.ExecContext(ctx, `
			DELETE FROM route_group_history
			WHERE storage_key = $1 AND version NOT IN (
				SELECT version FROM route_group_history
				WHERE storage_key = $1
				ORDER BY version DESC
				LIMIT $2
			)
		`, key, routegroup.MaxVersionsPerGroup)
	}

	if _, err := bumpRevisionTx(ctx, tx, actor, g.Source, "upsert route group "+key); err != nil {
		return nil, err
	}
	return &g, tx.Commit()
}

func (s *Store) DeleteRouteGroup(ctx context.Context, teamID, id, actor string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	key := routeGroupKey(teamID, id)
	res, err := tx.ExecContext(ctx, `DELETE FROM route_groups WHERE storage_key = $1`, key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	if _, err := bumpRevisionTx(ctx, tx, actor, "UI_API", "delete route group "+key); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListRouteGroupHistory(ctx context.Context, teamID, id string, limit int) ([]routegroup.GroupVersion, error) {
	if limit <= 0 || limit > routegroup.MaxVersionsPerGroup {
		limit = routegroup.MaxVersionsPerGroup
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT group_id, version, actor, summary, spec_json, created_at
		FROM route_group_history
		WHERE storage_key = $1
		ORDER BY version DESC
		LIMIT $2
	`, routeGroupKey(teamID, id), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []routegroup.GroupVersion
	for rows.Next() {
		var gv routegroup.GroupVersion
		var raw []byte
		if err := rows.Scan(&gv.GroupID, &gv.Version, &gv.Actor, &gv.Summary, &raw, &gv.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &gv.Snapshot); err != nil {
			continue
		}
		gv.Snapshot.Version = gv.Version
		out = append(out, gv)
	}
	return out, rows.Err()
}

func (s *Store) RollbackRouteGroup(ctx context.Context, teamID, id string, version int64, actor string) (*routegroup.Group, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT spec_json FROM route_group_history
		WHERE storage_key = $1 AND version = $2
	`, routeGroupKey(teamID, id), version).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var snap routegroup.Group
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	snap.TeamID = teamID
	snap.ID = id
	return s.UpsertRouteGroup(ctx, snap, actor, fmt.Sprintf("rollback to v%d", version))
}

func (s *Store) AppendRouteTrace(ctx context.Context, tr routegroup.RouteTrace) (uint64, error) {
	if tr.OccurredAt.IsZero() {
		tr.OccurredAt = time.Now().UTC()
	}
	raw, err := json.Marshal(tr)
	if err != nil {
		return 0, err
	}
	var seq int64
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO route_traces (trace_id, group_id, team_id, occurred_at, trace_json)
		VALUES ($1, $2, $3, $4, $5::jsonb)
		ON CONFLICT (trace_id) DO UPDATE SET trace_id = EXCLUDED.trace_id
		RETURNING seq
	`, tr.TraceID, tr.GroupID, tr.TeamID, tr.OccurredAt.UTC(), string(raw)).Scan(&seq)
	if err != nil {
		return 0, err
	}
	// Prune traces older than 7 days opportunistically.
	_, _ = s.db.ExecContext(ctx, `DELETE FROM route_traces WHERE occurred_at < NOW() - INTERVAL '7 days'`)
	return uint64(seq), nil
}

func (s *Store) ListRouteTraces(ctx context.Context, teamID, groupID string, since time.Time, limit int) ([]routegroup.RouteTrace, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if since.IsZero() {
		since = time.Now().UTC().Add(-7 * 24 * time.Hour)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT seq, trace_json
		FROM route_traces
		WHERE occurred_at >= $1
		  AND ($2 = '' OR team_id = '' OR team_id = $2)
		  AND ($3 = '' OR group_id = $3)
		ORDER BY seq DESC
		LIMIT $4
	`, since.UTC(), strings.TrimSpace(teamID), strings.TrimSpace(groupID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []routegroup.RouteTrace
	for rows.Next() {
		var seq int64
		var raw []byte
		if err := rows.Scan(&seq, &raw); err != nil {
			return nil, err
		}
		var tr routegroup.RouteTrace
		if err := json.Unmarshal(raw, &tr); err != nil {
			continue
		}
		tr.Seq = uint64(seq)
		out = append(out, tr)
	}
	return out, rows.Err()
}
