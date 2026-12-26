package memory

import (
	"context"
	"fmt"
	"sort"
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

func (s *Store) ListRouteGroups(_ context.Context, teamID string) ([]routegroup.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]routegroup.Group, 0, len(s.routeGroups))
	for _, g := range s.routeGroups {
		if teamID != "" && g.TeamID != "" && g.TeamID != teamID {
			continue
		}
		out = append(out, g.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TeamID != out[j].TeamID {
			return out[i].TeamID < out[j].TeamID
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Store) GetRouteGroup(_ context.Context, teamID, id string) (*routegroup.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.routeGroups[routeGroupKey(teamID, id)]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := g.Clone()
	return &cp, nil
}

func (s *Store) UpsertRouteGroup(_ context.Context, g routegroup.Group, actor, summary string) (*routegroup.Group, error) {
	if err := routegroup.ValidateGroup(&g); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := routeGroupKey(g.TeamID, g.ID)
	// Build candidate map for DAG validation within this tenant + platform scope.
	dagMap := make(map[string]*routegroup.Group, len(s.routeGroups)+1)
	for _, existing := range s.routeGroups {
		if existing.TeamID == "" || existing.TeamID == g.TeamID {
			cp := existing.Clone()
			dagMap[cp.ID] = &cp
		}
	}
	candCopy := g.Clone()
	dagMap[candCopy.ID] = &candCopy
	if err := routegroup.ValidateDAG(dagMap); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var prevPtr *routegroup.Group
	recordHistory := true
	if existing, ok := s.routeGroups[key]; ok {
		prev := existing.Clone()
		prevPtr = &prev
		g.CreatedAt = existing.CreatedAt
		g.Version = existing.Version + 1
		if routegroup.SameVersion(existing, g) {
			recordHistory = false
		}
	} else {
		g.CreatedAt = now
		g.Version = 1
	}
	if g.Source == "" {
		g.Source = "UI_API"
	}
	g.UpdatedAt = now
	routegroup.ApplyTransitionStamps(prevPtr, &g, now)
	s.routeGroups[key] = g.Clone()

	if recordHistory {
		if summary == "" {
			if prevPtr == nil {
				summary = "create route group " + g.ID
			} else {
				summary = "update route group " + g.ID
			}
		}
		hist := append(s.rgHistory[key], routegroup.GroupVersion{
			GroupID:   g.ID,
			Version:   g.Version,
			Actor:     actor,
			Summary:   summary,
			CreatedAt: now,
			Snapshot:  g.Clone(),
		})
		if len(hist) > routegroup.MaxVersionsPerGroup {
			hist = hist[len(hist)-routegroup.MaxVersionsPerGroup:]
		}
		s.rgHistory[key] = hist
		// Enforce MaxHistoryGroups cap.
		if len(s.rgHistory) > routegroup.MaxHistoryGroups {
			var oldestKey string
			var oldestTime time.Time
			for hk, hv := range s.rgHistory {
				if hk == key || len(hv) == 0 {
					continue
				}
				lastT := hv[len(hv)-1].CreatedAt
				if oldestKey == "" || lastT.Before(oldestTime) {
					oldestKey = hk
					oldestTime = lastT
				}
			}
			if oldestKey != "" {
				delete(s.rgHistory, oldestKey)
			}
		}
	}

	s.bumpRevisionLocked(actor, g.Source, "upsert route group "+key)
	cp := g.Clone()
	return &cp, nil
}

func (s *Store) DeleteRouteGroup(_ context.Context, teamID, id, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := routeGroupKey(teamID, id)
	if _, ok := s.routeGroups[key]; !ok {
		return store.ErrNotFound
	}
	delete(s.routeGroups, key)
	s.bumpRevisionLocked(actor, "UI_API", "delete route group "+key)
	return nil
}

func (s *Store) ListRouteGroupHistory(_ context.Context, teamID, id string, limit int) ([]routegroup.GroupVersion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hist := s.rgHistory[routeGroupKey(teamID, id)]
	if len(hist) == 0 {
		return nil, nil
	}
	if limit <= 0 || limit > len(hist) {
		limit = len(hist)
	}
	out := make([]routegroup.GroupVersion, 0, limit)
	for i := len(hist) - 1; i >= len(hist)-limit; i-- {
		cp := hist[i]
		cp.Snapshot = hist[i].Snapshot.Clone()
		out = append(out, cp)
	}
	return out, nil
}

func (s *Store) RollbackRouteGroup(ctx context.Context, teamID, id string, version int64, actor string) (*routegroup.Group, error) {
	s.mu.RLock()
	hist := s.rgHistory[routeGroupKey(teamID, id)]
	var target *routegroup.GroupVersion
	for i := range hist {
		if hist[i].Version == version {
			cp := hist[i]
			cp.Snapshot = hist[i].Snapshot.Clone()
			target = &cp
			break
		}
	}
	s.mu.RUnlock()
	if target == nil {
		return nil, fmt.Errorf("%w: route group %s version %d", store.ErrNotFound, id, version)
	}
	snap := target.Snapshot.Clone()
	snap.TeamID = teamID
	snap.ID = id
	return s.UpsertRouteGroup(ctx, snap, actor, fmt.Sprintf("rollback to v%d", version))
}

func (s *Store) AppendRouteTrace(_ context.Context, tr routegroup.RouteTrace) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tr.OccurredAt.IsZero() {
		tr.OccurredAt = time.Now().UTC()
	}
	if tr.TraceID != "" {
		for _, existing := range s.routeTraces {
			if existing.TraceID == tr.TraceID {
				return existing.Seq, nil
			}
		}
	}
	s.traceSeq++
	tr.Seq = s.traceSeq
	s.routeTraces = append(s.routeTraces, tr)
	// Keep at most 2000 recent traces in memory (7-day replay uses <= 300 per group).
	if len(s.routeTraces) > 2000 {
		s.routeTraces = s.routeTraces[len(s.routeTraces)-2000:]
	}
	return tr.Seq, nil
}

func (s *Store) ListRouteTraces(_ context.Context, teamID, groupID string, since time.Time, limit int) ([]routegroup.RouteTrace, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []routegroup.RouteTrace
	for i := len(s.routeTraces) - 1; i >= 0 && len(out) < limit; i-- {
		tr := s.routeTraces[i]
		if !since.IsZero() && tr.OccurredAt.Before(since) {
			continue
		}
		if teamID != "" && tr.TeamID != "" && tr.TeamID != teamID {
			continue
		}
		if groupID != "" && tr.GroupID != groupID {
			continue
		}
		out = append(out, tr)
	}
	return out, nil
}
