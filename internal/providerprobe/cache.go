package providerprobe

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// CatalogCache stores per-provider live model lists in memory, supporting
// multi-side preservation (keepDeadSides), discontinued model pruning
// (DropGonePicks), and single-flight background retry (FetchNewBehind).
type CatalogCache struct {
	mu          sync.RWMutex
	entries     map[string]*LiveSnapshot
	fetchingNew atomic.Bool
}

// NewCatalogCache creates an empty CatalogCache.
func NewCatalogCache() *CatalogCache {
	return &CatalogCache{
		entries: make(map[string]*LiveSnapshot),
	}
}

// Get returns a defensive copy of the cached snapshot for providerKey (poolName).
func (c *CatalogCache) Get(providerKey string) (LiveSnapshot, bool) {
	if c == nil {
		return LiveSnapshot{}, false
	}
	c.mu.RLock()
	snap, ok := c.entries[providerKey]
	if !ok || snap == nil {
		c.mu.RUnlock()
		return LiveSnapshot{}, false
	}
	cp := LiveSnapshot{
		Models:      append([]ModelEntry(nil), snap.Models...),
		Retrieval:   snap.Retrieval,
		FetchedAt:   snap.FetchedAt,
		LastAttempt: snap.LastAttempt,
		LastError:   snap.LastError,
	}
	if len(snap.BySide) > 0 {
		cp.BySide = make(map[string][]ModelEntry, len(snap.BySide))
		for k, v := range snap.BySide {
			cp.BySide[k] = append([]ModelEntry(nil), v...)
		}
	}
	c.mu.RUnlock()
	return cp, true
}

// Delete removes cached state for a deleted provider.
func (c *CatalogCache) Delete(providerKey string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.entries, providerKey)
	c.mu.Unlock()
}

// LiveIDs returns the set of currently cached live model IDs for providerKey.
func (c *CatalogCache) LiveIDs(providerKey string) map[string]struct{} {
	snap, ok := c.Get(providerKey)
	if !ok || len(snap.Models) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(snap.Models))
	for _, m := range snap.Models {
		out[m.ID] = struct{}{}
	}
	return out
}

// SaveLiveSides merges freshly fetched per-side models with previous cached
// sides for any temporarily failed (dead) sides, then persists the unified
// deduplicated catalog. Returns the previous live ID set and the new snapshot.
func (c *CatalogCache) SaveLiveSides(providerKey string, res *ListResult) (before map[string]struct{}, snap LiveSnapshot) {
	if c == nil || res == nil {
		return nil, LiveSnapshot{}
	}
	now := time.Now().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()

	prev := c.entries[providerKey]
	if prev != nil && len(prev.Models) > 0 {
		before = make(map[string]struct{}, len(prev.Models))
		for _, m := range prev.Models {
			before[m.ID] = struct{}{}
		}
	}

	mergedSides := make(map[string][]ModelEntry, len(res.BySide)+len(res.DeadSides))
	for side, list := range res.BySide {
		mergedSides[side] = append([]ModelEntry(nil), list...)
	}
	// keepDeadSides: if one side temporarily failed, preserve its prior cached models.
	if prev != nil {
		for _, dead := range res.DeadSides {
			if oldList, ok := prev.BySide[dead]; ok && len(oldList) > 0 {
				if _, already := mergedSides[dead]; !already {
					mergedSides[dead] = append([]ModelEntry(nil), oldList...)
				}
			}
		}
	}

	// Re-merge across all sides preserving order and deduplicating by ID.
	var unified []ModelEntry
	if len(mergedSides) > 0 {
		byID := make(map[string]int)
		// Start with fresh result order first, then any preserved dead-side models.
		for _, m := range res.Models {
			if idx, exists := byID[m.ID]; exists {
				if unified[idx].Name == "" && m.Name != "" {
					unified[idx].Name = m.Name
				}
				continue
			}
			byID[m.ID] = len(unified)
			unified = append(unified, m)
		}
		for _, dead := range res.DeadSides {
			for _, m := range mergedSides[dead] {
				if _, exists := byID[m.ID]; exists {
					continue
				}
				byID[m.ID] = len(unified)
				unified = append(unified, m)
			}
		}
	} else {
		unified = append([]ModelEntry(nil), res.Models...)
	}

	next := &LiveSnapshot{
		Models:      unified,
		Retrieval:   res.Retrieval,
		BySide:      mergedSides,
		FetchedAt:   now,
		LastAttempt: now,
		LastError:   "",
	}
	c.entries[providerKey] = next
	return before, LiveSnapshot{
		Models:      append([]ModelEntry(nil), next.Models...),
		Retrieval:   next.Retrieval,
		FetchedAt:   next.FetchedAt,
		LastAttempt: next.LastAttempt,
	}
}

// RecordFailure notes a failed fetch attempt without wiping previously cached
// live models.
func (c *CatalogCache) RecordFailure(providerKey string, err error) {
	if c == nil {
		return
	}
	now := time.Now().UTC()
	msg := compactError(err)

	c.mu.Lock()
	prev := c.entries[providerKey]
	if prev == nil {
		c.entries[providerKey] = &LiveSnapshot{
			LastAttempt: now,
			LastError:   msg,
		}
	} else {
		prev.LastAttempt = now
		prev.LastError = msg
	}
	c.mu.Unlock()
}

// NeedsBackgroundFetch reports whether providerKey has never been successfully
// fetched and is past the retry cooldown.
func (c *CatalogCache) NeedsBackgroundFetch(providerKey string, now time.Time) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	snap := c.entries[providerKey]
	c.mu.RUnlock()
	if snap == nil {
		return true
	}
	if !snap.FetchedAt.IsZero() {
		return false
	}
	if snap.LastAttempt.IsZero() {
		return true
	}
	return now.Sub(snap.LastAttempt) >= newFetchCooldown
}

// DropGonePicks computes the updated picked model list after a successful
// refresh:
//   - If newLive is empty, returns currentPicked untouched (never wipe on empty/error).
//   - Removes only models in (beforeLive - newLive); manually typed models that
//     were never in beforeLive are always preserved.
func DropGonePicks(beforeLive map[string]struct{}, newLive []ModelEntry, currentPicked []string) (updated []string, dropped []string) {
	if len(newLive) == 0 || len(beforeLive) == 0 || len(currentPicked) == 0 {
		return append([]string(nil), currentPicked...), nil
	}
	nowSet := make(map[string]struct{}, len(newLive))
	for _, m := range newLive {
		nowSet[m.ID] = struct{}{}
	}
	updated = make([]string, 0, len(currentPicked))
	for _, id := range currentPicked {
		_, wasLive := beforeLive[id]
		_, stillLive := nowSet[id]
		if wasLive && !stillLive {
			dropped = append(dropped, id)
			continue
		}
		if !slices.Contains(updated, id) {
			updated = append(updated, id)
		}
	}
	return updated, dropped
}

// FetchTask describes one provider eligible for background backfill.
type FetchTask struct {
	Key        string
	Draft      Draft
	OnFetched  func(ctx context.Context, before map[string]struct{}, snap LiveSnapshot)
}

// FetchNewBehind launches a non-blocking single-flight background fetch for
// providers that have not yet populated live models (respecting the 1-minute
// retry cooldown).
func (p *Prober) FetchNewBehind(tasks []FetchTask) {
	if p == nil || len(tasks) == 0 {
		return
	}
	now := time.Now().UTC()
	var due []FetchTask
	for _, t := range tasks {
		if t.Draft.HasAnyURL() && p.cache.NeedsBackgroundFetch(t.Key, now) {
			due = append(due, t)
		}
	}
	if len(due) == 0 {
		return
	}
	if !p.cache.fetchingNew.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer p.cache.fetchingNew.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, t := range due {
			if ctx.Err() != nil {
				return
			}
			fCtx, fCancel := context.WithTimeout(ctx, SaveFetchTimeout)
			res, err := p.ListModels(fCtx, t.Draft)
			fCancel()
			if err != nil {
				p.cache.RecordFailure(t.Key, err)
				continue
			}
			before, snap := p.cache.SaveLiveSides(t.Key, res)
			if t.OnFetched != nil {
				t.OnFetched(ctx, before, snap)
			}
		}
	}()
}

// FetchNewSync synchronously backfills unpopulated providers up to timeout
// (used when the client calls GET /api/v1/providers?wait=1).
func (p *Prober) FetchNewSync(ctx context.Context, timeout time.Duration, tasks []FetchTask) {
	if p == nil || len(tasks) == 0 {
		return
	}
	if timeout <= 0 {
		timeout = SaveFetchTimeout
	}
	now := time.Now().UTC()
	var due []FetchTask
	for _, t := range tasks {
		if t.Draft.HasAnyURL() && p.cache.NeedsBackgroundFetch(t.Key, now) {
			due = append(due, t)
		}
	}
	if len(due) == 0 {
		return
	}
	wCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, t := range due {
		wg.Add(1)
		go func(task FetchTask) {
			defer wg.Done()
			res, err := p.ListModels(wCtx, task.Draft)
			if err != nil {
				p.cache.RecordFailure(task.Key, err)
				return
			}
			before, snap := p.cache.SaveLiveSides(task.Key, res)
			if task.OnFetched != nil {
				task.OnFetched(wCtx, before, snap)
			}
		}(t)
	}
	wg.Wait()
}
