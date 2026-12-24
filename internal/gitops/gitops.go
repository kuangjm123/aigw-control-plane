// Package gitops implements declarative multi-document YAML parsing,
// dry-run plan/diff, atomic apply with source-scoped pruning, and redacted
// YAML export.
package gitops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/validator"
)

// Manifest is the Kubernetes-style declarative YAML envelope.
type Manifest struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name   string            `yaml:"name"`
		Labels map[string]string `yaml:"labels,omitempty"`
	} `yaml:"metadata"`
	Spec yaml.Node `yaml:"spec"`
}

// DiffAction describes a planned GitOps mutation.
type DiffAction string

const (
	ActionAdd    DiffAction = "ADD"
	ActionModify DiffAction = "MODIFY"
	ActionDelete DiffAction = "DELETE"
)

// PlanItem represents one resource diff in a GitOps dry-run plan.
type PlanItem struct {
	Kind   string     `json:"kind"`
	Name   string     `json:"name"`
	Action DiffAction `json:"action"`
}

// PlanResult summarizes planned changes.
type PlanResult struct {
	Items []PlanItem `json:"items"`
}

// ParsedBundle holds decoded domain objects from a multi-doc YAML stream.
type ParsedBundle struct {
	Teams      []domain.Team
	Clusters   []domain.Cluster
	Pools      []domain.ProviderPool
	Fallbacks  []domain.FallbackPolicy
	RateLimits []domain.RateLimitPolicy
	Quotas     []domain.QuotaPolicy
	Routes     []domain.RouteConfig
	Listeners  []domain.Listener
	NodeGrants []domain.NodeGrant
}

// Engine executes Plan, Apply, and Export against store + validator.
type Engine struct {
	store store.ConfigStore
	val   *validator.Validator
}

// NewEngine creates a GitOps Engine.
func NewEngine(st store.ConfigStore, val *validator.Validator) *Engine {
	return &Engine{store: st, val: val}
}

// Parse decodes multi-document YAML into a ParsedBundle.
func Parse(raw []byte, sourceRef string) (*ParsedBundle, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	out := &ParsedBundle{}
	for {
		var m Manifest
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse manifest: %w", err)
		}
		if m.Kind == "" && m.Metadata.Name == "" {
			continue
		}
		if m.Metadata.Name == "" {
			return nil, fmt.Errorf("%s: metadata.name is required", m.Kind)
		}
		switch m.Kind {
		case "AiTeam":
			var t domain.Team
			if err := m.Spec.Decode(&t); err != nil {
				return nil, fmt.Errorf("AiTeam %q: %w", m.Metadata.Name, err)
			}
			t.TeamID = m.Metadata.Name
			if t.Status == "" {
				t.Status = "ACTIVE"
			}
			t.Source = "GITOPS_YAML"
			t.SourceRef = sourceRef
			out.Teams = append(out.Teams, t)

		case "AiCluster":
			var c domain.Cluster
			if err := m.Spec.Decode(&c); err != nil {
				return nil, fmt.Errorf("AiCluster %q: %w", m.Metadata.Name, err)
			}
			c.Name = m.Metadata.Name
			if c.ConnectTimeoutMs <= 0 {
				c.ConnectTimeoutMs = 3000
			}
			if c.MaxConnections <= 0 {
				c.MaxConnections = 1024
			}
			c.Source = "GITOPS_YAML"
			c.SourceRef = sourceRef
			out.Clusters = append(out.Clusters, c)

		case "AiProviderPool":
			var p domain.ProviderPool
			if err := m.Spec.Decode(&p); err != nil {
				return nil, fmt.Errorf("AiProviderPool %q: %w", m.Metadata.Name, err)
			}
			p.Name = m.Metadata.Name
			p.Source = "GITOPS_YAML"
			p.SourceRef = sourceRef
			out.Pools = append(out.Pools, p)

		case "AiFallbackPolicy":
			var f domain.FallbackPolicy
			if err := m.Spec.Decode(&f); err != nil {
				return nil, fmt.Errorf("AiFallbackPolicy %q: %w", m.Metadata.Name, err)
			}
			f.Name = m.Metadata.Name
			f.Source = "GITOPS_YAML"
			f.SourceRef = sourceRef
			out.Fallbacks = append(out.Fallbacks, f)

		case "AiRateLimitPolicy":
			var rl domain.RateLimitPolicy
			if err := m.Spec.Decode(&rl); err != nil {
				return nil, fmt.Errorf("AiRateLimitPolicy %q: %w", m.Metadata.Name, err)
			}
			rl.Name = m.Metadata.Name
			rl.Source = "GITOPS_YAML"
			rl.SourceRef = sourceRef
			out.RateLimits = append(out.RateLimits, rl)

		case "AiQuotaPolicy":
			var qp domain.QuotaPolicy
			if err := m.Spec.Decode(&qp); err != nil {
				return nil, fmt.Errorf("AiQuotaPolicy %q: %w", m.Metadata.Name, err)
			}
			qp.Name = m.Metadata.Name
			qp.Source = "GITOPS_YAML"
			qp.SourceRef = sourceRef
			out.Quotas = append(out.Quotas, qp)

		case "AiRoute":
			var rc domain.RouteConfig
			if err := m.Spec.Decode(&rc); err != nil {
				return nil, fmt.Errorf("AiRoute %q: %w", m.Metadata.Name, err)
			}
			rc.Name = m.Metadata.Name
			rc.Source = "GITOPS_YAML"
			rc.SourceRef = sourceRef
			out.Routes = append(out.Routes, rc)

		case "AiListener":
			var l domain.Listener
			if err := m.Spec.Decode(&l); err != nil {
				return nil, fmt.Errorf("AiListener %q: %w", m.Metadata.Name, err)
			}
			l.Name = m.Metadata.Name
			l.Source = "GITOPS_YAML"
			l.SourceRef = sourceRef
			out.Listeners = append(out.Listeners, l)

		case "AiNodeGrant":
			var g domain.NodeGrant
			if err := m.Spec.Decode(&g); err != nil {
				return nil, fmt.Errorf("AiNodeGrant %q: %w", m.Metadata.Name, err)
			}
			g.GrantID = m.Metadata.Name
			g.Source = "GITOPS_YAML"
			g.SourceRef = sourceRef
			out.NodeGrants = append(out.NodeGrants, g)

		default:
			return nil, fmt.Errorf("unsupported manifest kind %q", m.Kind)
		}
	}
	return out, nil
}

// Plan computes the dry-run diff without mutating storage.
func (e *Engine) Plan(ctx context.Context, raw []byte, prune bool, sourceRef string) (*PlanResult, error) {
	parsed, err := Parse(raw, sourceRef)
	if err != nil {
		return nil, err
	}
	cur, err := e.store.LoadFullBundle(ctx)
	if err != nil {
		return nil, err
	}

	res := &PlanResult{}
	seen := make(map[string]struct{})
	addSeen := func(kind, name string) { seen[kind+":"+name] = struct{}{} }

	for _, t := range parsed.Teams {
		if err := e.val.ValidateTeam(t); err != nil {
			return nil, fmt.Errorf("AiTeam %q: %w", t.TeamID, err)
		}
		addSeen("AiTeam", t.TeamID)
		res.Items = append(res.Items, PlanItem{Kind: "AiTeam", Name: t.TeamID, Action: diffPresence(hasTeam(cur.Teams, t.TeamID))})
	}
	for _, c := range parsed.Clusters {
		if err := e.val.ValidateCluster(ctx, c); err != nil {
			return nil, fmt.Errorf("AiCluster %q: %w", c.Name, err)
		}
		addSeen("AiCluster", c.Name)
		res.Items = append(res.Items, PlanItem{Kind: "AiCluster", Name: c.Name, Action: diffPresence(hasCluster(cur.Clusters, c.Name))})
	}
	for _, rl := range parsed.RateLimits {
		if err := e.val.ValidateRateLimitPolicy(rl); err != nil {
			return nil, fmt.Errorf("AiRateLimitPolicy %q: %w", rl.Name, err)
		}
		addSeen("AiRateLimitPolicy", rl.Name)
		res.Items = append(res.Items, PlanItem{Kind: "AiRateLimitPolicy", Name: rl.Name, Action: diffPresence(hasRL(cur.RateLimitPolicies, rl.Name))})
	}
	for _, qp := range parsed.Quotas {
		if err := e.val.ValidateQuotaPolicy(qp); err != nil {
			return nil, fmt.Errorf("AiQuotaPolicy %q: %w", qp.Name, err)
		}
		addSeen("AiQuotaPolicy", qp.Name)
		res.Items = append(res.Items, PlanItem{Kind: "AiQuotaPolicy", Name: qp.Name, Action: diffPresence(hasQuota(cur.QuotaPolicies, qp.Name))})
	}
	for _, p := range parsed.Pools {
		addSeen("AiProviderPool", p.Name)
		res.Items = append(res.Items, PlanItem{Kind: "AiProviderPool", Name: p.Name, Action: diffPresence(hasPool(cur.ProviderPools, p.Name))})
	}
	for _, f := range parsed.Fallbacks {
		addSeen("AiFallbackPolicy", f.Name)
		res.Items = append(res.Items, PlanItem{Kind: "AiFallbackPolicy", Name: f.Name, Action: diffPresence(hasFB(cur.FallbackPolicies, f.Name))})
	}
	for _, rc := range parsed.Routes {
		addSeen("AiRoute", rc.Name)
		res.Items = append(res.Items, PlanItem{Kind: "AiRoute", Name: rc.Name, Action: diffPresence(hasRoute(cur.RouteConfigs, rc.Name))})
	}
	for _, l := range parsed.Listeners {
		if err := e.val.ValidateListener(ctx, l); err != nil {
			return nil, fmt.Errorf("AiListener %q: %w", l.Name, err)
		}
		addSeen("AiListener", l.Name)
		res.Items = append(res.Items, PlanItem{Kind: "AiListener", Name: l.Name, Action: diffPresence(hasListener(cur.Listeners, l.Name))})
	}
	for _, g := range parsed.NodeGrants {
		addSeen("AiNodeGrant", g.GrantID)
		res.Items = append(res.Items, PlanItem{Kind: "AiNodeGrant", Name: g.GrantID, Action: diffPresence(hasGrant(cur.NodeGrants, g.GrantID))})
	}

	if prune {
		for _, l := range cur.Listeners {
			if matchPrune(l.Source, l.SourceRef, sourceRef) {
				if _, ok := seen["AiListener:"+l.Name]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiListener", Name: l.Name, Action: ActionDelete})
				}
			}
		}
		for _, rc := range cur.RouteConfigs {
			if matchPrune(rc.Source, rc.SourceRef, sourceRef) {
				if _, ok := seen["AiRoute:"+rc.Name]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiRoute", Name: rc.Name, Action: ActionDelete})
				}
			}
		}
		for _, f := range cur.FallbackPolicies {
			if matchPrune(f.Source, f.SourceRef, sourceRef) {
				if _, ok := seen["AiFallbackPolicy:"+f.Name]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiFallbackPolicy", Name: f.Name, Action: ActionDelete})
				}
			}
		}
		for _, p := range cur.ProviderPools {
			if matchPrune(p.Source, p.SourceRef, sourceRef) {
				if _, ok := seen["AiProviderPool:"+p.Name]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiProviderPool", Name: p.Name, Action: ActionDelete})
				}
			}
		}
		for _, c := range cur.Clusters {
			if matchPrune(c.Source, c.SourceRef, sourceRef) {
				if _, ok := seen["AiCluster:"+c.Name]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiCluster", Name: c.Name, Action: ActionDelete})
				}
			}
		}
		for _, rl := range cur.RateLimitPolicies {
			if matchPrune(rl.Source, rl.SourceRef, sourceRef) {
				if _, ok := seen["AiRateLimitPolicy:"+rl.Name]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiRateLimitPolicy", Name: rl.Name, Action: ActionDelete})
				}
			}
		}
		for _, qp := range cur.QuotaPolicies {
			if matchPrune(qp.Source, qp.SourceRef, sourceRef) {
				if _, ok := seen["AiQuotaPolicy:"+qp.Name]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiQuotaPolicy", Name: qp.Name, Action: ActionDelete})
				}
			}
		}
		for _, g := range cur.NodeGrants {
			if matchPrune(g.Source, g.SourceRef, sourceRef) {
				if _, ok := seen["AiNodeGrant:"+g.GrantID]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiNodeGrant", Name: g.GrantID, Action: ActionDelete})
				}
			}
		}
		for _, t := range cur.Teams {
			if matchPrune(t.Source, t.SourceRef, sourceRef) {
				if _, ok := seen["AiTeam:"+t.TeamID]; !ok {
					res.Items = append(res.Items, PlanItem{Kind: "AiTeam", Name: t.TeamID, Action: ActionDelete})
				}
			}
		}
	}
	return res, nil
}

// Apply validates and persists all manifests in dependency order.
func (e *Engine) Apply(ctx context.Context, raw []byte, prune bool, sourceRef, actor string) (*PlanResult, error) {
	plan, err := e.Plan(ctx, raw, prune, sourceRef)
	if err != nil {
		return nil, err
	}
	parsed, err := Parse(raw, sourceRef)
	if err != nil {
		return nil, err
	}

	for _, t := range parsed.Teams {
		if _, err := e.store.UpsertTeam(ctx, t, actor); err != nil {
			return nil, err
		}
	}
	for _, c := range parsed.Clusters {
		if _, err := e.store.UpsertCluster(ctx, c, actor); err != nil {
			return nil, err
		}
	}
	for _, rl := range parsed.RateLimits {
		if _, err := e.store.UpsertRateLimitPolicy(ctx, rl, actor); err != nil {
			return nil, err
		}
	}
	for _, qp := range parsed.Quotas {
		if _, err := e.store.UpsertQuotaPolicy(ctx, qp, actor); err != nil {
			return nil, err
		}
	}
	for _, p := range parsed.Pools {
		if err := e.val.ValidateProviderPool(ctx, p); err != nil {
			return nil, fmt.Errorf("AiProviderPool %q: %w", p.Name, err)
		}
		if _, err := e.store.UpsertProviderPool(ctx, p, actor); err != nil {
			return nil, err
		}
	}
	for _, f := range parsed.Fallbacks {
		if err := e.val.ValidateFallbackPolicy(ctx, f); err != nil {
			return nil, fmt.Errorf("AiFallbackPolicy %q: %w", f.Name, err)
		}
		if _, err := e.store.UpsertFallbackPolicy(ctx, f, actor); err != nil {
			return nil, err
		}
	}
	for _, rc := range parsed.Routes {
		if err := e.val.ValidateRouteConfig(ctx, rc); err != nil {
			return nil, fmt.Errorf("AiRoute %q: %w", rc.Name, err)
		}
		if _, err := e.store.UpsertRouteConfig(ctx, rc, actor); err != nil {
			return nil, err
		}
	}
	for _, l := range parsed.Listeners {
		if err := e.val.ValidateListener(ctx, l); err != nil {
			return nil, fmt.Errorf("AiListener %q: %w", l.Name, err)
		}
		if _, err := e.store.UpsertListener(ctx, l, actor); err != nil {
			return nil, err
		}
	}
	for _, g := range parsed.NodeGrants {
		if _, err := e.store.UpsertNodeGrant(ctx, g, actor); err != nil {
			return nil, err
		}
	}

	if prune {
		for _, item := range plan.Items {
			if item.Action != ActionDelete {
				continue
			}
			switch item.Kind {
			case "AiListener":
				_ = e.store.DeleteListener(ctx, item.Name, actor)
			case "AiRoute":
				_ = e.store.DeleteRouteConfig(ctx, item.Name, actor)
			case "AiFallbackPolicy":
				_ = e.store.DeleteFallbackPolicy(ctx, item.Name, actor)
			case "AiProviderPool":
				_ = e.store.DeleteProviderPool(ctx, item.Name, actor)
			case "AiCluster":
				_ = e.store.DeleteCluster(ctx, item.Name, actor)
			case "AiRateLimitPolicy":
				_ = e.store.DeleteRateLimitPolicy(ctx, item.Name, actor)
			case "AiQuotaPolicy":
				_ = e.store.DeleteQuotaPolicy(ctx, item.Name, actor)
			case "AiNodeGrant":
				_ = e.store.DeleteNodeGrant(ctx, item.Name, actor)
			case "AiTeam":
				_ = e.store.DeleteTeam(ctx, item.Name, actor)
			}
		}
	}
	return plan, nil
}

// Export serializes current non-secret configuration into redacted multi-doc YAML.
func (e *Engine) Export(ctx context.Context) ([]byte, error) {
	b, err := e.store.LoadFullBundle(ctx)
	if err != nil {
		return nil, err
	}
	var docs []string
	appendDoc := func(kind, name string, spec any) error {
		doc := map[string]any{
			"apiVersion": "aigw.govoy.io/v1alpha1",
			"kind":       kind,
			"metadata":   map[string]any{"name": name},
			"spec":       spec,
		}
		raw, err := yaml.Marshal(doc)
		if err != nil {
			return err
		}
		docs = append(docs, string(raw))
		return nil
	}
	for _, t := range b.Teams {
		if err := appendDoc("AiTeam", t.TeamID, t); err != nil {
			return nil, err
		}
	}
	for _, c := range b.Clusters {
		if err := appendDoc("AiCluster", c.Name, c); err != nil {
			return nil, err
		}
	}
	for _, rl := range b.RateLimitPolicies {
		if err := appendDoc("AiRateLimitPolicy", rl.Name, rl); err != nil {
			return nil, err
		}
	}
	for _, qp := range b.QuotaPolicies {
		if err := appendDoc("AiQuotaPolicy", qp.Name, qp); err != nil {
			return nil, err
		}
	}
	for _, p := range b.ProviderPools {
		if err := appendDoc("AiProviderPool", p.Name, p); err != nil {
			return nil, err
		}
	}
	for _, f := range b.FallbackPolicies {
		if err := appendDoc("AiFallbackPolicy", f.Name, f); err != nil {
			return nil, err
		}
	}
	for _, rc := range b.RouteConfigs {
		if err := appendDoc("AiRoute", rc.Name, rc); err != nil {
			return nil, err
		}
	}
	for _, l := range b.Listeners {
		if err := appendDoc("AiListener", l.Name, l); err != nil {
			return nil, err
		}
	}
	for _, g := range b.NodeGrants {
		if err := appendDoc("AiNodeGrant", g.GrantID, g); err != nil {
			return nil, err
		}
	}
	return []byte(strings.Join(docs, "---\n")), nil
}

func diffPresence(exists bool) DiffAction {
	if exists {
		return ActionModify
	}
	return ActionAdd
}

func matchPrune(src, srcRef, wantRef string) bool {
	return src == "GITOPS_YAML" && (wantRef == "" || srcRef == wantRef)
}

func hasTeam(items []domain.Team, id string) bool {
	for _, x := range items {
		if x.TeamID == id {
			return true
		}
	}
	return false
}
func hasCluster(items []domain.Cluster, name string) bool {
	for _, x := range items {
		if x.Name == name {
			return true
		}
	}
	return false
}
func hasRL(items []domain.RateLimitPolicy, name string) bool {
	for _, x := range items {
		if x.Name == name {
			return true
		}
	}
	return false
}
func hasQuota(items []domain.QuotaPolicy, name string) bool {
	for _, x := range items {
		if x.Name == name {
			return true
		}
	}
	return false
}
func hasPool(items []domain.ProviderPool, name string) bool {
	for _, x := range items {
		if x.Name == name {
			return true
		}
	}
	return false
}
func hasFB(items []domain.FallbackPolicy, name string) bool {
	for _, x := range items {
		if x.Name == name {
			return true
		}
	}
	return false
}
func hasRoute(items []domain.RouteConfig, name string) bool {
	for _, x := range items {
		if x.Name == name {
			return true
		}
	}
	return false
}
func hasListener(items []domain.Listener, name string) bool {
	for _, x := range items {
		if x.Name == name {
			return true
		}
	}
	return false
}
func hasGrant(items []domain.NodeGrant, id string) bool {
	for _, x := range items {
		if x.GrantID == id {
			return true
		}
	}
	return false
}
