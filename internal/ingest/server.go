// Package ingest implements the control-plane UsageIngest and BillingIngest
// gRPC services backed by LedgerStore, with mTLS SPIFFE TrustPolicy and
// ConfigStore NodeGrant authorization.
package ingest

import (
	"context"
	"encoding/json"
	"slices"
	"sync"

	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/routegroup"
	"go-voy/pkg/stats"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
	"aigw-control-plane/internal/xds"
)

// Server implements both aigwv1.UsageIngestServer and aigwv1.BillingIngestServer.
type Server struct {
	aigwv1.UnimplementedUsageIngestServer
	aigwv1.UnimplementedBillingIngestServer

	ledger      ledger.LedgerStore
	cfgStore    store.ConfigStore
	requireMTLS bool
	conflicts   *stats.Counter

	mu           sync.RWMutex
	trustPolicy  xds.TrustPolicy
	onRouteTrace func(routegroup.RouteTrace)
}

// NewServer creates an ingest gRPC server backed by ledgerStore and optional cfgStore.
func NewServer(ledgerStore ledger.LedgerStore, cfgStore store.ConfigStore, requireMTLS bool, registry *stats.Registry) *Server {
	s := &Server{
		ledger:      ledgerStore,
		cfgStore:    cfgStore,
		requireMTLS: requireMTLS,
	}
	if registry != nil {
		s.conflicts = registry.Scope("billing.").Counter("finalize_conflict_total")
	}
	return s
}

// SetTrustPolicy configures default SPIFFE ServiceAccount trust for CA-signed nodes.
func (s *Server) SetTrustPolicy(p xds.TrustPolicy) {
	s.mu.Lock()
	s.trustPolicy = p
	s.mu.Unlock()
}

// SetRouteTraceObserver registers a callback invoked when an ingested UsageReport
// carries a RouteGroup decision trace (used to fan out Live Trace SSE events).
func (s *Server) SetRouteTraceObserver(fn func(routegroup.RouteTrace)) {
	s.mu.Lock()
	s.onRouteTrace = fn
	s.mu.Unlock()
}

type peerAuthContext struct {
	policy   xds.TrustPolicy
	peerIDs  []string
	verified bool
	grants   []domain.NodeGrant
}

func (s *Server) authorizePeer(ctx context.Context) (*peerAuthContext, error) {
	s.mu.RLock()
	policy := s.trustPolicy
	s.mu.RUnlock()

	peerIDs, verified := xds.PeerIdentitiesFromContext(ctx)
	var grants []domain.NodeGrant
	if s.cfgStore != nil {
		var err error
		grants, err = s.cfgStore.ListNodeGrants(ctx)
		if err != nil {
			return nil, err
		}
	}
	if _, err := xds.AuthorizePeerWithPolicy(s.requireMTLS, policy, peerIDs, verified, grants); err != nil {
		return nil, err
	}
	return &peerAuthContext{
		policy:   policy,
		peerIDs:  peerIDs,
		verified: verified,
		grants:   grants,
	}, nil
}

func (s *Server) authorizeRecord(authCtx *peerAuthContext, nodeID, teamID string) error {
	grant, _, err := xds.ResolveNodeGrantWithPolicy(s.requireMTLS, authCtx.policy, authCtx.peerIDs, authCtx.verified, nodeID, authCtx.grants)
	if err != nil {
		return err
	}
	if grant != nil && teamID != "" && len(grant.AllowedTeams) > 0 && !slices.Contains(grant.AllowedTeams, teamID) {
		return errUnauthorizedTeam
	}
	return nil
}

var errUnauthorizedTeam = &recordAuthError{msg: "unauthorized team_id"}

type recordAuthError struct{ msg string }

func (e *recordAuthError) Error() string { return e.msg }

// Report ingests a batch of UsageReports idempotently.
func (s *Server) Report(ctx context.Context, batch *aigwv1.UsageBatch) (*aigwv1.Ack, error) {
	authCtx, err := s.authorizePeer(ctx)
	if err != nil {
		return nil, err
	}
	ack := &aigwv1.Ack{}
	if batch == nil {
		return ack, nil
	}
	for _, rep := range batch.GetReports() {
		if rep == nil || rep.GetEventId() == "" || rep.GetRequestUuid() == "" {
			id := ""
			if rep != nil {
				id = rep.GetEventId()
			}
			ack.Rejected = append(ack.Rejected, &aigwv1.Rejection{
				EventId:   id,
				Reason:    "missing event_id or request_uuid",
				Retryable: false,
			})
			continue
		}
		if err := s.authorizeRecord(authCtx, rep.GetNodeId(), rep.GetIdentity().GetTeamId()); err != nil {
			ack.Rejected = append(ack.Rejected, &aigwv1.Rejection{
				EventId:   rep.GetEventId(),
				Reason:    "unauthorized_node_or_team",
				Retryable: false,
			})
			continue
		}
		if _, err := s.ledger.SaveUsageReport(ctx, rep); err != nil {
			ack.Rejected = append(ack.Rejected, &aigwv1.Rejection{
				EventId:   rep.GetEventId(),
				Reason:    err.Error(),
				Retryable: true,
			})
			continue
		}
		if rawTrace := rep.GetRouteTraceJson(); rawTrace != "" {
			var tr routegroup.RouteTrace
			if json.Unmarshal([]byte(rawTrace), &tr) == nil && tr.GroupID != "" {
				if tr.TraceID == "" {
					tr.TraceID = rep.GetEventId()
				}
				if s.cfgStore != nil {
					if seq, tErr := s.cfgStore.AppendRouteTrace(ctx, tr); tErr == nil && seq > 0 {
						tr.Seq = seq
					}
				}
				s.mu.RLock()
				obs := s.onRouteTrace
				s.mu.RUnlock()
				if obs != nil {
					obs(tr)
				}
			}
		}
		ack.Accepted++
	}
	return ack, nil
}

// Publish ingests a batch of BillingEvents idempotently.
func (s *Server) Publish(ctx context.Context, batch *aigwv1.BillingBatch) (*aigwv1.Ack, error) {
	authCtx, err := s.authorizePeer(ctx)
	if err != nil {
		return nil, err
	}
	ack := &aigwv1.Ack{}
	if batch == nil {
		return ack, nil
	}
	for _, ev := range batch.GetEvents() {
		if ev == nil || ev.GetEventId() == "" || ev.GetReservationId() == "" || ev.GetEventType() == aigwv1.BillingEventType_BILLING_EVENT_UNSPECIFIED {
			id := ""
			if ev != nil {
				id = ev.GetEventId()
			}
			ack.Rejected = append(ack.Rejected, &aigwv1.Rejection{
				EventId:   id,
				Reason:    "missing event_id, reservation_id, or event_type",
				Retryable: false,
			})
			continue
		}
		if err := s.authorizeRecord(authCtx, ev.GetNodeId(), ev.GetIdentity().GetTeamId()); err != nil {
			ack.Rejected = append(ack.Rejected, &aigwv1.Rejection{
				EventId:   ev.GetEventId(),
				Reason:    "unauthorized_node_or_team",
				Retryable: false,
			})
			continue
		}
		_, conflict, err := s.ledger.ApplyBillingEvent(ctx, ev)
		if err != nil {
			ack.Rejected = append(ack.Rejected, &aigwv1.Rejection{
				EventId:   ev.GetEventId(),
				Reason:    err.Error(),
				Retryable: true,
			})
			continue
		}
		if conflict && s.conflicts != nil {
			s.conflicts.Inc()
		}
		ack.Accepted++
	}
	return ack, nil
}
