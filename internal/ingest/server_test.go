package ingest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/stats"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/xds"
)

func spiffePeerContext(ctx context.Context, spiffeURI string) context.Context {
	u, _ := url.Parse(spiffeURI)
	leaf := &x509.Certificate{
		Subject: pkix.Name{CommonName: spiffeURI},
		URIs:    []*url.URL{u},
	}
	return peer.NewContext(ctx, &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{leaf}},
			},
		},
	})
}

func TestIngestSPIFFETrustPolicyAndNodeGrants(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	ls := ledger.NewMemoryStore()
	srv := NewServer(ls, st, true, stats.NewRegistry())
	srv.SetTrustPolicy(xds.TrustPolicy{
		TrustDomain:            "cluster.local",
		AllowedServiceAccounts: []string{"aigw-system/*"},
		AllowSameCA:            true,
	})

	// 1. Unauthenticated peer is rejected with PermissionDenied.
	_, err := srv.Report(ctx, &aigwv1.UsageBatch{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for unauthenticated peer, got %v", err)
	}

	// 2. Disallowed SPIFFE SA is rejected.
	rogueCtx := spiffePeerContext(ctx, "spiffe://cluster.local/ns/default/sa/rogue")
	_, err = srv.Report(rogueCtx, &aigwv1.UsageBatch{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for rogue SA, got %v", err)
	}

	// 3. Allowed SPIFFE SA can report usage & billing events.
	gwCtx := spiffePeerContext(ctx, "spiffe://cluster.local/ns/aigw-system/sa/aigw-gateway")
	ack, err := srv.Report(gwCtx, &aigwv1.UsageBatch{
		Reports: []*aigwv1.UsageReport{{
			EventId:     "u-1",
			RequestUuid: "req-1",
			NodeId:      "gw-01",
			Identity:    &aigwv1.RequestIdentity{TeamId: "team-a"},
		}},
	})
	if err != nil {
		t.Fatalf("Report failed: %v", err)
	}
	if ack.GetAccepted() != 1 || len(ack.GetRejected()) != 0 {
		t.Fatalf("unexpected usage ack: %+v", ack)
	}

	bAck, err := srv.Publish(gwCtx, &aigwv1.BillingBatch{
		Events: []*aigwv1.BillingEvent{{
			EventId:               "b-1",
			RequestUuid:           "req-1",
			ReservationId:         "res-1",
			NodeId:                "gw-01",
			Identity:              &aigwv1.RequestIdentity{TeamId: "team-a"},
			EventType:             aigwv1.BillingEventType_BILLING_RESERVE,
			Currency:              "USD",
			EstimatedAmountMicros: proto.Int64(1000),
		}},
	})
	if err != nil {
		t.Fatalf("Publish failed: %v", err)
	}
	if bAck.GetAccepted() != 1 || len(bAck.GetRejected()) != 0 {
		t.Fatalf("unexpected billing ack: %+v", bAck)
	}

	// 4. Explicit NodeGrant restricts node_id and team_id per record.
	if _, err := st.UpsertNodeGrant(ctx, domain.NodeGrant{
		GrantID:        "g1",
		PeerIdentity:   "spiffe://cluster.local/ns/aigw-system/sa/aigw-gateway",
		AllowedNodeIDs: []string{"gw-01"},
		AllowedTeams:   []string{"team-a"},
	}, "test"); err != nil {
		t.Fatal(err)
	}

	ack, err = srv.Report(gwCtx, &aigwv1.UsageBatch{
		Reports: []*aigwv1.UsageReport{
			{EventId: "u-ok", RequestUuid: "req-2", NodeId: "gw-01", Identity: &aigwv1.RequestIdentity{TeamId: "team-a"}},
			{EventId: "u-bad-node", RequestUuid: "req-3", NodeId: "gw-99", Identity: &aigwv1.RequestIdentity{TeamId: "team-a"}},
			{EventId: "u-bad-team", RequestUuid: "req-4", NodeId: "gw-01", Identity: &aigwv1.RequestIdentity{TeamId: "team-b"}},
		},
	})
	if err != nil {
		t.Fatalf("Report with NodeGrant failed: %v", err)
	}
	if ack.GetAccepted() != 1 || len(ack.GetRejected()) != 2 {
		t.Fatalf("expected 1 accepted and 2 rejected, got accepted=%d rejected=%v", ack.GetAccepted(), ack.GetRejected())
	}
}
