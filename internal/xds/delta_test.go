package xds_test

import (
	"context"
	"net"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/xds"
)

func TestDeltaADSIncrementalPushAndRemoval(t *testing.T) {
	st := memory.New()
	keys, _ := crypto.NewEphemeralKeyRing()
	comp := compiler.New(keys)
	srv := xds.NewServer("cp-delta-test", false, st, comp)

	// Seed 2 clusters initially.
	_, _ = st.UpsertCluster(context.Background(), domain.Cluster{
		Name: "c1", DiscoveryType: "STATIC", LBPolicy: "ROUND_ROBIN",
		ConnectTimeoutMs: 1000, MaxConnections: 64,
		Endpoints: []domain.Endpoint{{Address: "127.0.0.1", Port: 8001, Weight: 1, Enabled: true}},
	}, "test")
	_, _ = st.UpsertCluster(context.Background(), domain.Cluster{
		Name: "c2", DiscoveryType: "STATIC", LBPolicy: "ROUND_ROBIN",
		ConnectTimeoutMs: 1000, MaxConnections: 64,
		Endpoints: []domain.Endpoint{{Address: "127.0.0.1", Port: 8002, Weight: 1, Enabled: true}},
	}, "test")

	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, "bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	cli := discoveryv3.NewAggregatedDiscoveryServiceClient(conn)
	stream, err := cli.DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Subscribe wildcard to CDS.
	if err := stream.Send(&discoveryv3.DeltaDiscoveryRequest{
		Node:    &corev3.Node{Id: "node-delta-1"},
		TypeUrl: "type.googleapis.com/envoy.config.cluster.v3.Cluster",
	}); err != nil {
		t.Fatal(err)
	}
	resp1, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if len(resp1.GetResources()) != 2 || len(resp1.GetRemovedResources()) != 0 {
		t.Fatalf("initial delta expected 2 resources, got %d upserts / %d removed", len(resp1.GetResources()), len(resp1.GetRemovedResources()))
	}
	// ACK initial delta.
	_ = stream.Send(&discoveryv3.DeltaDiscoveryRequest{
		TypeUrl:       resp1.GetTypeUrl(),
		ResponseNonce: resp1.GetNonce(),
	})

	// Add c3 and delete c1 -> Delta response must send ONLY c3 upsert and c1 removal (NOT unchanged c2)!
	_, _ = st.UpsertCluster(ctx, domain.Cluster{
		Name: "c3", DiscoveryType: "STATIC", LBPolicy: "ROUND_ROBIN",
		ConnectTimeoutMs: 1000, MaxConnections: 64,
		Endpoints: []domain.Endpoint{{Address: "127.0.0.1", Port: 8003, Weight: 1, Enabled: true}},
	}, "test")
	_ = st.DeleteCluster(ctx, "c1", "test")
	if err := srv.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	resp2, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if len(resp2.GetResources()) != 1 || resp2.GetResources()[0].GetName() != "c3" {
		t.Fatalf("expected only c3 upsert in delta, got %+v", resp2.GetResources())
	}
	if len(resp2.GetRemovedResources()) != 1 || resp2.GetRemovedResources()[0] != "c1" {
		t.Fatalf("expected only c1 removal in delta, got %+v", resp2.GetRemovedResources())
	}
}
