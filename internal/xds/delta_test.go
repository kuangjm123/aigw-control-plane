package xds_test

import (
	"context"
	"net"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/xds"

	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	cpxds "aigw-control-plane/internal/xds"
)

func startTestDeltaServer(t *testing.T, st *memory.Store, kr *crypto.MasterKeyRing) (*cpxds.Server, discoveryv3.AggregatedDiscoveryServiceClient, func()) {
	t.Helper()
	comp := compiler.New(kr)
	srv := cpxds.NewServer("cp-delta-test", false, st, comp)
	if err := srv.Reload(context.Background()); err != nil {
		t.Fatalf("initial reload: %v", err)
	}

	lis := bufconn.Listen(1024 * 1024)
	grpcSrv := grpc.NewServer()
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial bufconn: %v", err)
	}
	cleanup := func() {
		_ = conn.Close()
		srv.Close()
		grpcSrv.Stop()
		_ = lis.Close()
	}
	return srv, discoveryv3.NewAggregatedDiscoveryServiceClient(conn), cleanup
}

func TestSotWDeprecatedUnimplemented(t *testing.T) {
	st := memory.New()
	kr, err := crypto.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	_, client, cleanup := startTestDeltaServer(t, st, kr)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.StreamAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("open sotw stream: %v", err)
	}
	_, err = stream.Recv()
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("expected codes.Unimplemented for SotW, got %v", err)
	}
}

func TestDeltaADSZeroFanoutAndReconnectDiff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st := memory.New()
	kr, err := crypto.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}

	_, err = st.UpsertCluster(ctx, domain.Cluster{
		Name:             "openai-1",
		DiscoveryType:    "STATIC",
		LBPolicy:         "ROUND_ROBIN",
		ConnectTimeoutMs: 2000,
		Endpoints:        []domain.Endpoint{{Address: "127.0.0.1", Port: 18080, Weight: 1, Enabled: true}},
	}, "test")
	if err != nil {
		t.Fatalf("upsert cluster: %v", err)
	}
	_, err = st.UpsertRouteConfig(ctx, domain.RouteConfig{
		Name: "main",
		VirtualHosts: []domain.VirtualHost{{
			Name:    "default",
			Domains: []string{"*"},
			Routes: []domain.Route{
				{Name: "r1", Match: domain.RouteMatch{Prefix: "/v1/chat"}, Cluster: "openai-1"},
				{Name: "r2", Match: domain.RouteMatch{Prefix: "/v1/embed"}, Cluster: "openai-1"},
			},
		}},
	}, "test")
	if err != nil {
		t.Fatalf("upsert route_config: %v", err)
	}

	srv, client, cleanup := startTestDeltaServer(t, st, kr)
	defer cleanup()

	// 1. Initial connect: receive all 3 fine-grained resources (1 cluster + 2 routes).
	stream, err := client.DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("open delta stream: %v", err)
	}
	if err := stream.Send(&discoveryv3.DeltaDiscoveryRequest{
		Node:                   &corev3.Node{Id: "gw-node-1", Cluster: "gw"},
		TypeUrl:                string(xds.ResourceType),
		ResourceNamesSubscribe: []string{"*"},
	}); err != nil {
		t.Fatalf("send initial: %v", err)
	}

	resp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv initial: %v", err)
	}
	if resp.GetTypeUrl() != string(xds.ResourceType) {
		t.Fatalf("type_url = %q, want %q", resp.GetTypeUrl(), xds.ResourceType)
	}
	if len(resp.GetResources()) != 3 {
		t.Fatalf("initial resources = %d, want 3 (1 cluster + 2 routes)", len(resp.GetResources()))
	}
	known := make(map[string]string, len(resp.GetResources()))
	for _, r := range resp.GetResources() {
		known[r.GetName()] = r.GetVersion()
		var pbRes aigwv1.Resource
		if err := proto.Unmarshal(r.GetResource().GetValue(), &pbRes); err != nil {
			t.Fatalf("unmarshal resource %q: %v", r.GetName(), err)
		}
		if pbRes.GetKey() != r.GetName() {
			t.Fatalf("resource key %q != wire name %q", pbRes.GetKey(), r.GetName())
		}
	}

	// ACK initial frame.
	if err := stream.Send(&discoveryv3.DeltaDiscoveryRequest{
		TypeUrl:       string(xds.ResourceType),
		ResponseNonce: resp.GetNonce(),
	}); err != nil {
		t.Fatalf("send ack: %v", err)
	}

	// 2. Modify ONLY route r2 (leave r1 and cluster untouched) -> ZERO FAN-OUT!
	_, err = st.UpsertRouteConfig(ctx, domain.RouteConfig{
		Name: "main",
		VirtualHosts: []domain.VirtualHost{{
			Name:    "default",
			Domains: []string{"*"},
			Routes: []domain.Route{
				{Name: "r1", Match: domain.RouteMatch{Prefix: "/v1/chat"}, Cluster: "openai-1"},
				{Name: "r2", Match: domain.RouteMatch{Prefix: "/v1/embeddings"}, Cluster: "openai-1"},
			},
		}},
	}, "test")
	if err != nil {
		t.Fatalf("update route_config: %v", err)
	}
	if err := srv.Reload(ctx); err != nil {
		t.Fatalf("reload: %v", err)
	}

	deltaResp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv delta: %v", err)
	}
	if len(deltaResp.GetResources()) != 1 || deltaResp.GetResources()[0].GetName() != xds.RouteKey("main", "default", "r2") {
		t.Fatalf("expected ONLY 1 updated route (r2), got %d resources: %+v", len(deltaResp.GetResources()), deltaResp.GetResources())
	}
	if len(deltaResp.GetRemovedResources()) != 0 {
		t.Fatalf("expected 0 removed resources, got %v", deltaResp.GetRemovedResources())
	}
	known[deltaResp.GetResources()[0].GetName()] = deltaResp.GetResources()[0].GetVersion()

	// Send structured NACK with a warning + error, ensure no crash and metrics increment.
	nackJSON := xds.MarshalDiagnostics([]xds.Diagnostic{
		{Key: xds.RouteKey("main", "default", "r2"), Error: "simulated bad route"},
		{Key: xds.ClusterKey("openai-1"), Warn: "minor warning"},
	})
	if err := stream.Send(&discoveryv3.DeltaDiscoveryRequest{
		TypeUrl:       string(xds.ResourceType),
		ResponseNonce: deltaResp.GetNonce(),
		ErrorDetail:   &statuspb.Status{Code: int32(codes.InvalidArgument), Message: nackJSON},
	}); err != nil {
		t.Fatalf("send nack: %v", err)
	}
	_ = stream.CloseSend()

	// 3. Delete r2 (index 1, keeping r1 at index 0 untouched) while disconnected,
	//    then reconnect with initial_resource_versions.
	_, err = st.UpsertRouteConfig(ctx, domain.RouteConfig{
		Name: "main",
		VirtualHosts: []domain.VirtualHost{{
			Name:    "default",
			Domains: []string{"*"},
			Routes: []domain.Route{
				{Name: "r1", Match: domain.RouteMatch{Prefix: "/v1/chat"}, Cluster: "openai-1"},
			},
		}},
	}, "test")
	if err != nil {
		t.Fatalf("delete r2: %v", err)
	}
	if err := srv.Reload(ctx); err != nil {
		t.Fatalf("reload after delete: %v", err)
	}

	stream2, err := client.DeltaAggregatedResources(ctx)
	if err != nil {
		t.Fatalf("reconnect delta stream: %v", err)
	}
	if err := stream2.Send(&discoveryv3.DeltaDiscoveryRequest{
		Node:                    &corev3.Node{Id: "gw-node-1", Cluster: "gw"},
		TypeUrl:                 string(xds.ResourceType),
		ResourceNamesSubscribe:  []string{"*"},
		InitialResourceVersions: known,
	}); err != nil {
		t.Fatalf("send reconnect initial: %v", err)
	}

	reconnResp, err := stream2.Recv()
	if err != nil {
		t.Fatalf("recv reconnect: %v", err)
	}
	if len(reconnResp.GetResources()) != 0 {
		t.Fatalf("expected 0 unchanged resources re-sent on reconnect, got %d", len(reconnResp.GetResources()))
	}
	if len(reconnResp.GetRemovedResources()) != 1 || reconnResp.GetRemovedResources()[0] != xds.RouteKey("main", "default", "r2") {
		t.Fatalf("expected removed=[%s], got %v", xds.RouteKey("main", "default", "r2"), reconnResp.GetRemovedResources())
	}
	if srv.Metrics().NACKTotal.Load() == 0 || srv.Metrics().WarnTotal.Load() == 0 {
		t.Fatalf("expected NACKTotal>0 and WarnTotal>0, got nack=%d warn=%d",
			srv.Metrics().NACKTotal.Load(), srv.Metrics().WarnTotal.Load())
	}
}
