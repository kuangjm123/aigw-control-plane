package xds_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc"

	"go-voy/pkg/config"
	"go-voy/pkg/server"

	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	cpxds "aigw-control-plane/internal/xds"
)

func reservePort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func TestControlPlaneToGoVoyDynamicLDSHotPortSwitch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Upstream HTTP backend
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cp-lds-ok"))
	}))
	defer upstream.Close()
	upHost, upPortStr, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	upPort, _ := strconv.Atoi(upPortStr)

	// 2. Control Plane Store + Compiler + ADS Server
	st := memory.New()
	keys, err := crypto.NewEphemeralKeyRing()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCluster(ctx, domain.Cluster{
		Name:          "echo_cluster",
		DiscoveryType: "STATIC",
		LBPolicy:      "ROUND_ROBIN",
		Endpoints:     []domain.Endpoint{{Address: upHost, Port: uint32(upPort), Weight: 1, Enabled: true}},
	}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertRouteConfig(ctx, domain.RouteConfig{
		Name: "lds_demo_routes",
		VirtualHosts: []domain.VirtualHost{{
			Name:    "default",
			Domains: []string{"*"},
			Routes: []domain.Route{{
				Name:    "catch_all",
				Match:   domain.RouteMatch{Prefix: "/"},
				Cluster: "echo_cluster",
			}},
		}},
	}, "test"); err != nil {
		t.Fatal(err)
	}

	portA := reservePort(t)
	enableAI := false
	if _, err := st.UpsertListener(ctx, domain.Listener{
		Name:            "dyn_ingress",
		Address:         "127.0.0.1",
		Port:            portA,
		Protocol:        "HTTP",
		RouteConfigName: "lds_demo_routes",
		EnableAIGateway: &enableAI,
	}, "test"); err != nil {
		t.Fatal(err)
	}

	adsSrv := cpxds.NewServer("cp-lds-test", false, st, compiler.New(keys))
	if err := adsSrv.Reload(ctx); err != nil {
		t.Fatalf("adsSrv.Reload: %v", err)
	}
	adsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer()
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(grpcSrv, adsSrv)
	go func() { _ = grpcSrv.Serve(adsLn) }()
	defer grpcSrv.GracefulStop()

	// 3. Real go-voy data plane started with ZERO static listeners (pure Higress-style LDS)
	boot := &config.Bootstrap{
		Node:  config.Node{ID: "govoy-lds-1", Cluster: "lds-prod"},
		Admin: config.Admin{Address: "127.0.0.1:0"},
		Istio: config.IstioConfig{
			ADS: &config.ADSConfig{
				Address:             adsLn.Addr().String(),
				Insecure:            true,
				EnableLDS:           true,
				RequiredTypes:       []string{"CDS", "RDS", "LDS"},
				InitialFetchTimeout: config.Duration(5 * time.Second),
				BackoffBase:         config.Duration(20 * time.Millisecond),
				BackoffMax:          config.Duration(100 * time.Millisecond),
			},
		},
	}
	boot.ApplyDefaults()

	dp, err := server.New(boot)
	if err != nil {
		t.Fatalf("go-voy server.New: %v", err)
	}
	if err := dp.Start(); err != nil {
		t.Fatalf("go-voy server.Start: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = dp.Shutdown(shutCtx)
	}()

	waitGET := func(port uint32) {
		t.Helper()
		client := &http.Client{Timeout: 500 * time.Millisecond}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/test", port))
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && string(body) == "cp-lds-ok" {
					return
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("port %d did not respond with cp-lds-ok before timeout", port)
	}

	// Verify portA works via control-plane LDS.
	waitGET(portA)

	// Hot-switch the listener port in control plane -> Reload -> verify portB works without restarting go-voy!
	portB := reservePort(t)
	if _, err := st.UpsertListener(ctx, domain.Listener{
		Name:            "dyn_ingress",
		Address:         "127.0.0.1",
		Port:            portB,
		Protocol:        "HTTP",
		RouteConfigName: "lds_demo_routes",
		EnableAIGateway: &enableAI,
	}, "test"); err != nil {
		t.Fatal(err)
	}
	if err := adsSrv.Reload(ctx); err != nil {
		t.Fatalf("adsSrv.Reload(portB): %v", err)
	}
	waitGET(portB)
}
