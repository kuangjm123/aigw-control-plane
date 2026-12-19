package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"aigw-control-plane/internal/store/memory"
)

func TestBridgeManagerNacosConsulZooKeeperDNS(t *testing.T) {
	nacosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"hosts": []map[string]any{
					{"ip": "10.10.1.1", "port": 8000, "weight": 2, "healthy": true, "enabled": true},
					{"ip": "10.10.1.2", "port": 8000, "weight": 1, "healthy": false, "enabled": true},
				},
			},
		})
	}))
	defer nacosSrv.Close()

	consulSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Service": map[string]any{"Address": "10.20.1.5", "Port": 9000}},
		})
	}))
	defer consulSrv.Close()

	zkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"instances": []map[string]any{{"address": "10.30.1.8", "port": 7000}},
		})
	}))
	defer zkSrv.Close()

	st := memory.New()
	mgr := NewBridgeManager(st, nil)
	ctx := context.Background()

	err := mgr.SyncOnce(ctx, RegistryBridgeSpec{
		Registries: []RegistrySource{
			{Name: "nacos-vllm", Type: TypeNacos2, Domain: nacosSrv.URL, ServiceNames: []string{"vllm-svc"}},
			{Name: "consul-qwen", Type: TypeConsul, Domain: consulSrv.URL, ServiceNames: []string{"qwen-svc"}},
			{Name: "zk-embed", Type: TypeZooKeeper, Domain: zkSrv.URL, ServiceNames: []string{"embed-svc"}},
			{Name: "local-dns", Type: TypeDNS, Domain: "localhost", Port: 8080},
		},
	})
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}

	cNacos, err := st.GetCluster(ctx, "reg-nacos-vllm")
	if err != nil || len(cNacos.Endpoints) != 1 || cNacos.Endpoints[0].Address != "10.10.1.1" {
		t.Fatalf("unexpected nacos cluster: %+v err=%v", cNacos, err)
	}
	cConsul, err := st.GetCluster(ctx, "reg-consul-qwen")
	if err != nil || len(cConsul.Endpoints) != 1 || cConsul.Endpoints[0].Port != 9000 {
		t.Fatalf("unexpected consul cluster: %+v err=%v", cConsul, err)
	}
	cZK, err := st.GetCluster(ctx, "reg-zk-embed")
	if err != nil || len(cZK.Endpoints) != 1 || cZK.Endpoints[0].Address != "10.30.1.8" {
		t.Fatalf("unexpected zk cluster: %+v err=%v", cZK, err)
	}
	cDNS, err := st.GetCluster(ctx, "reg-local-dns")
	if err != nil || len(cDNS.Endpoints) == 0 || cDNS.Endpoints[0].Port != 8080 {
		t.Fatalf("unexpected dns cluster: %+v err=%v", cDNS, err)
	}
}
