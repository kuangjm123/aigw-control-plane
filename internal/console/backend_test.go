package console

import (
	"context"
	"os"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
)

func TestExportSnapshotToDirAndK8sCRWriter(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	_, _ = st.UpsertCluster(ctx, domain.Cluster{
		Name:             "cl-1",
		DiscoveryType:    "STATIC",
		LBPolicy:         "ROUND_ROBIN",
		ConnectTimeoutMs: 3000,
		MaxConnections:   100,
		Endpoints:        []domain.Endpoint{{Address: "127.0.0.1", Port: 8000, Weight: 1, Enabled: true}},
	}, "test")

	dir := t.TempDir()
	path, err := ExportSnapshotToDir(ctx, st, dir)
	if err != nil {
		t.Fatalf("ExportSnapshotToDir: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || len(data) == 0 {
		t.Fatalf("expected non-empty snapshot file at %s, err=%v", path, err)
	}

	gvr := schema.GroupVersionResource{Group: "aigw.govoy.io", Version: "v1alpha1", Resource: "aiclusters"}
	dynFake := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvr: "AiClusterList"},
	)
	w := NewK8sCRWriter(dynFake, "aigw-system")
	if err := w.UpsertCR(ctx, "aiclusters", "AiCluster", "vllm-1", map[string]any{"discoveryType": "EDS"}); err != nil {
		t.Fatalf("UpsertCR create: %v", err)
	}
	if err := w.UpsertCR(ctx, "aiclusters", "AiCluster", "vllm-1", map[string]any{"discoveryType": "STRICT_DNS"}); err != nil {
		t.Fatalf("UpsertCR update: %v", err)
	}
}
