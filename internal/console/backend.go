// Package console provides configuration persistence backends (file snapshot
// and Kubernetes CRD/ConfigMap writer) for the standalone aigw-console process.
package console

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"aigw-control-plane/internal/gitops"
	"aigw-control-plane/internal/store"
)

// ExportSnapshotToDir exports the full control-plane bundle as a declarative
// GitOps YAML file in dir so file-based control planes can reload it.
func ExportSnapshotToDir(ctx context.Context, st store.ConfigStore, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	eng := gitops.NewEngine(st, nil)
	raw, err := eng.Export(ctx)
	if err != nil {
		return "", err
	}
	target := filepath.Join(dir, "aigw-snapshot.yaml")
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		return "", err
	}
	return target, nil
}

// RunFileSyncLoop exports config changes to dir whenever store revisions advance.
func RunFileSyncLoop(ctx context.Context, st store.ConfigStore, dir string, changes <-chan int64) {
	_, _ = ExportSnapshotToDir(ctx, st, dir)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			_, _ = ExportSnapshotToDir(ctx, st, dir)
		case <-ticker.C:
			_, _ = ExportSnapshotToDir(ctx, st, dir)
		}
	}
}

// K8sCRWriter writes console-managed resources directly as aigw.govoy.io/v1alpha1
// custom resources in Kubernetes.
type K8sCRWriter struct {
	dyn       dynamic.Interface
	namespace string
}

// NewK8sCRWriter creates a K8sCRWriter targeting namespace.
func NewK8sCRWriter(dyn dynamic.Interface, namespace string) *K8sCRWriter {
	if namespace == "" {
		namespace = "aigw-system"
	}
	return &K8sCRWriter{dyn: dyn, namespace: namespace}
}

// UpsertCR creates or updates an aigw.govoy.io/v1alpha1 CR in Kubernetes.
func (w *K8sCRWriter) UpsertCR(ctx context.Context, plural, kind, name string, spec any) error {
	rawSpec, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	var specMap map[string]any
	if err := json.Unmarshal(rawSpec, &specMap); err != nil {
		return err
	}
	gvr := schema.GroupVersionResource{Group: "aigw.govoy.io", Version: "v1alpha1", Resource: plural}
	rc := w.dyn.Resource(gvr).Namespace(w.namespace)
	existing, err := rc.Get(ctx, name, metav1.GetOptions{})
	if err == nil {
		existing.Object["spec"] = specMap
		_, err = rc.Update(ctx, existing, metav1.UpdateOptions{})
		return err
	}
	obj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "aigw.govoy.io/v1alpha1",
			"kind":       kind,
			"metadata": map[string]any{
				"name":      name,
				"namespace": w.namespace,
			},
			"spec": specMap,
		},
	}
	if _, err := rc.Create(ctx, obj, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("create %s/%s: %w", kind, name, err)
	}
	return nil
}
