package gitops

import (
	"context"
	"strings"
	"testing"

	"go-voy/pkg/aigw"

	"aigw-control-plane/internal/crypto"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store/memory"
	"aigw-control-plane/internal/validator"
)

func TestGitOpsPlanApplyPruneExport(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	keys, _ := crypto.NewEphemeralKeyRing()
	_, nonce, ct, sha, _ := keys.Encrypt("sds/openai-k1", 1, "GENERIC", []byte("sk-test"))
	_, _ = st.PutSecret(ctx, domain.SecretMeta{
		Name: "sds/openai-k1", Kind: domain.SecretKindGeneric, Purpose: domain.PurposeProviderCredential,
	}, domain.SecretVersion{KeyID: "v1", Nonce: nonce, Ciphertext: ct, PayloadSHA256: sha}, "test")

	val := validator.New(st, validator.Policy{
		BaseURL:             aigw.BaseURLPolicy{AllowedDomains: []string{"api.openai.com"}, BlockPrivateIPs: false},
		MaxFallbackAttempts: 5,
	})
	eng := NewEngine(st, val)

	manifestV1 := `
apiVersion: aigw.govoy.io/v1alpha1
kind: AiCluster
metadata:
  name: openai-prod
spec:
  discovery_type: STATIC
  lb_policy: ROUND_ROBIN
  ai_provider: openai
  ai_base_url: https://api.openai.com
  ai_api_style: API_STYLE_OPENAI_CHAT_COMPLETIONS
  ai_supports_streaming: true
  tls_enabled: true
  endpoints:
    - address: 127.0.0.1
      port: 8443
      weight: 1
      enabled: true
---
apiVersion: aigw.govoy.io/v1alpha1
kind: AiProviderPool
metadata:
  name: pool/openai
spec:
  selection: TARGET_SELECTION_WEIGHTED_ROUND_ROBIN
  targets:
    - name: k1
      cluster: openai-prod
      credential_secret: sds/openai-k1
      weight: 100
      enabled: true
---
apiVersion: aigw.govoy.io/v1alpha1
kind: AiRoute
metadata:
  name: ai_routes
spec:
  virtual_hosts:
    - name: default
      domains: ["*"]
      routes:
        - name: chat
          match:
            prefix: /v1/chat/completions
          ai:
            provider_pool: pool/openai
            allow_streaming: true
`
	plan, err := eng.Plan(ctx, []byte(manifestV1), false, "repo-a")
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Items) != 3 {
		t.Fatalf("expected 3 plan items, got %d", len(plan.Items))
	}
	if _, err := eng.Apply(ctx, []byte(manifestV1), false, "repo-a", "ci"); err != nil {
		t.Fatalf("Apply v1: %v", err)
	}

	// Manually add a UI-owned team (must NOT be pruned by repo-a GitOps).
	_, _ = st.UpsertTeam(ctx, domain.Team{TeamID: "team_manual", DisplayName: "Manual", Status: "ACTIVE", Source: "UI_API"}, "admin")

	// v2 removes AiRoute, prune=true should delete ai_routes only.
	manifestV2 := strings.Split(manifestV1, "---\napiVersion: aigw.govoy.io/v1alpha1\nkind: AiRoute")[0]
	res2, err := eng.Apply(ctx, []byte(manifestV2), true, "repo-a", "ci")
	if err != nil {
		t.Fatalf("Apply v2 prune: %v", err)
	}
	pruned := false
	for _, it := range res2.Items {
		if it.Kind == "AiRoute" && it.Action == ActionDelete {
			pruned = true
		}
	}
	if !pruned {
		t.Fatal("expected AiRoute to be pruned")
	}
	if _, err := st.GetTeam(ctx, "team_manual"); err != nil {
		t.Fatalf("manual team should not be pruned: %v", err)
	}

	exported, err := eng.Export(ctx)
	if err != nil || !strings.Contains(string(exported), "openai-prod") {
		t.Fatalf("Export failed: err=%v out=%s", err, string(exported))
	}
}
