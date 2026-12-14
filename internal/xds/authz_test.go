package xds

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"aigw-control-plane/internal/domain"
)

func TestResolveNodeGrantWithSPIFFETrustPolicy(t *testing.T) {
	policy := TrustPolicy{
		TrustDomain:            "cluster.local",
		AllowedServiceAccounts: []string{"aigw-system/aigw-gateway", "prod/*"},
		AllowSameCA:            true,
	}

	// 1. Allowed SA without explicit NodeGrant -> trusted by default
	grant, id, err := resolveNodeGrantWithPolicy(true, policy, []string{"spiffe://cluster.local/ns/aigw-system/sa/aigw-gateway"}, true, "gw-01", nil)
	if err != nil {
		t.Fatalf("expected allowed SA to pass: %v", err)
	}
	if grant != nil || id != "spiffe://cluster.local/ns/aigw-system/sa/aigw-gateway" {
		t.Fatalf("unexpected result: grant=%v id=%q", grant, id)
	}

	// 2. Wildcard namespace rule
	if _, _, err := resolveNodeGrantWithPolicy(true, policy, []string{"spiffe://cluster.local/ns/prod/sa/gw-b"}, true, "gw-02", nil); err != nil {
		t.Fatalf("expected prod/* to pass: %v", err)
	}

	// 3. Disallowed namespace/SA -> rejected
	_, _, err = resolveNodeGrantWithPolicy(true, policy, []string{"spiffe://cluster.local/ns/default/sa/rogue"}, true, "gw-03", nil)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for rogue SA, got %v", err)
	}

	// 4. Explicit NodeGrant still restricts AllowedNodeIDs
	grants := []domain.NodeGrant{{
		GrantID:        "g1",
		PeerIdentity:   "spiffe://cluster.local/ns/aigw-system/sa/aigw-gateway",
		AllowedNodeIDs: []string{"only-this-node"},
	}}
	_, _, err = resolveNodeGrantWithPolicy(true, policy, []string{"spiffe://cluster.local/ns/aigw-system/sa/aigw-gateway"}, true, "other-node", grants)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied when NodeGrant restricts node_id, got %v", err)
	}
}
