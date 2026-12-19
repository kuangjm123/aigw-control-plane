package xds

import (
	"context"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"aigw-control-plane/internal/domain"
)

// PeerIdentitiesFromContext extracts verified mTLS SANs and Subject CN from a
// gRPC peer context.
func PeerIdentitiesFromContext(ctx context.Context) ([]string, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return nil, false
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil, false
	}
	leaf := tlsInfo.State.VerifiedChains[0][0]
	var out []string
	seen := make(map[string]struct{})
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, u := range leaf.URIs {
		add(u.String())
	}
	for _, d := range leaf.DNSNames {
		add(d)
	}
	add(leaf.Subject.CommonName)
	return out, len(out) > 0
}

// TrustPolicy defines Higress-style default trust for workloads presenting
// CA-signed SPIFFE certificates from allowed namespaces/ServiceAccounts.
type TrustPolicy struct {
	TrustDomain            string
	AllowedServiceAccounts []string // entries of "ns/sa", "ns/*", or "*/*"
	AllowSameCA            bool
}

// ParseSPIFFEID parses spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>.
func ParseSPIFFEID(uri string) (trustDomain, namespace, serviceAccount string, ok bool) {
	if !strings.HasPrefix(uri, "spiffe://") {
		return "", "", "", false
	}
	rest := strings.TrimPrefix(uri, "spiffe://")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", "", false
	}
	trustDomain = rest[:slash]
	parts := strings.Split(strings.TrimPrefix(rest[slash:], "/"), "/")
	if len(parts) != 4 || parts[0] != "ns" || parts[2] != "sa" || parts[1] == "" || parts[3] == "" {
		return "", "", "", false
	}
	return trustDomain, parts[1], parts[3], true
}

func (p TrustPolicy) isAllowed(peerIDs []string) (string, bool) {
	if !p.AllowSameCA {
		return "", false
	}
	tdWant := p.TrustDomain
	if tdWant == "" {
		tdWant = "cluster.local"
	}
	for _, id := range peerIDs {
		td, ns, sa, ok := ParseSPIFFEID(id)
		if !ok || td != tdWant {
			continue
		}
		if len(p.AllowedServiceAccounts) == 0 {
			return id, true
		}
		for _, rule := range p.AllowedServiceAccounts {
			rule = strings.TrimSpace(rule)
			if rule == "*/*" || rule == ns+"/"+sa || rule == ns+"/*" {
				return id, true
			}
		}
	}
	return "", false
}

func resolveNodeGrant(requireMTLS bool, peerIDs []string, verified bool, nodeID string, grants []domain.NodeGrant) (*domain.NodeGrant, string, error) {
	return resolveNodeGrantWithPolicy(requireMTLS, TrustPolicy{}, peerIDs, verified, nodeID, grants)
}

// ResolveNodeGrantWithPolicy validates mTLS peer identities against either
// explicit NodeGrants or a fallback SPIFFE TrustPolicy.
func ResolveNodeGrantWithPolicy(requireMTLS bool, policy TrustPolicy, peerIDs []string, verified bool, nodeID string, grants []domain.NodeGrant) (*domain.NodeGrant, string, error) {
	return resolveNodeGrantWithPolicy(requireMTLS, policy, peerIDs, verified, nodeID, grants)
}

// AuthorizePeerWithPolicy verifies that the calling gRPC peer is authorized by
// either an explicit NodeGrant or the fallback SPIFFE TrustPolicy, without
// requiring a specific node_id up front.
func AuthorizePeerWithPolicy(requireMTLS bool, policy TrustPolicy, peerIDs []string, verified bool, grants []domain.NodeGrant) (string, error) {
	if requireMTLS && !verified {
		return "", status.Error(codes.PermissionDenied, "verified mTLS client certificate is required")
	}
	if len(grants) == 0 {
		if policy.AllowSameCA {
			if matched, ok := policy.isAllowed(peerIDs); ok {
				return matched, nil
			}
			return "", status.Errorf(codes.PermissionDenied, "peer identities %v are not in allowed service accounts", peerIDs)
		}
		if len(peerIDs) > 0 {
			return peerIDs[0], nil
		}
		return "", nil
	}
	if !verified {
		return "", status.Error(codes.PermissionDenied, "verified mTLS client certificate is required for node authorization")
	}
	for _, g := range grants {
		if slices.Contains(peerIDs, g.PeerIdentity) {
			return g.PeerIdentity, nil
		}
	}
	if matched, ok := policy.isAllowed(peerIDs); ok {
		return matched, nil
	}
	return "", status.Errorf(codes.PermissionDenied, "peer identities %v have no matching node_grant", peerIDs)
}

func resolveNodeGrantWithPolicy(requireMTLS bool, policy TrustPolicy, peerIDs []string, verified bool, nodeID string, grants []domain.NodeGrant) (*domain.NodeGrant, string, error) {
	if requireMTLS && !verified {
		return nil, "", status.Error(codes.PermissionDenied, "verified mTLS client certificate is required")
	}
	if len(grants) == 0 {
		if policy.AllowSameCA {
			if matched, ok := policy.isAllowed(peerIDs); ok {
				return nil, matched, nil
			}
			return nil, "", status.Errorf(codes.PermissionDenied, "peer identities %v are not in allowed service accounts", peerIDs)
		}
		if len(peerIDs) > 0 {
			return nil, peerIDs[0], nil
		}
		return nil, "", nil
	}
	if !verified {
		return nil, "", status.Error(codes.PermissionDenied, "verified mTLS client certificate is required for node authorization")
	}
	for _, g := range grants {
		if slices.Contains(peerIDs, g.PeerIdentity) {
			if len(g.AllowedNodeIDs) > 0 && (nodeID == "" || !slices.Contains(g.AllowedNodeIDs, nodeID)) {
				return nil, g.PeerIdentity, status.Errorf(codes.PermissionDenied, "node_id %q is not authorized for peer %q", nodeID, g.PeerIdentity)
			}
			cp := g
			return &cp, g.PeerIdentity, nil
		}
	}
	if matched, ok := policy.isAllowed(peerIDs); ok {
		return nil, matched, nil
	}
	return nil, "", status.Errorf(codes.PermissionDenied, "peer identities %v have no matching node_grant", peerIDs)
}
