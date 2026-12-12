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

func resolveNodeGrant(requireMTLS bool, peerIDs []string, verified bool, nodeID string, grants []domain.NodeGrant) (*domain.NodeGrant, string, error) {
	if requireMTLS && !verified {
		return nil, "", status.Error(codes.PermissionDenied, "verified mTLS client certificate is required")
	}
	if len(grants) == 0 {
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
	return nil, "", status.Errorf(codes.PermissionDenied, "peer identities %v have no matching node_grant", peerIDs)
}
