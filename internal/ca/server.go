package ca

import (
	"context"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	cav1 "go-voy/api/ca/v1"
)

// Server implements cav1.CertificateAuthorityServer.
type Server struct {
	cav1.UnimplementedCertificateAuthorityServer
	ca   *CA
	auth Authenticator
}

// NewServer creates a CA gRPC server backed by ca and auth.
func NewServer(ca *CA, auth Authenticator) *Server {
	return &Server{ca: ca, auth: auth}
}

// CreateCertificate authenticates the caller's Bearer token, verifies the CSR
// matches the authenticated SPIFFE identity, and signs a short-lived certificate chain.
func (s *Server) CreateCertificate(ctx context.Context, req *cav1.CreateCertificateRequest) (*cav1.CreateCertificateResponse, error) {
	if req == nil || strings.TrimSpace(req.GetCsrPem()) == "" {
		return nil, status.Error(codes.InvalidArgument, "csr_pem is required")
	}
	token, err := extractBearerToken(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	spiffeID, err := s.auth.Authenticate(ctx, token)
	if err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "authenticate workload: %v", err)
	}
	var ttl time.Duration
	if req.GetValiditySeconds() > 0 {
		ttl = time.Duration(req.GetValiditySeconds()) * time.Second
	}
	chain, err := s.ca.SignCSR(req.GetCsrPem(), spiffeID, ttl)
	if err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "sign csr: %v", err)
	}
	return &cav1.CreateCertificateResponse{CertChainPem: chain}, nil
}

func extractBearerToken(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "missing gRPC metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return "", status.Error(codes.Unauthenticated, "missing authorization metadata")
	}
	raw := strings.TrimSpace(vals[0])
	parts := strings.SplitN(raw, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", status.Error(codes.Unauthenticated, "invalid authorization bearer token")
	}
	return strings.TrimSpace(parts[1]), nil
}
