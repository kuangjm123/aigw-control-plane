// Package xds implements the Envoy v3 SotW AggregatedDiscoveryService (ADS)
// server with per-node least-privilege snapshots, ["__none__"] sentinel
// handling, make-before-break push ordering, and NACK circuit breaking.
package xds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"go-voy/pkg/xds"

	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
)

// pushOrder enforces Make-Before-Break delivery priority across TypeURLs.
var pushOrder = []string{
	string(xds.SecretType),
	string(xds.ClusterType),
	string(xds.EndpointType),
	string(xds.TeamMemberType),
	string(xds.RateLimitPolicyType),
	string(xds.QuotaPolicyType),
	string(xds.ProviderPoolType),
	string(xds.FallbackPolicyType),
	string(xds.RouteGroupType),
	string(xds.VirtualKeyType),
	string(xds.RouteType),
	string(xds.ListenerType),
}

// Metrics tracks ADS server counters.
type Metrics struct {
	ConnectedNodes atomic.Int64
	PushTotal      atomic.Uint64
	ACKTotal       atomic.Uint64
	NACKTotal      atomic.Uint64
	CompileCount   atomic.Uint64
}

type subWatchState struct {
	typeURL         string
	names           []string
	subscribed      bool
	lastSentVersion string
	lastSentNonce   string
	ackedVersion    string
	rejectedVersion string
	lastError       string
	updatedAt       time.Time
}

type activeStream struct {
	id           int64
	nodeID       string
	nodeCluster  string
	peerIdentity string
	peerIDs      []string
	verified     bool
	notifyCh     chan struct{}

	mu   sync.Mutex
	subs map[string]*subWatchState
}

func (s *activeStream) triggerPush() {
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

// Server implements discoveryv3.AggregatedDiscoveryServiceServer.
type Server struct {
	discoveryv3.UnimplementedAggregatedDiscoveryServiceServer

	instanceID  string
	requireMTLS bool
	trustPolicy TrustPolicy
	store       store.ConfigStore
	compiler    *compiler.Compiler
	metrics     *Metrics

	mu           sync.RWMutex
	lastRevision int64
	bundle       *domain.FullConfigBundle
	snapshots    map[string]*compiler.NodeSnapshot // keyed by nodeID
	streams      map[int64]*activeStream
	nextStreamID atomic.Int64
	nonceSeq     atomic.Uint64
}

// NewServer creates an ADS server backed by st and comp.
func NewServer(instanceID string, requireMTLS bool, st store.ConfigStore, comp *compiler.Compiler) *Server {
	return &Server{
		instanceID:  instanceID,
		requireMTLS: requireMTLS,
		store:       st,
		compiler:    comp,
		metrics:     &Metrics{},
		snapshots:   make(map[string]*compiler.NodeSnapshot),
		streams:     make(map[int64]*activeStream),
	}
}

// SetTrustPolicy configures default SPIFFE ServiceAccount trust for CA-signed nodes.
func (s *Server) SetTrustPolicy(p TrustPolicy) {
	s.mu.Lock()
	s.trustPolicy = p
	s.mu.Unlock()
}

// Metrics returns live ADS server counters.
func (s *Server) Metrics() *Metrics {
	return s.metrics
}

// Reload compiles snapshots for all currently connected nodes from the latest
// store bundle and notifies streams whose TypeURL versions changed.
func (s *Server) Reload(ctx context.Context) error {
	bundle, err := s.store.LoadFullBundle(ctx)
	if err != nil {
		return err
	}

	s.mu.RLock()
	trustPolicy := s.trustPolicy
	type nodeReq struct {
		nodeID   string
		peerIDs  []string
		verified bool
	}
	nodes := make(map[string]nodeReq)
	for _, st := range s.streams {
		st.mu.Lock()
		nid := st.nodeID
		pids := st.peerIDs
		ver := st.verified
		st.mu.Unlock()
		if nid != "" {
			nodes[nid] = nodeReq{
				nodeID:   nid,
				peerIDs:  pids,
				verified: ver,
			}
		}
	}
	s.mu.RUnlock()

	compiled := make(map[string]*compiler.NodeSnapshot, len(nodes))
	// Deduplicate snapshot compilation across nodes that share an identical
	// NodeGrant fingerprint (avoids O(N) redundant secret decryption & proto marshaling).
	sharedByGrant := make(map[string]*compiler.NodeSnapshot)
	for nodeID, req := range nodes {
		grant, _, err := resolveNodeGrantWithPolicy(s.requireMTLS, trustPolicy, req.peerIDs, req.verified, nodeID, bundle.NodeGrants)
		if err != nil {
			log.Printf("xds: node %q authorization revoked during reload: %v", nodeID, err)
			continue
		}
		gKey := grantFingerprint(grant)
		if cached, ok := sharedByGrant[gKey]; ok {
			cp := *cached
			cp.NodeID = nodeID
			compiled[nodeID] = &cp
			continue
		}
		snap, err := s.compiler.CompileForNode(nodeID, grant, bundle)
		if err != nil {
			return fmt.Errorf("compile snapshot for node %q: %w", nodeID, err)
		}
		sharedByGrant[gKey] = snap
		compiled[nodeID] = snap
	}
	s.metrics.CompileCount.Add(1)

	s.mu.Lock()
	s.lastRevision = bundle.Revision
	s.bundle = bundle
	s.snapshots = compiled
	activeList := make([]*activeStream, 0, len(s.streams))
	for _, st := range s.streams {
		activeList = append(activeList, st)
	}
	s.mu.Unlock()

	for _, st := range activeList {
		st.triggerPush()
	}
	return nil
}

// RunSyncLoop watches change notifications (with debounce) and falls back to
// periodic revision polling until ctx is canceled.
func (s *Server) RunSyncLoop(ctx context.Context, changes <-chan int64, debounce, pollInterval time.Duration) {
	if debounce <= 0 {
		debounce = 150 * time.Millisecond
	}
	if pollInterval <= 0 {
		pollInterval = 15 * time.Second
	}
	if err := s.Reload(ctx); err != nil && ctx.Err() == nil {
		log.Printf("xds: initial reload error: %v", err)
	}

	pollTicker := time.NewTicker(pollInterval)
	defer pollTicker.Stop()

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time

	armDebounce := func() {
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(debounce)
			debounceCh = debounceTimer.C
		} else {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer.Reset(debounce)
		}
	}

	for {
		select {
		case <-ctx.Done():
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			return
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			armDebounce()
		case <-debounceCh:
			debounceCh = nil
			debounceTimer = nil
			if err := s.Reload(ctx); err != nil && ctx.Err() == nil {
				log.Printf("xds: reload on change error: %v", err)
			}
		case <-pollTicker.C:
			latest, err := s.store.LatestRevision(ctx)
			if err != nil {
				continue
			}
			s.mu.RLock()
			cur := s.lastRevision
			s.mu.RUnlock()
			if latest > cur {
				if err := s.Reload(ctx); err != nil && ctx.Err() == nil {
					log.Printf("xds: poll reload error: %v", err)
				}
			}
		}
	}
}

// StreamAggregatedResources implements Envoy v3 SotW ADS bidirectional streaming.
func (s *Server) StreamAggregatedResources(stream discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesServer) error {
	ctx := stream.Context()
	peerIDs, verified := PeerIdentitiesFromContext(ctx)
	if s.requireMTLS && !verified {
		return status.Error(codes.PermissionDenied, "verified mTLS client certificate is required")
	}

	st := &activeStream{
		id:       s.nextStreamID.Add(1),
		peerIDs:  peerIDs,
		verified: verified,
		notifyCh: make(chan struct{}, 1),
		subs:     make(map[string]*subWatchState),
	}

	s.mu.Lock()
	s.streams[st.id] = st
	s.mu.Unlock()
	s.metrics.ConnectedNodes.Add(1)

	defer func() {
		s.metrics.ConnectedNodes.Add(-1)
		s.mu.Lock()
		delete(s.streams, st.id)
		s.mu.Unlock()
		if st.nodeID != "" {
			s.persistSyncStatus(context.Background(), st, false)
		}
	}()

	reqCh := make(chan *discoveryv3.DiscoveryRequest, 16)
	recvErrCh := make(chan error, 1)
	go func() {
		for {
			req, err := stream.Recv()
			if err != nil {
				recvErrCh <- err
				return
			}
			select {
			case reqCh <- req:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-recvErrCh:
			if err == io.EOF {
				return nil
			}
			return err
		case req := <-reqCh:
			if err := s.handleRequest(ctx, stream, st, req); err != nil {
				return err
			}
		case <-st.notifyCh:
			if err := s.pushPending(stream, st); err != nil {
				return err
			}
		}
	}
}

func (s *Server) handleRequest(
	ctx context.Context,
	stream discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesServer,
	st *activeStream,
	req *discoveryv3.DiscoveryRequest,
) error {
	if st.nodeID == "" {
		nodeID := req.GetNode().GetId()
		if nodeID == "" {
			return status.Error(codes.InvalidArgument, "discovery_request.node.id is required")
		}
		if err := s.ensureNodeSnapshot(ctx, st, nodeID, req.GetNode().GetCluster()); err != nil {
			return err
		}
	}

	typeURL := req.GetTypeUrl()
	if typeURL == "" {
		return nil
	}

	st.mu.Lock()
	ws, ok := st.subs[typeURL]
	if !ok {
		ws = &subWatchState{typeURL: typeURL}
		st.subs[typeURL] = ws
	}
	ws.subscribed = true
	ws.names = append([]string(nil), req.GetResourceNames()...)
	ws.updatedAt = time.Now().UTC()

	isAckOrNack := req.GetResponseNonce() != "" && req.GetResponseNonce() == ws.lastSentNonce
	if req.GetErrorDetail() != nil {
		// NACK received: record rejectedVersion to break retry loops.
		ws.rejectedVersion = ws.lastSentVersion
		ws.lastError = req.GetErrorDetail().GetMessage()
		s.metrics.NACKTotal.Add(1)
		log.Printf("xds: NACK from node=%q type=%s rejected_version=%q err=%q",
			st.nodeID, typeURL, ws.rejectedVersion, ws.lastError)
		st.mu.Unlock()
		s.persistSyncStatus(ctx, st, true)
		return nil
	}
	if isAckOrNack {
		ws.ackedVersion = req.GetVersionInfo()
		ws.lastError = ""
		ws.rejectedVersion = ""
		s.metrics.ACKTotal.Add(1)
		st.mu.Unlock()
		go s.persistSyncStatus(context.Background(), st, true)
		return nil
	}
	// Initial subscription or SetResourceNames update.
	if req.GetVersionInfo() != "" && ws.ackedVersion == "" {
		ws.ackedVersion = req.GetVersionInfo()
	}
	st.mu.Unlock()

	return s.pushPending(stream, st)
}

func (s *Server) ensureNodeSnapshot(ctx context.Context, st *activeStream, nodeID, nodeCluster string) error {
	s.mu.RLock()
	bundle := s.bundle
	snap := s.snapshots[nodeID]
	s.mu.RUnlock()

	if bundle == nil {
		var err error
		bundle, err = s.store.LoadFullBundle(ctx)
		if err != nil {
			return status.Errorf(codes.Unavailable, "load config bundle: %v", err)
		}
		s.mu.Lock()
		if s.bundle == nil {
			s.bundle = bundle
			s.lastRevision = bundle.Revision
		} else {
			bundle = s.bundle
		}
		s.mu.Unlock()
	}

	s.mu.RLock()
	trustPolicy := s.trustPolicy
	s.mu.RUnlock()
	grant, peerID, err := resolveNodeGrantWithPolicy(s.requireMTLS, trustPolicy, st.peerIDs, st.verified, nodeID, bundle.NodeGrants)
	if err != nil {
		return err
	}
	st.mu.Lock()
	st.nodeID = nodeID
	st.nodeCluster = nodeCluster
	st.peerIdentity = peerID
	st.mu.Unlock()

	if snap == nil {
		snap, err = s.compiler.CompileForNode(nodeID, grant, bundle)
		if err != nil {
			return status.Errorf(codes.Internal, "compile node snapshot: %v", err)
		}
		s.mu.Lock()
		s.snapshots[nodeID] = snap
		s.mu.Unlock()
	}
	s.persistSyncStatus(ctx, st, true)
	return nil
}

func (s *Server) pushPending(
	stream discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesServer,
	st *activeStream,
) error {
	if st.nodeID == "" {
		return nil
	}
	s.mu.RLock()
	snap := s.snapshots[st.nodeID]
	s.mu.RUnlock()
	if snap == nil {
		return nil
	}

	for _, typeURL := range pushOrder {
		set, ok := snap.Types[typeURL]
		if !ok {
			continue
		}

		st.mu.Lock()
		ws, subscribed := st.subs[typeURL]
		if !subscribed || !ws.subscribed {
			st.mu.Unlock()
			continue
		}

		// Handle ["__none__"] empty-subscription sentinel for EDS / SDS.
		if !set.Wildcard && len(ws.names) == 1 && ws.names[0] == "__none__" {
			if ws.ackedVersion == "" && ws.lastSentVersion == "" {
				nonce := s.nextNonce()
				ws.lastSentVersion = "empty-0"
				ws.lastSentNonce = nonce
				st.mu.Unlock()
				if err := stream.Send(&discoveryv3.DiscoveryResponse{
					TypeUrl:     typeURL,
					VersionInfo: "empty-0",
					Nonce:       nonce,
				}); err != nil {
					return err
				}
				s.metrics.PushTotal.Add(1)
				continue
			}
			st.mu.Unlock()
			continue
		}

		var (
			outResources []*anypb.Any
			targetVer    string
		)
		if set.Wildcard || len(ws.names) == 0 {
			names := make([]string, 0, len(set.Resources))
			for k := range set.Resources {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				outResources = append(outResources, set.Resources[k])
			}
			targetVer = set.Version
		} else {
			reqNames := append([]string(nil), ws.names...)
			sort.Strings(reqNames)
			h := sha256.New()
			h.Write([]byte(typeURL))
			for _, name := range reqNames {
				if res, exists := set.Resources[name]; exists {
					outResources = append(outResources, res)
					h.Write([]byte{0})
					h.Write([]byte(name))
					h.Write([]byte{0})
					h.Write(res.GetValue())
				}
			}
			targetVer = "v-" + hex.EncodeToString(h.Sum(nil))[:12]
		}

		// Skip if already ACKed, already sent on this stream, or rejected (NACK circuit breaker).
		if targetVer == ws.ackedVersion || targetVer == ws.lastSentVersion || targetVer == ws.rejectedVersion {
			st.mu.Unlock()
			continue
		}

		nonce := s.nextNonce()
		ws.lastSentVersion = targetVer
		ws.lastSentNonce = nonce
		st.mu.Unlock()

		if err := stream.Send(&discoveryv3.DiscoveryResponse{
			TypeUrl:     typeURL,
			VersionInfo: targetVer,
			Nonce:       nonce,
			Resources:   outResources,
		}); err != nil {
			return err
		}
		s.metrics.PushTotal.Add(1)
	}
	return nil
}

func (s *Server) nextNonce() string {
	return fmt.Sprintf("n-%d", s.nonceSeq.Add(1))
}

func (s *Server) persistSyncStatus(ctx context.Context, st *activeStream, connected bool) {
	st.mu.Lock()
	states := make(map[string]domain.TypeSyncState, len(st.subs))
	for k, ws := range st.subs {
		states[k] = domain.TypeSyncState{
			ACKVersion:  ws.ackedVersion,
			NACKVersion: ws.rejectedVersion,
			LastError:   ws.lastError,
			UpdatedAt:   ws.updatedAt,
		}
	}
	syncSt := domain.NodeSyncStatus{
		NodeID:       st.nodeID,
		NodeCluster:  st.nodeCluster,
		PeerIdentity: st.peerIdentity,
		CPInstanceID: s.instanceID,
		Connected:    connected,
		TypeStates:   states,
		LastSeenAt:   time.Now().UTC(),
	}
	st.mu.Unlock()

	_ = s.store.UpsertNodeSyncStatus(ctx, syncSt)
}

func grantFingerprint(g *domain.NodeGrant) string {
	if g == nil {
		return "__global__"
	}
	return fmt.Sprintf("id=%s|teams=%v|clusters=%v|routes=%v|lsec=%v",
		g.GrantID, g.AllowedTeams, g.AllowedClusters, g.RouteConfigNames, g.ListenerSecrets)
}
