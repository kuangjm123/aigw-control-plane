// Package xds implements the pure Delta AggregatedDiscoveryService (ADS v3)
// server with a single aggregated Resource TypeURL (govoy.aigw.v1.Resource),
// mTLS + NodeGrant least-privilege filtering, PushQueue coalescing with
// concurrency limiting, stateless xxHash64 versioning, and structured JSON
// NACK/Warning diagnostics.
package xds

import (
	"context"
	"fmt"
	"io"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"golang.org/x/time/rate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go-voy/pkg/xds"

	"aigw-control-plane/internal/compiler"
	"aigw-control-plane/internal/domain"
	"aigw-control-plane/internal/store"
)

const (
	defaultConcurrentPushLimit = 100
	defaultConnRateLimit       = 100 // connections/sec
	defaultConnRateBurst       = 200
)

// Metrics tracks Delta ADS server counters.
type Metrics struct {
	ConnectedNodes atomic.Int64
	PushTotal      atomic.Uint64
	ACKTotal       atomic.Uint64
	NACKTotal      atomic.Uint64
	WarnTotal      atomic.Uint64
	CompileCount   atomic.Uint64
}

type pushEvent struct {
	req  *PushRequest
	done func()
}

type deltaConn struct {
	id            int64
	peerIDs       []string
	verified      bool
	ctx           context.Context
	initializedCh chan struct{}
	reqCh         chan *discoveryv3.DeltaDiscoveryRequest
	pushCh        chan pushEvent

	mu               sync.Mutex
	nodeID           string
	nodeCluster      string
	peerIdentity     string
	grantKey         string
	watched          bool
	sentVersions     map[string]string // resource key -> xxHash64 version last sent
	lastNonce        string
	ackedNonce       string
	lastError        string
	lastErrorVersion string
	updatedAt        time.Time
}

// Server implements pure Delta AggregatedDiscoveryServiceServer.
type Server struct {
	discoveryv3.UnimplementedAggregatedDiscoveryServiceServer

	instanceID          string
	requireMTLS         bool
	trustPolicy         TrustPolicy
	store               store.ConfigStore
	compiler            *compiler.Compiler
	metrics             *Metrics
	pushQueue           *PushQueue
	pushSem             chan struct{}
	connLimiter         *rate.Limiter
	concurrentPushLimit int

	ready atomic.Bool

	mu           sync.RWMutex
	lastRevision int64
	bundle       *domain.FullConfigBundle
	grantSets    map[string]*compiler.GrantResourceSet // keyed by grantFingerprint
	conns        map[int64]*deltaConn
	nextConnID   atomic.Int64
	nonceSeq     atomic.Uint64
	pushVerSeq   atomic.Uint64

	workerOnce sync.Once
	stopCh     chan struct{}
}

// NewServer creates a pure Delta ADS server backed by st and comp.
func NewServer(instanceID string, requireMTLS bool, st store.ConfigStore, comp *compiler.Compiler) *Server {
	s := &Server{
		instanceID:          instanceID,
		requireMTLS:         requireMTLS,
		store:               st,
		compiler:            comp,
		metrics:             &Metrics{},
		pushQueue:           NewPushQueue(),
		concurrentPushLimit: defaultConcurrentPushLimit,
		pushSem:             make(chan struct{}, defaultConcurrentPushLimit),
		connLimiter:         rate.NewLimiter(rate.Limit(defaultConnRateLimit), defaultConnRateBurst),
		grantSets:           make(map[string]*compiler.GrantResourceSet),
		conns:               make(map[int64]*deltaConn),
		stopCh:              make(chan struct{}),
	}
	s.startPushDispatcher()
	return s
}

func (s *Server) startPushDispatcher() {
	s.workerOnce.Do(func() {
		go func() {
			for {
				con, req := s.pushQueue.Dequeue()
				if con == nil {
					return
				}
				s.pushSem <- struct{}{}
				go func(c *deltaConn, r *PushRequest) {
					done := func() {
						<-s.pushSem
						s.pushQueue.MarkDone(c)
					}
					select {
					case c.pushCh <- pushEvent{req: r, done: done}:
					case <-c.ctx.Done():
						done()
					case <-s.stopCh:
						done()
					}
				}(con, req)
			}
		}()
	})
}

// Close shuts down the background push dispatcher cleanly.
func (s *Server) Close() {
	select {
	case <-s.stopCh:
	default:
		close(s.stopCh)
	}
	s.pushQueue.ShutDown()
}

// SetTrustPolicy configures default SPIFFE ServiceAccount trust for CA-signed nodes.
func (s *Server) SetTrustPolicy(p TrustPolicy) {
	s.mu.Lock()
	s.trustPolicy = p
	s.mu.Unlock()
}

// IsServerReady reports whether initial config compilation has completed.
func (s *Server) IsServerReady() bool {
	return s.ready.Load()
}

// Metrics returns live Delta ADS server counters.
func (s *Server) Metrics() *Metrics {
	return s.metrics
}

// StreamAggregatedResources is deprecated and removed in favor of Delta ADS.
func (s *Server) StreamAggregatedResources(_ discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesServer) error {
	return status.Error(codes.Unimplemented, "SotW ADS is deprecated; use DeltaAggregatedResources")
}

// Reload loads the latest FullConfigBundle, compiles per-grant Resource sets,
// diffs changed resource keys, and enqueues coalesced dirty-key pushes for
// affected connections.
func (s *Server) Reload(ctx context.Context) error {
	bundle, err := s.store.LoadFullBundle(ctx)
	if err != nil {
		return err
	}

	s.mu.RLock()
	trustPolicy := s.trustPolicy
	prevGrantSets := make(map[string]*compiler.GrantResourceSet, len(s.grantSets))
	for k, v := range s.grantSets {
		prevGrantSets[k] = v
	}
	conList := make([]*deltaConn, 0, len(s.conns))
	for _, c := range s.conns {
		conList = append(conList, c)
	}
	s.mu.RUnlock()

	// Always compile the unrestricted/global set (or active grant sets) so the
	// server is ready even before the first connection arrives.
	nextGrantSets := make(map[string]*compiler.GrantResourceSet)
	type connUpdate struct {
		con         *deltaConn
		prevGKey    string
		nextGKey    string
		revoked     bool
	}
	updates := make([]connUpdate, 0, len(conList))

	for _, c := range conList {
		c.mu.Lock()
		nid := c.nodeID
		oldGKey := c.grantKey
		c.mu.Unlock()
		if nid == "" {
			continue
		}
		grant, _, err := resolveNodeGrantWithPolicy(s.requireMTLS, trustPolicy, c.peerIDs, c.verified, nid, bundle.NodeGrants)
		if err != nil {
			log.Printf("xds: node %q authorization revoked during reload: %v", nid, err)
			updates = append(updates, connUpdate{con: c, prevGKey: oldGKey, revoked: true})
			continue
		}
		gKey := grantFingerprint(grant)
		if _, exists := nextGrantSets[gKey]; !exists {
			set, err := s.compiler.CompileForGrant(grant, bundle)
			if err != nil {
				return fmt.Errorf("compile grant %q: %w", gKey, err)
			}
			nextGrantSets[gKey] = set
		}
		updates = append(updates, connUpdate{con: c, prevGKey: oldGKey, nextGKey: gKey})
	}

	if len(nextGrantSets) == 0 && len(bundle.NodeGrants) == 0 {
		set, err := s.compiler.CompileForGrant(nil, bundle)
		if err != nil {
			return fmt.Errorf("compile global set: %w", err)
		}
		nextGrantSets[grantFingerprint(nil)] = set
	}
	s.metrics.CompileCount.Add(1)

	// Compute dirty keys per grantKey.
	dirtyByGrant := make(map[string]map[string]struct{}, len(nextGrantSets))
	for gKey, nextSet := range nextGrantSets {
		dirtyByGrant[gKey] = compiler.DiffGrantSets(prevGrantSets[gKey], nextSet)
	}

	s.mu.Lock()
	s.lastRevision = bundle.Revision
	s.bundle = bundle
	s.grantSets = nextGrantSets
	s.mu.Unlock()
	s.ready.Store(true)

	// Enqueue pushes only for connections whose grant changed or has dirty keys.
	for _, u := range updates {
		if u.revoked {
			u.con.mu.Lock()
			u.con.grantKey = "__revoked__"
			u.con.mu.Unlock()
			s.pushQueue.Enqueue(u.con, &PushRequest{Full: true})
			continue
		}
		if u.prevGKey != u.nextGKey {
			u.con.mu.Lock()
			u.con.grantKey = u.nextGKey
			u.con.mu.Unlock()
			s.pushQueue.Enqueue(u.con, &PushRequest{Full: true})
			continue
		}
		if dirty := dirtyByGrant[u.nextGKey]; len(dirty) > 0 {
			s.pushQueue.Enqueue(u.con, &PushRequest{DirtyKeys: dirty})
		}
	}
	return nil
}

// RunSyncLoop watches change notifications with quiet/max debounce and falls
// back to periodic revision polling until ctx is canceled.
func (s *Server) RunSyncLoop(ctx context.Context, changes <-chan int64, debounce, pollInterval time.Duration) {
	if debounce <= 0 {
		debounce = 20 * time.Millisecond
	}
	maxDebounce := debounce * 10
	if maxDebounce < 500*time.Millisecond {
		maxDebounce = 500 * time.Millisecond
	}
	if maxDebounce > time.Second {
		maxDebounce = time.Second
	}
	if pollInterval <= 0 {
		pollInterval = 15 * time.Second
	}

	if err := s.Reload(ctx); err != nil && ctx.Err() == nil {
		log.Printf("xds: initial reload error: %v", err)
	}

	pollTicker := time.NewTicker(pollInterval)
	defer pollTicker.Stop()

	var quietTimer *time.Timer
	var quietCh <-chan time.Time
	var maxTimer *time.Timer
	var maxCh <-chan time.Time

	stopTimers := func() {
		if quietTimer != nil {
			quietTimer.Stop()
			quietTimer = nil
			quietCh = nil
		}
		if maxTimer != nil {
			maxTimer.Stop()
			maxTimer = nil
			maxCh = nil
		}
	}

	armDebounce := func() {
		if quietTimer == nil {
			quietTimer = time.NewTimer(debounce)
			quietCh = quietTimer.C
		} else {
			if !quietTimer.Stop() {
				select {
				case <-quietTimer.C:
				default:
				}
			}
			quietTimer.Reset(debounce)
		}
		if maxTimer == nil {
			maxTimer = time.NewTimer(maxDebounce)
			maxCh = maxTimer.C
		}
	}

	triggerReload := func() {
		stopTimers()
		if err := s.Reload(ctx); err != nil && ctx.Err() == nil {
			log.Printf("xds: reload on change error: %v", err)
		}
	}

	for {
		select {
		case <-ctx.Done():
			stopTimers()
			return
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			armDebounce()
		case <-quietCh:
			triggerReload()
		case <-maxCh:
			triggerReload()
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

// DeltaAggregatedResources implements Envoy v3 Delta ADS streaming for the
// single aggregated Resource TypeURL (govoy.aigw.v1.Resource).
func (s *Server) DeltaAggregatedResources(stream discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer) error {
	ctx := stream.Context()
	if err := s.connLimiter.Wait(ctx); err != nil {
		return status.Errorf(codes.ResourceExhausted, "connection rate limit: %v", err)
	}

	peerIDs, verified := PeerIdentitiesFromContext(ctx)
	if s.requireMTLS && !verified {
		return status.Error(codes.PermissionDenied, "verified mTLS client certificate is required")
	}

	// Ensure initial config bundle has been loaded (prevents pushing empty
	// cache on cold start if RunSyncLoop hasn't finished yet).
	if !s.IsServerReady() {
		if err := s.ensureBundleLoaded(ctx); err != nil {
			return status.Errorf(codes.Unavailable, "control plane not ready: %v", err)
		}
	}

	con := &deltaConn{
		id:            s.nextConnID.Add(1),
		peerIDs:       peerIDs,
		verified:      verified,
		ctx:           ctx,
		initializedCh: make(chan struct{}),
		reqCh:         make(chan *discoveryv3.DeltaDiscoveryRequest, 16),
		pushCh:        make(chan pushEvent, 1),
		sentVersions:  make(map[string]string),
	}

	defer func() {
		s.pushQueue.Remove(con)
		s.mu.Lock()
		_, existed := s.conns[con.id]
		delete(s.conns, con.id)
		s.mu.Unlock()
		if existed {
			s.metrics.ConnectedNodes.Add(-1)
			con.mu.Lock()
			nid := con.nodeID
			con.mu.Unlock()
			if nid != "" {
				s.persistSyncStatus(context.Background(), con, false)
			}
		}
	}()

	recvErrCh := make(chan error, 1)
	go s.receiveDelta(ctx, stream, con, recvErrCh)

	// Wait for first request to initialize and register the connection before
	// opening push delivery (eliminates initial-push vs incremental-push race).
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-recvErrCh:
		if err == io.EOF {
			return nil
		}
		return err
	case <-con.initializedCh:
	}

	for {
		// Two-stage select: prioritize latency-sensitive client requests/ACKs.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-recvErrCh:
			if err == io.EOF {
				return nil
			}
			return err
		case req := <-con.reqCh:
			if err := s.handleDeltaRequest(ctx, stream, con, req); err != nil {
				return err
			}
			continue
		default:
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-recvErrCh:
			if err == io.EOF {
				return nil
			}
			return err
		case req := <-con.reqCh:
			if err := s.handleDeltaRequest(ctx, stream, con, req); err != nil {
				return err
			}
		case ev := <-con.pushCh:
			err := s.pushIncremental(stream, con, ev.req)
			ev.done()
			if err != nil {
				return err
			}
		}
	}
}

func (s *Server) receiveDelta(
	ctx context.Context,
	stream discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer,
	con *deltaConn,
	recvErrCh chan<- error,
) {
	first := true
	for {
		req, err := stream.Recv()
		if err != nil {
			recvErrCh <- err
			return
		}
		if first {
			first = false
			if err := s.initConnection(ctx, con, req); err != nil {
				recvErrCh <- err
				return
			}
			close(con.initializedCh)
		}
		select {
		case con.reqCh <- req:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) initConnection(ctx context.Context, con *deltaConn, req *discoveryv3.DeltaDiscoveryRequest) error {
	nodeID := req.GetNode().GetId()
	if nodeID == "" {
		return status.Error(codes.InvalidArgument, "first DeltaDiscoveryRequest must include node.id")
	}

	if err := s.ensureBundleLoaded(ctx); err != nil {
		return status.Errorf(codes.Unavailable, "load config bundle: %v", err)
	}

	s.mu.RLock()
	bundle := s.bundle
	trustPolicy := s.trustPolicy
	s.mu.RUnlock()

	grant, peerID, err := resolveNodeGrantWithPolicy(s.requireMTLS, trustPolicy, con.peerIDs, con.verified, nodeID, bundle.NodeGrants)
	if err != nil {
		return err
	}
	gKey := grantFingerprint(grant)

	s.mu.RLock()
	_, hasSet := s.grantSets[gKey]
	s.mu.RUnlock()
	if !hasSet {
		set, err := s.compiler.CompileForGrant(grant, bundle)
		if err != nil {
			return status.Errorf(codes.Internal, "compile grant set: %v", err)
		}
		s.mu.Lock()
		if _, exists := s.grantSets[gKey]; !exists {
			s.grantSets[gKey] = set
		}
		s.mu.Unlock()
	}

	con.mu.Lock()
	con.nodeID = nodeID
	con.nodeCluster = req.GetNode().GetCluster()
	con.peerIdentity = peerID
	con.grantKey = gKey
	con.updatedAt = time.Now().UTC()
	con.mu.Unlock()

	s.mu.Lock()
	s.conns[con.id] = con
	s.mu.Unlock()
	s.metrics.ConnectedNodes.Add(1)
	s.persistSyncStatus(ctx, con, true)
	return nil
}

func (s *Server) ensureBundleLoaded(ctx context.Context) error {
	s.mu.RLock()
	loaded := s.bundle != nil
	s.mu.RUnlock()
	if loaded {
		return nil
	}
	return s.Reload(ctx)
}

func (s *Server) handleDeltaRequest(
	ctx context.Context,
	stream discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer,
	con *deltaConn,
	req *discoveryv3.DeltaDiscoveryRequest,
) error {
	typeURL := req.GetTypeUrl()
	if typeURL == "" {
		return nil
	}
	if typeURL != string(xds.ResourceType) {
		// Unrecognized TypeURL: ignore politely without tearing down stream.
		log.Printf("xds: ignoring unsupported delta type_url %q from node=%q", typeURL, con.nodeID)
		return nil
	}

	// 1. Always process ErrorDetail first (even if nonce is stale) so structured
	//    NACK / Warning diagnostics are never dropped.
	if req.GetErrorDetail() != nil {
		rawMsg := req.GetErrorDetail().GetMessage()
		diags := xds.ParseDiagnostics(rawMsg)
		hasErr := xds.HasDiagnosticErrors(diags)

		var errMsgs []string
		con.mu.Lock()
		con.updatedAt = time.Now().UTC()
		for _, d := range diags {
			if d.Warn != "" {
				s.metrics.WarnTotal.Add(1)
			}
			if d.Error != "" {
				errMsgs = append(errMsgs, fmt.Sprintf("%s: %s", d.Key, d.Error))
				// Exclude rejected key from sentVersions so reconnects or
				// fixed updates re-deliver it, without looping immediately.
				if d.Key != "" {
					delete(con.sentVersions, d.Key)
				}
			}
		}
		if hasErr {
			s.metrics.NACKTotal.Add(1)
			con.lastError = strings.Join(errMsgs, "; ")
			con.lastErrorVersion = req.GetResponseNonce()
			log.Printf("xds(delta): NACK from node=%q nonce=%q errors=%q", con.nodeID, req.GetResponseNonce(), con.lastError)
			con.mu.Unlock()
			s.persistSyncStatus(ctx, con, true)
			return nil
		}
		// Warning-only: treat as ACK while recording warnings.
		if req.GetResponseNonce() != "" && req.GetResponseNonce() == con.lastNonce {
			con.ackedNonce = req.GetResponseNonce()
			con.lastError = ""
			s.metrics.ACKTotal.Add(1)
		}
		con.mu.Unlock()
		go s.persistSyncStatus(context.Background(), con, true)
		return nil
	}

	con.mu.Lock()
	isInitial := !con.watched
	respNonce := req.GetResponseNonce()
	lastNonce := con.lastNonce
	con.updatedAt = time.Now().UTC()

	// 2. Initial subscription / reconnect: diff against initial_resource_versions.
	if isInitial {
		con.watched = true
		con.sentVersions = make(map[string]string, len(req.GetInitialResourceVersions()))
		for k, v := range req.GetInitialResourceVersions() {
			con.sentVersions[k] = v
		}
		con.mu.Unlock()
		return s.pushInitial(stream, con, req.GetInitialResourceVersions())
	}

	// 3. Stale nonce filter.
	if respNonce != "" && respNonce != lastNonce {
		con.mu.Unlock()
		return nil
	}

	// 4. Normal ACK.
	if respNonce != "" && respNonce == lastNonce {
		con.ackedNonce = respNonce
		con.lastError = ""
		con.lastErrorVersion = ""
		s.metrics.ACKTotal.Add(1)
		con.mu.Unlock()
		go s.persistSyncStatus(context.Background(), con, true)
		return nil
	}

	// 5. Explicit client re-subscription with empty nonce.
	con.mu.Unlock()
	return s.pushIncremental(stream, con, &PushRequest{Full: true})
}

// pushInitial computes the initial or reconnect delta against client's
// initial_resource_versions (skipping unchanged xxHash64 versions).
func (s *Server) pushInitial(
	stream discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer,
	con *deltaConn,
	initialVersions map[string]string,
) error {
	set := s.grantSetFor(con)

	var upserts []*discoveryv3.Resource
	var removed []string

	con.mu.Lock()
	nextSent := make(map[string]string)

	if set != nil {
		keys := make([]string, 0, len(set.Resources))
		for k := range set.Resources {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			dr := set.Resources[k]
			nextSent[k] = dr.Version
			if prevVer, ok := initialVersions[k]; ok && prevVer == dr.Version {
				continue
			}
			upserts = append(upserts, dr.Resource)
		}
	}

	for clientKey := range initialVersions {
		if set == nil {
			removed = append(removed, clientKey)
			continue
		}
		if _, exists := set.Resources[clientKey]; !exists {
			removed = append(removed, clientKey)
		}
	}
	sort.Strings(removed)

	// Always send the initial response (even if empty when reconnecting with
	// 100% up-to-date hashes) so the data plane can unblock its Ready probe!
	nonce := s.nextNonce()
	sysVer := s.nextPushVersion(set)
	con.sentVersions = nextSent
	con.lastNonce = nonce
	con.updatedAt = time.Now().UTC()
	con.mu.Unlock()

	if err := stream.Send(&discoveryv3.DeltaDiscoveryResponse{
		SystemVersionInfo: sysVer,
		TypeUrl:           string(xds.ResourceType),
		Nonce:             nonce,
		Resources:         upserts,
		RemovedResources:  removed,
	}); err != nil {
		return err
	}
	s.metrics.PushTotal.Add(1)
	return nil
}

// pushIncremental computes a delta for DirtyKeys (or Full set on grant change)
// and skips network send if nothing changed for this connection.
func (s *Server) pushIncremental(
	stream discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer,
	con *deltaConn,
	req *PushRequest,
) error {
	if req == nil {
		return nil
	}
	con.mu.Lock()
	if !con.watched {
		con.mu.Unlock()
		return nil
	}
	con.mu.Unlock()

	set := s.grantSetFor(con)

	var upserts []*discoveryv3.Resource
	var removed []string

	con.mu.Lock()
	if req.Full {
		nextSent := make(map[string]string)
		if set != nil {
			keys := make([]string, 0, len(set.Resources))
			for k := range set.Resources {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				dr := set.Resources[k]
				nextSent[k] = dr.Version
				if prev, ok := con.sentVersions[k]; !ok || prev != dr.Version {
					upserts = append(upserts, dr.Resource)
				}
			}
		}
		for prevKey := range con.sentVersions {
			if set == nil {
				removed = append(removed, prevKey)
			} else if _, ok := set.Resources[prevKey]; !ok {
				removed = append(removed, prevKey)
			}
		}
		sort.Strings(removed)
		if len(upserts) == 0 && len(removed) == 0 {
			con.mu.Unlock()
			return nil
		}
		con.sentVersions = nextSent
	} else {
		keys := make([]string, 0, len(req.DirtyKeys))
		for k := range req.DirtyKeys {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			var dr *compiler.DiscoveryResource
			if set != nil {
				dr = set.Resources[k]
			}
			if dr != nil {
				if prev, ok := con.sentVersions[k]; !ok || prev != dr.Version {
					upserts = append(upserts, dr.Resource)
					con.sentVersions[k] = dr.Version
				}
			} else {
				if _, wasSent := con.sentVersions[k]; wasSent {
					removed = append(removed, k)
					delete(con.sentVersions, k)
				}
			}
		}
		if len(upserts) == 0 && len(removed) == 0 {
			con.mu.Unlock()
			return nil
		}
	}

	nonce := s.nextNonce()
	sysVer := s.nextPushVersion(set)
	con.lastNonce = nonce
	con.updatedAt = time.Now().UTC()
	con.mu.Unlock()

	if err := stream.Send(&discoveryv3.DeltaDiscoveryResponse{
		SystemVersionInfo: sysVer,
		TypeUrl:           string(xds.ResourceType),
		Nonce:             nonce,
		Resources:         upserts,
		RemovedResources:  removed,
	}); err != nil {
		return err
	}
	s.metrics.PushTotal.Add(1)
	return nil
}

func (s *Server) grantSetFor(con *deltaConn) *compiler.GrantResourceSet {
	con.mu.Lock()
	gKey := con.grantKey
	con.mu.Unlock()
	if gKey == "__revoked__" {
		return nil
	}
	s.mu.RLock()
	set := s.grantSets[gKey]
	s.mu.RUnlock()
	return set
}

func (s *Server) nextNonce() string {
	return fmt.Sprintf("n-%d", s.nonceSeq.Add(1))
}

func (s *Server) nextPushVersion(set *compiler.GrantResourceSet) string {
	rev := int64(0)
	if set != nil {
		rev = set.Revision
	}
	return fmt.Sprintf("r%d-p%d", rev, s.pushVerSeq.Add(1))
}

func (s *Server) persistSyncStatus(ctx context.Context, con *deltaConn, connected bool) {
	con.mu.Lock()
	states := map[string]domain.TypeSyncState{
		string(xds.ResourceType): {
			ACKVersion:  con.ackedNonce,
			NACKVersion: con.lastErrorVersion,
			LastError:   con.lastError,
			UpdatedAt:   con.updatedAt,
		},
	}
	syncSt := domain.NodeSyncStatus{
		NodeID:       con.nodeID,
		NodeCluster:  con.nodeCluster,
		PeerIdentity: con.peerIdentity,
		CPInstanceID: s.instanceID,
		Connected:    connected,
		TypeStates:   states,
		LastSeenAt:   time.Now().UTC(),
	}
	con.mu.Unlock()

	_ = s.store.UpsertNodeSyncStatus(ctx, syncSt)
}

func grantFingerprint(g *domain.NodeGrant) string {
	if g == nil {
		return "__global__"
	}
	return fmt.Sprintf("id=%s|teams=%v|clusters=%v|routes=%v|lsec=%v",
		g.GrantID, g.AllowedTeams, g.AllowedClusters, g.RouteConfigNames, g.ListenerSecrets)
}
