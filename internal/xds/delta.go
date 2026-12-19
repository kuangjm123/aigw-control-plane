package xds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"sort"
	"sync"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type deltaTypeState struct {
	wildcard   bool
	subscribed map[string]struct{}
	sentHashes map[string]string // resource_name -> content sha256 prefix
	lastNonce  string
}

// DeltaAggregatedResources implements Envoy v3 Incremental (Delta) ADS streaming.
// Only added/modified resources and removed resource names are transmitted on each
// revision update, avoiding SotW O(total_resources) broadcast storms at high scale.
func (s *Server) DeltaAggregatedResources(stream discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer) error {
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

	var deltaMu sync.Mutex
	deltaSubs := make(map[string]*deltaTypeState)

	reqCh := make(chan *discoveryv3.DeltaDiscoveryRequest, 16)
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

	pushDelta := func() error {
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
			deltaMu.Lock()
			ds, ok := deltaSubs[typeURL]
			if !ok {
				deltaMu.Unlock()
				continue
			}
			set := snap.Types[typeURL]
			desired := make(map[string]struct{})
			if set != nil {
				if ds.wildcard {
					for name := range set.Resources {
						desired[name] = struct{}{}
					}
				} else {
					for name := range ds.subscribed {
						if _, exists := set.Resources[name]; exists {
							desired[name] = struct{}{}
						}
					}
				}
			}

			var upserts []*discoveryv3.Resource
			var removed []string
			nextHashes := make(map[string]string, len(ds.sentHashes))
			for k, v := range ds.sentHashes {
				nextHashes[k] = v
			}

			// Compute additions & modifications in deterministic order.
			names := make([]string, 0, len(desired))
			for name := range desired {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				anyMsg := set.Resources[name]
				h := resourceContentHash(anyMsg.GetValue())
				if prev, sent := ds.sentHashes[name]; !sent || prev != h {
					upserts = append(upserts, &discoveryv3.Resource{
						Name:     name,
						Version:  h,
						Resource: anyMsg,
					})
					nextHashes[name] = h
				}
			}

			// Compute removals for previously sent resources that vanished or were unsubscribed.
			for prevName := range ds.sentHashes {
				if _, stillDesired := desired[prevName]; !stillDesired {
					if ds.wildcard {
						removed = append(removed, prevName)
					} else if _, stillSub := ds.subscribed[prevName]; stillSub {
						removed = append(removed, prevName)
					}
					delete(nextHashes, prevName)
				}
			}
			sort.Strings(removed)

			if len(upserts) == 0 && len(removed) == 0 {
				deltaMu.Unlock()
				continue
			}

			nonce := s.nextNonce()
			ds.sentHashes = nextHashes
			ds.lastNonce = nonce
			sysVer := ""
			if set != nil {
				sysVer = set.Version
			}
			deltaMu.Unlock()

			if err := stream.Send(&discoveryv3.DeltaDiscoveryResponse{
				SystemVersionInfo: sysVer,
				TypeUrl:           typeURL,
				Nonce:             nonce,
				Resources:         upserts,
				RemovedResources:  removed,
			}); err != nil {
				return err
			}
			s.metrics.PushTotal.Add(1)
		}
		return nil
	}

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
			if st.nodeID == "" {
				nodeID := req.GetNode().GetId()
				if nodeID == "" {
					return status.Error(codes.InvalidArgument, "first DeltaDiscoveryRequest must include node.id")
				}
				if err := s.ensureNodeSnapshot(ctx, st, nodeID, req.GetNode().GetCluster()); err != nil {
					return err
				}
			}
			typeURL := req.GetTypeUrl()
			if typeURL == "" {
				continue
			}
			deltaMu.Lock()
			ds, ok := deltaSubs[typeURL]
			isInitial := !ok
			if isInitial {
				ds = &deltaTypeState{
					subscribed: make(map[string]struct{}),
					sentHashes: make(map[string]string),
				}
				// Seed initial versions reported by reconnecting client.
				for name, ver := range req.GetInitialResourceVersions() {
					ds.sentHashes[name] = ver
				}
				deltaSubs[typeURL] = ds
			}
			if req.GetErrorDetail() != nil {
				s.metrics.NACKTotal.Add(1)
				errMsg := req.GetErrorDetail().GetMessage()
				log.Printf("xds(delta): NACK from node=%q type=%s err=%q", st.nodeID, typeURL, errMsg)
				deltaMu.Unlock()
				st.mu.Lock()
				st.subs[typeURL] = &subWatchState{
					typeURL:    typeURL,
					subscribed: true,
					lastError:  errMsg,
					updatedAt:  time.Now().UTC(),
				}
				st.mu.Unlock()
				s.persistSyncStatus(ctx, st, true)
				continue
			}
			if req.GetResponseNonce() != "" && req.GetResponseNonce() == ds.lastNonce {
				s.metrics.ACKTotal.Add(1)
				st.mu.Lock()
				st.subs[typeURL] = &subWatchState{
					typeURL:      typeURL,
					subscribed:   true,
					ackedVersion: ds.lastNonce,
					updatedAt:    time.Now().UTC(),
				}
				st.mu.Unlock()
				s.persistSyncStatus(ctx, st, true)
				// Client may also include subscription changes alongside ACK; only skip if none.
				if len(req.GetResourceNamesSubscribe()) == 0 && len(req.GetResourceNamesUnsubscribe()) == 0 {
					deltaMu.Unlock()
					continue
				}
			}
			if isInitial && len(req.GetResourceNamesSubscribe()) == 0 && len(req.GetResourceNamesUnsubscribe()) == 0 {
				ds.wildcard = true
			}
			for _, name := range req.GetResourceNamesSubscribe() {
				if name == "*" {
					ds.wildcard = true
				} else {
					ds.subscribed[name] = struct{}{}
				}
			}
			for _, name := range req.GetResourceNamesUnsubscribe() {
				if name == "*" {
					ds.wildcard = false
				} else {
					delete(ds.subscribed, name)
					delete(ds.sentHashes, name)
				}
			}
			deltaMu.Unlock()
			if err := pushDelta(); err != nil {
				return err
			}
		case <-st.notifyCh:
			if err := pushDelta(); err != nil {
				return err
			}
		}
	}
}

func resourceContentHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:12]
}
