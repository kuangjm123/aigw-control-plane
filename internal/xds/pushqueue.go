package xds

import "sync"

// PushRequest describes a coalescable delta push for one client connection.
type PushRequest struct {
	Full      bool
	DirtyKeys map[string]struct{}
}

// Merge returns a merged PushRequest combining r and other without mutating inputs.
func (r *PushRequest) Merge(other *PushRequest) *PushRequest {
	if r == nil {
		return other.Clone()
	}
	if other == nil {
		return r.Clone()
	}
	out := &PushRequest{
		Full: r.Full || other.Full,
	}
	if !out.Full {
		out.DirtyKeys = make(map[string]struct{}, len(r.DirtyKeys)+len(other.DirtyKeys))
		for k := range r.DirtyKeys {
			out.DirtyKeys[k] = struct{}{}
		}
		for k := range other.DirtyKeys {
			out.DirtyKeys[k] = struct{}{}
		}
	}
	return out
}

// Clone returns a shallow copy safe for independent mutation.
func (r *PushRequest) Clone() *PushRequest {
	if r == nil {
		return nil
	}
	out := &PushRequest{Full: r.Full}
	if !r.Full && len(r.DirtyKeys) > 0 {
		out.DirtyKeys = make(map[string]struct{}, len(r.DirtyKeys))
		for k := range r.DirtyKeys {
			out.DirtyKeys[k] = struct{}{}
		}
	}
	return out
}

// PushQueue coalesces per-connection push requests and serializes pushes per
// stream so a single gRPC stream never executes concurrent stream.Send calls.
type PushQueue struct {
	cond *sync.Cond

	// pending holds connections currently queued in order, with merged requests.
	pending map[*deltaConn]*PushRequest
	queue   []*deltaConn

	// processing tracks connections currently executing a push. If new updates
	// arrive while processing, they are merged into processing[con] and
	// automatically re-enqueued on MarkDone(con).
	processing map[*deltaConn]*PushRequest

	shuttingDown bool
}

// NewPushQueue constructs an empty PushQueue.
func NewPushQueue() *PushQueue {
	return &PushQueue{
		cond:       sync.NewCond(&sync.Mutex{}),
		pending:    make(map[*deltaConn]*PushRequest),
		processing: make(map[*deltaConn]*PushRequest),
	}
}

// Enqueue schedules a push for con, coalescing with any pending or in-flight
// push for the same connection.
func (p *PushQueue) Enqueue(con *deltaConn, req *PushRequest) {
	if con == nil || req == nil {
		return
	}
	p.cond.L.Lock()
	defer p.cond.L.Unlock()

	if p.shuttingDown {
		return
	}

	// If the connection is currently processing a push, merge into the
	// follow-up slot so MarkDone will re-enqueue it automatically.
	if followUp, inFlight := p.processing[con]; inFlight {
		p.processing[con] = followUp.Merge(req)
		return
	}

	if existing, ok := p.pending[con]; ok {
		p.pending[con] = existing.Merge(req)
		return
	}

	p.pending[con] = req.Clone()
	p.queue = append(p.queue, con)
	p.cond.Signal()
}

// Dequeue blocks until a connection is ready to push or ShutDown is called.
// Returns (nil, nil) once shut down and drained.
func (p *PushQueue) Dequeue() (*deltaConn, *PushRequest) {
	p.cond.L.Lock()
	defer p.cond.L.Unlock()

	for len(p.queue) == 0 && !p.shuttingDown {
		p.cond.Wait()
	}
	if len(p.queue) == 0 {
		return nil, nil
	}

	con := p.queue[0]
	// Nil out the popped element to prevent retaining disconnected pointers.
	p.queue[0] = nil
	p.queue = p.queue[1:]
	if len(p.queue) == 0 && cap(p.queue) > 64 {
		p.queue = nil
	}

	req := p.pending[con]
	delete(p.pending, con)
	p.processing[con] = nil
	return con, req
}

// MarkDone completes the in-flight push for con and re-enqueues any updates
// that arrived while the push was running.
func (p *PushQueue) MarkDone(con *deltaConn) {
	if con == nil {
		return
	}
	p.cond.L.Lock()
	defer p.cond.L.Unlock()

	followUp := p.processing[con]
	delete(p.processing, con)

	if followUp != nil && !p.shuttingDown {
		p.pending[con] = followUp
		p.queue = append(p.queue, con)
		p.cond.Signal()
	}
}

// Remove discards any pending or processing entries for a disconnected stream.
func (p *PushQueue) Remove(con *deltaConn) {
	if con == nil {
		return
	}
	p.cond.L.Lock()
	defer p.cond.L.Unlock()

	delete(p.pending, con)
	delete(p.processing, con)
	// Compact references in queue slice.
	n := 0
	for _, c := range p.queue {
		if c != con {
			p.queue[n] = c
			n++
		}
	}
	for i := n; i < len(p.queue); i++ {
		p.queue[i] = nil
	}
	p.queue = p.queue[:n]
}

// Pending returns the number of connections waiting in the queue.
func (p *PushQueue) Pending() int {
	p.cond.L.Lock()
	defer p.cond.L.Unlock()
	return len(p.queue)
}

// ShutDown unblocks all waiting Dequeue callers.
func (p *PushQueue) ShutDown() {
	p.cond.L.Lock()
	p.shuttingDown = true
	p.cond.Broadcast()
	p.cond.L.Unlock()
}
