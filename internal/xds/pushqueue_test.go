package xds

import "testing"

func TestPushQueueCoalesceAndSerialize(t *testing.T) {
	q := NewPushQueue()
	defer q.ShutDown()

	c1 := &deltaConn{id: 1}
	c2 := &deltaConn{id: 2}

	// Coalesce two dirty key sets while c1 is pending.
	q.Enqueue(c1, &PushRequest{DirtyKeys: map[string]struct{}{"vk/1": {}}})
	q.Enqueue(c1, &PushRequest{DirtyKeys: map[string]struct{}{"vk/2": {}}})
	q.Enqueue(c2, &PushRequest{DirtyKeys: map[string]struct{}{"cluster/a": {}}})

	if got := q.Pending(); got != 2 {
		t.Fatalf("pending = %d, want 2", got)
	}

	gotCon, gotReq := q.Dequeue()
	if gotCon != c1 {
		t.Fatalf("first dequeue got conn %v, want c1", gotCon)
	}
	if len(gotReq.DirtyKeys) != 2 {
		t.Fatalf("expected 2 merged dirty keys, got %+v", gotReq.DirtyKeys)
	}

	// While c1 is processing, enqueue another update; it must NOT enter pending yet.
	q.Enqueue(c1, &PushRequest{DirtyKeys: map[string]struct{}{"route/r1": {}}})
	if got := q.Pending(); got != 1 {
		t.Fatalf("pending while c1 processing = %d, want 1 (only c2)", got)
	}

	// MarkDone re-enqueues the coalesced follow-up for c1.
	q.MarkDone(c1)
	if got := q.Pending(); got != 2 {
		t.Fatalf("pending after MarkDone(c1) = %d, want 2", got)
	}

	// Dequeue c2, then c1 follow-up.
	gotCon2, _ := q.Dequeue()
	if gotCon2 != c2 {
		t.Fatalf("second dequeue got %v, want c2", gotCon2)
	}
	q.MarkDone(c2)

	gotCon3, gotReq3 := q.Dequeue()
	if gotCon3 != c1 {
		t.Fatalf("third dequeue got %v, want c1 follow-up", gotCon3)
	}
	if _, ok := gotReq3.DirtyKeys["route/r1"]; !ok {
		t.Fatalf("missing follow-up dirty key route/r1: %+v", gotReq3.DirtyKeys)
	}
	q.MarkDone(c1)
}

func TestPushQueueRemove(t *testing.T) {
	q := NewPushQueue()
	defer q.ShutDown()

	c1 := &deltaConn{id: 1}
	q.Enqueue(c1, &PushRequest{Full: true})
	q.Remove(c1)
	if got := q.Pending(); got != 0 {
		t.Fatalf("pending after Remove = %d, want 0", got)
	}
}
