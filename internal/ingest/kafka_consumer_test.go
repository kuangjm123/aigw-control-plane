package ingest

import (
	"context"
	"errors"
	"testing"

	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	"aigw-control-plane/internal/config"
	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/stats"
)

func TestKafkaRunner_BillingIdempotentAndDLQAndTransientRetry(t *testing.T) {
	store := ledger.NewMemoryStore()
	reg := stats.NewRegistry()
	r := &KafkaRunner{
		cfg:    config.KafkaIngestConfig{BillingDLQTopic: "aigw.billing.dlq.v1"},
		ledger: store,
	}
	r.initMetrics(reg)

	est := int64(500)
	act := int64(320)
	evReserve := &aigwv1.BillingEvent{
		EventId:               "ev-res-1",
		RequestUuid:           "req-1",
		ReservationId:         "res-1",
		Identity:              &aigwv1.RequestIdentity{TeamId: "team-a"},
		EventType:             aigwv1.BillingEventType_BILLING_RESERVE,
		Currency:              "USD",
		EstimatedAmountMicros: &est,
	}
	evSettle := &aigwv1.BillingEvent{
		EventId:            "ev-set-1",
		RequestUuid:        "req-1",
		ReservationId:      "res-1",
		Identity:           &aigwv1.RequestIdentity{TeamId: "team-a"},
		EventType:          aigwv1.BillingEventType_BILLING_SETTLE,
		Currency:           "USD",
		ActualAmountMicros: &act,
	}

	bRes, _ := proto.Marshal(evReserve)
	bSet, _ := proto.Marshal(evSettle)

	// Inject a single transient DB failure that will hit evSettle once and recover on retry.
	records := []*kgo.Record{
		{Topic: "aigw.billing.v1", Partition: 0, Offset: 0, Key: []byte("res-1"), Value: bRes},
		{Topic: "aigw.billing.v1", Partition: 0, Offset: 1, Key: []byte("bad"), Value: []byte("not-a-valid-proto")},
		{Topic: "aigw.billing.v1", Partition: 0, Offset: 2, Key: []byte("res-1"), Value: bSet},
		// Duplicate delivery of settle must be idempotent.
		{Topic: "aigw.billing.v1", Partition: 0, Offset: 3, Key: []byte("res-1"), Value: bSet},
	}

	var committedOffsets []int64
	var dlqReasons []string

	commitFn := func(_ context.Context, recs ...*kgo.Record) error {
		for _, rec := range recs {
			committedOffsets = append(committedOffsets, rec.Offset)
		}
		return nil
	}
	dlqFn := func(_ context.Context, _ *kgo.Record, reason string) error {
		dlqReasons = append(dlqReasons, reason)
		// After DLQ handles offset 1, inject a transient ledger error right before offset 2!
		store.InjectTransientError(errors.New("pg connection reset"))
		return nil
	}

	r.processPartitionRecords(
		context.Background(),
		"billing",
		"aigw.billing.dlq.v1",
		records,
		r.processBillingRecord,
		commitFn,
		dlqFn,
		r.billingConsumed,
		r.billingDLQ,
		r.billingRetry,
	)

	if len(committedOffsets) != 4 {
		t.Fatalf("expected all 4 offsets committed, got %v", committedOffsets)
	}
	if len(dlqReasons) != 1 {
		t.Fatalf("expected 1 DLQ record, got %v", dlqReasons)
	}
	if r.billingRetry.Value() != 1 {
		t.Fatalf("expected 1 transient retry, got %d", r.billingRetry.Value())
	}
	sum, err := store.LedgerSum(context.Background(), "res-1")
	if err != nil {
		t.Fatalf("LedgerSum: %v", err)
	}
	if sum != 320 {
		t.Fatalf("expected final LedgerSum=320 after reserve+settle+dup, got %d", sum)
	}
}

func TestKafkaRunner_UsageRecordSuccessAndDLQ(t *testing.T) {
	store := ledger.NewMemoryStore()
	reg := stats.NewRegistry()
	r := &KafkaRunner{
		cfg:    config.KafkaIngestConfig{UsageDLQTopic: "aigw.usage.dlq.v1"},
		ledger: store,
	}
	r.initMetrics(reg)

	u := &aigwv1.UsageReport{
		EventId:     "u-1",
		RequestUuid: "req-u-1",
		NodeId:      "node-1",
		TotalTokens: 123,
	}
	b, _ := proto.Marshal(u)
	badMissingID, _ := proto.Marshal(&aigwv1.UsageReport{RequestUuid: "req-missing-event-id"})

	records := []*kgo.Record{
		{Topic: "aigw.usage.v1", Offset: 0, Value: b},
		{Topic: "aigw.usage.v1", Offset: 1, Value: badMissingID},
	}

	var committed []int64
	var dlqs int
	r.processPartitionRecords(
		context.Background(),
		"usage",
		"aigw.usage.dlq.v1",
		records,
		r.processUsageRecord,
		func(_ context.Context, recs ...*kgo.Record) error {
			for _, rec := range recs {
				committed = append(committed, rec.Offset)
			}
			return nil
		},
		func(_ context.Context, _ *kgo.Record, _ string) error {
			dlqs++
			return nil
		},
		r.usageConsumed,
		r.usageDLQ,
		r.usageRetry,
	)

	if len(committed) != 2 || dlqs != 1 {
		t.Fatalf("unexpected committed=%v dlqs=%d", committed, dlqs)
	}
	got, ok, err := store.GetUsageByRequestUUID(context.Background(), "req-u-1")
	if err != nil || !ok || got.GetTotalTokens() != 123 {
		t.Fatalf("expected persisted usage report, got ok=%v err=%v rec=%v", ok, err, got)
	}
}
