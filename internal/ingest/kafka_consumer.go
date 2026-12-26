package ingest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"
	"google.golang.org/protobuf/proto"

	"aigw-control-plane/internal/config"
	"aigw-control-plane/internal/store"
	aigwv1 "go-voy/api/aigw/v1"
	"go-voy/pkg/controlplane/ledger"
	"go-voy/pkg/routegroup"
	"go-voy/pkg/stats"
)

const (
	headerDLQReason   = "x-aigw-dlq-reason"
	headerDLQSource   = "x-aigw-dlq-source-topic"
	minRetryBackoff   = 200 * time.Millisecond
	maxRetryBackoff   = 5 * time.Second
	kafkaPingTimeout  = 10 * time.Second
)

// KafkaRunner consumes UsageReport and BillingEvent records from independent
// Kafka topics and consumer groups, persisting them idempotently to LedgerStore.
type KafkaRunner struct {
	cfg      config.KafkaIngestConfig
	ledger   ledger.LedgerStore
	cfgStore store.ConfigStore

	usageClient   *kgo.Client
	billingClient *kgo.Client
	dlqClient     *kgo.Client

	usageConsumed   *stats.Counter
	billingConsumed *stats.Counter
	usageDLQ        *stats.Counter
	billingDLQ      *stats.Counter
	usageRetry      *stats.Counter
	billingRetry    *stats.Counter
	conflicts       *stats.Counter

	healthy      atomic.Bool
	wg           sync.WaitGroup
	cancel       context.CancelFunc
	closed       atomic.Bool
	obsMu        sync.RWMutex
	onRouteTrace func(routegroup.RouteTrace)
}

// SetRouteTraceObserver registers a callback for ingested RouteGroup decision traces.
func (r *KafkaRunner) SetRouteTraceObserver(fn func(routegroup.RouteTrace)) {
	r.obsMu.Lock()
	r.onRouteTrace = fn
	r.obsMu.Unlock()
}

// NewKafkaRunner initializes Kafka consumer groups and DLQ producer and fails
// fast if the Kafka brokers are unreachable.
func NewKafkaRunner(
	ctx context.Context,
	cfg config.KafkaIngestConfig,
	ledgerStore ledger.LedgerStore,
	cfgStore store.ConfigStore,
	registry *stats.Registry,
) (*KafkaRunner, error) {
	if len(cfg.Brokers) == 0 {
		return nil, errors.New("ingest.kafka: at least one broker is required")
	}
	if strings.TrimSpace(cfg.UsageTopic) == "" || strings.TrimSpace(cfg.BillingTopic) == "" {
		return nil, errors.New("ingest.kafka: usage_topic and billing_topic are required")
	}
	if cfg.MaxPollRecords <= 0 {
		cfg.MaxPollRecords = 200
	}

	baseOpts, err := buildControlPlaneKafkaOpts(cfg)
	if err != nil {
		return nil, err
	}

	dlqClient, err := kgo.NewClient(append(append([]kgo.Opt(nil), baseOpts...),
		kgo.ClientID("aigw-control-plane-dlq"),
		kgo.RequiredAcks(kgo.AllISRAcks()),
	)...)
	if err != nil {
		return nil, fmt.Errorf("ingest.kafka dlq client: %w", err)
	}

	pingCtx, pingCancel := context.WithTimeout(ctx, kafkaPingTimeout)
	defer pingCancel()
	if err := dlqClient.Ping(pingCtx); err != nil {
		dlqClient.Close()
		return nil, fmt.Errorf("ingest.kafka broker ping failed: %w", err)
	}

	usageClient, err := kgo.NewClient(append(append([]kgo.Opt(nil), baseOpts...),
		kgo.ClientID("aigw-control-plane-usage"),
		kgo.ConsumerGroup(cfg.UsageGroupID),
		kgo.ConsumeTopics(cfg.UsageTopic),
		kgo.DisableAutoCommit(),
	)...)
	if err != nil {
		dlqClient.Close()
		return nil, fmt.Errorf("ingest.kafka usage consumer: %w", err)
	}

	billingClient, err := kgo.NewClient(append(append([]kgo.Opt(nil), baseOpts...),
		kgo.ClientID("aigw-control-plane-billing"),
		kgo.ConsumerGroup(cfg.BillingGroupID),
		kgo.ConsumeTopics(cfg.BillingTopic),
		kgo.DisableAutoCommit(),
	)...)
	if err != nil {
		usageClient.Close()
		dlqClient.Close()
		return nil, fmt.Errorf("ingest.kafka billing consumer: %w", err)
	}

	r := &KafkaRunner{
		cfg:           cfg,
		ledger:        ledgerStore,
		cfgStore:      cfgStore,
		usageClient:   usageClient,
		billingClient: billingClient,
		dlqClient:     dlqClient,
	}
	r.initMetrics(registry)
	r.healthy.Store(true)
	return r, nil
}

func (r *KafkaRunner) initMetrics(registry *stats.Registry) {
	if registry == nil {
		return
	}
	ingScope := registry.Scope("ingest.")
	r.usageConsumed = ingScope.Counter("kafka_consumed_total.usage")
	r.billingConsumed = ingScope.Counter("kafka_consumed_total.billing")
	r.usageDLQ = ingScope.Counter("kafka_dlq_total.usage")
	r.billingDLQ = ingScope.Counter("kafka_dlq_total.billing")
	r.usageRetry = ingScope.Counter("kafka_retry_total.usage")
	r.billingRetry = ingScope.Counter("kafka_retry_total.billing")
	r.conflicts = registry.Scope("billing.").Counter("finalize_conflict_total")
}

// Start launches the independent Usage and Billing consumer loops.
func (r *KafkaRunner) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	r.cancel = cancel

	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		r.consumeLoop(ctx, "usage", r.usageClient, r.cfg.UsageDLQTopic, r.processUsageRecord, r.usageConsumed, r.usageDLQ, r.usageRetry)
	}()
	go func() {
		defer r.wg.Done()
		r.consumeLoop(ctx, "billing", r.billingClient, r.cfg.BillingDLQTopic, r.processBillingRecord, r.billingConsumed, r.billingDLQ, r.billingRetry)
	}()
}

// Healthy reports whether Kafka consumers are operating normally.
func (r *KafkaRunner) Healthy() bool {
	return r != nil && r.healthy.Load()
}

// Close stops polling, waits for in-flight commits to finish, and closes clients.
func (r *KafkaRunner) Close() {
	if r == nil || !r.closed.CompareAndSwap(false, true) {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
	if r.usageClient != nil {
		r.usageClient.Close()
	}
	if r.billingClient != nil {
		r.billingClient.Close()
	}
	if r.dlqClient != nil {
		r.dlqClient.Close()
	}
}

type recordOutcome int

const (
	outcomeAccepted recordOutcome = iota
	outcomeDLQ
	outcomeRetryable
)

type recordResult struct {
	outcome recordOutcome
	reason  string
	err     error
}

type recordProcessor func(ctx context.Context, rec *kgo.Record) recordResult

func (r *KafkaRunner) consumeLoop(
	ctx context.Context,
	channel string,
	cl *kgo.Client,
	dlqTopic string,
	proc recordProcessor,
	consumedCounter *stats.Counter,
	dlqCounter *stats.Counter,
	retryCounter *stats.Counter,
) {
	consecutiveFetchErrs := 0
	for {
		if ctx.Err() != nil {
			return
		}
		fetches := cl.PollRecords(ctx, r.cfg.MaxPollRecords)
		if ctx.Err() != nil {
			return
		}
		if errs := fetches.Errors(); len(errs) > 0 {
			consecutiveFetchErrs++
			if consecutiveFetchErrs >= 5 {
				r.healthy.Store(false)
			}
			for _, fe := range errs {
				log.Printf("ingest.kafka[%s]: fetch error topic=%s partition=%d: %v", channel, fe.Topic, fe.Partition, fe.Err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(minRetryBackoff):
			}
			continue
		}
		consecutiveFetchErrs = 0
		r.healthy.Store(true)

		fetches.EachPartition(func(p kgo.FetchTopicPartition) {
			r.processPartitionRecords(
				ctx,
				channel,
				dlqTopic,
				p.Records,
				proc,
				func(commitCtx context.Context, recs ...*kgo.Record) error {
					return cl.CommitRecords(commitCtx, recs...)
				},
				func(dlqCtx context.Context, rec *kgo.Record, reason string) error {
					return r.publishDLQ(dlqCtx, dlqTopic, rec, reason)
				},
				consumedCounter,
				dlqCounter,
				retryCounter,
			)
		})
	}
}

func (r *KafkaRunner) processPartitionRecords(
	ctx context.Context,
	channel string,
	dlqTopic string,
	records []*kgo.Record,
	proc recordProcessor,
	commitFn func(context.Context, ...*kgo.Record) error,
	dlqFn func(context.Context, *kgo.Record, string) error,
	consumedCounter *stats.Counter,
	dlqCounter *stats.Counter,
	retryCounter *stats.Counter,
) {
	if len(records) == 0 {
		return
	}
	var pendingCommit []*kgo.Record
	flushCommit := func() {
		if len(pendingCommit) == 0 {
			return
		}
		commitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := commitFn(commitCtx, pendingCommit...); err != nil {
			log.Printf("ingest.kafka[%s]: commit offset error: %v", channel, err)
		}
		cancel()
		pendingCommit = pendingCommit[:0]
	}

	for _, rec := range records {
		backoff := minRetryBackoff
		for {
			if ctx.Err() != nil {
				flushCommit()
				return
			}
			res := proc(ctx, rec)
			switch res.outcome {
			case outcomeAccepted:
				if consumedCounter != nil {
					consumedCounter.Inc()
				}
				pendingCommit = append(pendingCommit, rec)
			case outcomeDLQ:
				if dlqTopic != "" {
					if err := dlqFn(ctx, rec, res.reason); err != nil {
						// Cannot commit poison pill until safely written to DLQ.
						flushCommit()
						if retryCounter != nil {
							retryCounter.Inc()
						}
						log.Printf("ingest.kafka[%s]: dlq publish failed (will retry): %v", channel, err)
						if !sleepCtx(ctx, backoff) {
							return
						}
						backoff = nextBackoff(backoff)
						continue
					}
				}
				if dlqCounter != nil {
					dlqCounter.Inc()
				}
				pendingCommit = append(pendingCommit, rec)
			case outcomeRetryable:
				// Commit earlier succeeded records first, then retry this record in-place
				// so franz-go's in-memory cursor never skips an uncommitted offset.
				flushCommit()
				if retryCounter != nil {
					retryCounter.Inc()
				}
				log.Printf("ingest.kafka[%s]: transient ingest error partition=%d offset=%d (retrying): %v",
					channel, rec.Partition, rec.Offset, res.err)
				if !sleepCtx(ctx, backoff) {
					return
				}
				backoff = nextBackoff(backoff)
				continue
			}
			break
		}
	}
	flushCommit()
}

func (r *KafkaRunner) processUsageRecord(ctx context.Context, rec *kgo.Record) recordResult {
	var rep aigwv1.UsageReport
	if err := proto.Unmarshal(rec.Value, &rep); err != nil {
		return recordResult{outcome: outcomeDLQ, reason: "invalid_protobuf: " + err.Error()}
	}
	if rep.GetEventId() == "" || rep.GetRequestUuid() == "" {
		return recordResult{outcome: outcomeDLQ, reason: "missing event_id or request_uuid"}
	}
	if r.cfg.RequireNodeAuth {
		if err := r.authorizeKafkaNode(ctx, rep.GetNodeId(), rep.GetIdentity().GetTeamId()); err != nil {
			return recordResult{outcome: outcomeDLQ, reason: "unauthorized_node_or_team: " + err.Error()}
		}
	}
	if _, err := r.ledger.SaveUsageReport(ctx, &rep); err != nil {
		return recordResult{outcome: outcomeRetryable, err: err}
	}
	if rawTrace := rep.GetRouteTraceJson(); rawTrace != "" {
		var tr routegroup.RouteTrace
		if json.Unmarshal([]byte(rawTrace), &tr) == nil && tr.GroupID != "" {
			if tr.TraceID == "" {
				tr.TraceID = rep.GetEventId()
			}
			if r.cfgStore != nil {
				if seq, tErr := r.cfgStore.AppendRouteTrace(ctx, tr); tErr == nil && seq > 0 {
					tr.Seq = seq
				}
			}
			r.obsMu.RLock()
			obs := r.onRouteTrace
			r.obsMu.RUnlock()
			if obs != nil {
				obs(tr)
			}
		}
	}
	return recordResult{outcome: outcomeAccepted}
}

func (r *KafkaRunner) processBillingRecord(ctx context.Context, rec *kgo.Record) recordResult {
	var ev aigwv1.BillingEvent
	if err := proto.Unmarshal(rec.Value, &ev); err != nil {
		return recordResult{outcome: outcomeDLQ, reason: "invalid_protobuf: " + err.Error()}
	}
	if ev.GetEventId() == "" || ev.GetReservationId() == "" || ev.GetEventType() == aigwv1.BillingEventType_BILLING_EVENT_UNSPECIFIED {
		return recordResult{outcome: outcomeDLQ, reason: "missing event_id, reservation_id, or event_type"}
	}
	if r.cfg.RequireNodeAuth {
		if err := r.authorizeKafkaNode(ctx, ev.GetNodeId(), ev.GetIdentity().GetTeamId()); err != nil {
			return recordResult{outcome: outcomeDLQ, reason: "unauthorized_node_or_team: " + err.Error()}
		}
	}
	_, conflict, err := r.ledger.ApplyBillingEvent(ctx, &ev)
	if err != nil {
		return recordResult{outcome: outcomeRetryable, err: err}
	}
	if conflict && r.conflicts != nil {
		r.conflicts.Inc()
	}
	return recordResult{outcome: outcomeAccepted}
}

func (r *KafkaRunner) authorizeKafkaNode(ctx context.Context, nodeID, teamID string) error {
	if r.cfgStore == nil {
		return nil
	}
	grants, err := r.cfgStore.ListNodeGrants(ctx)
	if err != nil {
		return err
	}
	for _, g := range grants {
		if len(g.AllowedNodeIDs) > 0 && !slices.Contains(g.AllowedNodeIDs, nodeID) {
			continue
		}
		if teamID == "" || len(g.AllowedTeams) == 0 || slices.Contains(g.AllowedTeams, teamID) {
			return nil
		}
	}
	return fmt.Errorf("node %q not authorized for team %q", nodeID, teamID)
}

func (r *KafkaRunner) publishDLQ(ctx context.Context, dlqTopic string, orig *kgo.Record, reason string) error {
	if r.dlqClient == nil || dlqTopic == "" {
		return nil
	}
	headers := make([]kgo.RecordHeader, 0, len(orig.Headers)+2)
	headers = append(headers, orig.Headers...)
	headers = append(headers,
		kgo.RecordHeader{Key: headerDLQReason, Value: []byte(reason)},
		kgo.RecordHeader{Key: headerDLQSource, Value: []byte(orig.Topic)},
	)
	dlqRec := &kgo.Record{
		Topic:   dlqTopic,
		Key:     append([]byte(nil), orig.Key...),
		Value:   append([]byte(nil), orig.Value...),
		Headers: headers,
	}
	pubCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return r.dlqClient.ProduceSync(pubCtx, dlqRec).FirstErr()
}

func buildControlPlaneKafkaOpts(cfg config.KafkaIngestConfig) ([]kgo.Opt, error) {
	opts := []kgo.Opt{
		kgo.SeedBrokers(cfg.Brokers...),
	}
	if cfg.TLS.Enabled {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.TLS.InsecureSkipVerify,
		}
		if cfg.TLS.CAFile != "" {
			caBytes, err := os.ReadFile(cfg.TLS.CAFile)
			if err != nil {
				return nil, fmt.Errorf("ingest.kafka read ca_file %q: %w", cfg.TLS.CAFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caBytes) {
				return nil, fmt.Errorf("ingest.kafka invalid PEM in ca_file %q", cfg.TLS.CAFile)
			}
			tlsCfg.RootCAs = pool
		}
		if cfg.TLS.CertFile != "" || cfg.TLS.KeyFile != "" {
			cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("ingest.kafka load client keypair: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		opts = append(opts, kgo.DialTLSConfig(tlsCfg))
	}
	if mechName := strings.ToUpper(strings.TrimSpace(cfg.SASL.Mechanism)); mechName != "" {
		userEnv := cfg.SASL.UsernameEnv
		if userEnv == "" {
			userEnv = "AIGW_KAFKA_SASL_USERNAME"
		}
		passEnv := cfg.SASL.PasswordEnv
		if passEnv == "" {
			passEnv = "AIGW_KAFKA_SASL_PASSWORD"
		}
		user := os.Getenv(userEnv)
		pass := os.Getenv(passEnv)
		var mech sasl.Mechanism
		switch mechName {
		case "PLAIN":
			mech = plain.Auth{User: user, Pass: pass}.AsMechanism()
		case "SCRAM-SHA-256":
			mech = scram.Auth{User: user, Pass: pass}.AsSha256Mechanism()
		case "SCRAM-SHA-512":
			mech = scram.Auth{User: user, Pass: pass}.AsSha512Mechanism()
		default:
			return nil, fmt.Errorf("ingest.kafka unsupported sasl mechanism %q", cfg.SASL.Mechanism)
		}
		opts = append(opts, kgo.SASL(mech))
	}
	return opts, nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func nextBackoff(cur time.Duration) time.Duration {
	next := cur * 2
	if next > maxRetryBackoff {
		return maxRetryBackoff
	}
	return next
}
