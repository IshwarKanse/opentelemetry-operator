// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package intake

import (
	"context"
	"maps"
	"slices"
	"sync"

	"github.com/go-logr/logr"
	"github.com/go-logr/zapr"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	// The collectors' otlp exporter compresses with gzip by default; registering the codec lets
	// the server decompress it.
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"

	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

// UnknownCollector is the name under which the receiver counts the exports that do not name
// their collector in the x-telemetry-collector metadata. Such exports are counted, but not
// stored: no recommendation can name their collector. A collector that is really named
// "unknown" is stored as any other, though its count shares the line.
const UnknownCollector = "unknown"

// CollectorName returns the collector that sent the export of ctx: the value of the gRPC
// metadata that the collectors' tap sets (telemetrypolicy.AdvisorCollectorHeader), or
// UnknownCollector.
func CollectorName(ctx context.Context) string {
	name, _ := collectorFrom(ctx)
	return name
}

// collectorFrom returns the collector that sent the export of ctx, and whether the export named
// it.
func collectorFrom(ctx context.Context) (string, bool) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return UnknownCollector, false
	}
	if values := md.Get(telemetrypolicy.AdvisorCollectorHeader); len(values) > 0 && values[0] != "" {
		return values[0], true
	}
	return UnknownCollector, false
}

// Count is what the advisor has received from one collector since it started.
type Count struct {
	Collector string
	Logs      int64
	Spans     int64
}

// Receiver receives OTLP logs and traces over gRPC into a Store, and counts what each collector
// sends. It is safe for concurrent use.
type Receiver struct {
	store         *Store
	logger        logr.Logger
	unknownWarned sync.Once

	mu     sync.Mutex
	counts map[string]Count
}

// NewReceiver returns a receiver that stores what it receives in store and logs to logger.
func NewReceiver(store *Store, logger logr.Logger) *Receiver {
	return &Receiver{store: store, logger: logger, counts: map[string]Count{}}
}

// Register adds the receiver's OTLP logs and traces services to server.
func (r *Receiver) Register(server *grpc.Server) {
	plogotlp.RegisterGRPCServer(server, &logsService{receiver: r})
	ptraceotlp.RegisterGRPCServer(server, &tracesService{receiver: r})
}

// Counts returns the counts of each collector since the receiver started, before any eviction
// from the store, sorted by collector name.
func (r *Receiver) Counts() []Count {
	r.mu.Lock()
	defer r.mu.Unlock()
	counts := make([]Count, 0, len(r.counts))
	for _, name := range slices.Sorted(maps.Keys(r.counts)) {
		counts = append(counts, r.counts[name])
	}
	return counts
}

// Report logs one line per collector with what the receiver has received from it since it
// started.
func (r *Receiver) Report(logger logr.Logger) {
	for _, count := range r.Counts() {
		logger.Info("received", "collector", count.Collector, "logs", count.Logs, "spans", count.Spans)
	}
}

// count adds logs log records and spans spans to what collector has sent.
func (r *Receiver) count(collector string, logs, spans int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := r.counts[collector]
	count.Collector = collector
	count.Logs += int64(logs)
	count.Spans += int64(spans)
	r.counts[collector] = count
}

// collector returns the collector that sent the export of ctx and whether the export named it,
// and warns, once, about exports that do not.
func (r *Receiver) collector(ctx context.Context) (string, bool) {
	name, named := collectorFrom(ctx)
	if !named {
		r.unknownWarned.Do(func() {
			warn(r.logger, "received telemetry without the x-telemetry-collector metadata; counting it under \""+UnknownCollector+"\" without analyzing it")
		})
	}
	return name, named
}

// warn logs msg at warning level when logger is backed by zap; logr itself has no warning
// level, so other loggers get an info message.
func warn(logger logr.Logger, msg string) {
	if underlier, ok := logger.GetSink().(zapr.Underlier); ok {
		underlier.GetUnderlying().WithOptions(zap.AddCallerSkip(1)).Warn(msg)
		return
	}
	logger.Info(msg)
}

// logsService is the OTLP logs service of the receiver.
type logsService struct {
	plogotlp.UnimplementedGRPCServer
	receiver *Receiver
}

// Export stores and counts the log records of req for the collector that sent them.
func (s *logsService) Export(ctx context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	collector, named := s.receiver.collector(ctx)
	logs := req.Logs()
	s.receiver.count(collector, logs.LogRecordCount(), 0)
	if named {
		s.receiver.store.AddLogs(collector, logs)
	}
	return plogotlp.NewExportResponse(), nil
}

// tracesService is the OTLP traces service of the receiver.
type tracesService struct {
	ptraceotlp.UnimplementedGRPCServer
	receiver *Receiver
}

// Export stores and counts the spans of req for the collector that sent them.
func (s *tracesService) Export(ctx context.Context, req ptraceotlp.ExportRequest) (ptraceotlp.ExportResponse, error) {
	collector, named := s.receiver.collector(ctx)
	traces := req.Traces()
	s.receiver.count(collector, 0, traces.SpanCount())
	if named {
		s.receiver.store.AddTraces(collector, traces)
	}
	return ptraceotlp.NewExportResponse(), nil
}
