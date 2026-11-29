// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package intake

import (
	"context"
	"maps"
	"slices"
	"strconv"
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
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

// UnknownCollector is the name under which the receiver counts the exports it does not analyze:
// those whose x-telemetry-collector metadata is missing or not a valid object name, and those
// of collectors beyond MaxCollectors. They are counted, but not stored: no recommendation can
// name their collector. A collector really named "unknown" is stored as any other, though its
// count shares the line.
const UnknownCollector = "unknown"

// unknownReason is why an export is counted under UnknownCollector.
type unknownReason int

const (
	notUnknown unknownReason = iota
	missingName
	invalidName
	tooManyCollectors
)

// unknownWarnings are the warnings the receiver logs, once each, for each unknownReason.
var unknownWarnings = [...]string{
	missingName:       `received telemetry without the x-telemetry-collector metadata; counting it under "` + UnknownCollector + `" without analyzing it`,
	invalidName:       `received telemetry whose x-telemetry-collector metadata is not a valid collector name; counting it under "` + UnknownCollector + `" without analyzing it`,
	tooManyCollectors: `received telemetry from more than ` + strconv.Itoa(MaxCollectors) + ` collectors; counting the others under "` + UnknownCollector + `" without analyzing them`,
}

// CollectorName returns the collector that sent the export of ctx: the value of the gRPC
// metadata that the collectors' tap sets (telemetrypolicy.AdvisorCollectorHeader) when it is a
// valid object name (a DNS-1123 label, at most 63 characters), or else UnknownCollector. Any pod
// that can reach the advisor's Service can set the metadata, so nothing else is trusted in it.
func CollectorName(ctx context.Context) string {
	name, _ := collectorFrom(ctx)
	return name
}

// collectorFrom returns the collector of ctx, as CollectorName does, and why it is unknown.
func collectorFrom(ctx context.Context) (string, unknownReason) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return UnknownCollector, missingName
	}
	values := md.Get(telemetrypolicy.AdvisorCollectorHeader)
	if len(values) == 0 || values[0] == "" {
		return UnknownCollector, missingName
	}
	if len(validation.IsDNS1123Label(values[0])) > 0 {
		return UnknownCollector, invalidName
	}
	return values[0], notUnknown
}

// Count is what the advisor has received from one collector since it started.
type Count struct {
	Collector string
	Logs      int64
	Spans     int64
}

// Receiver receives OTLP logs and traces over gRPC into a Store, and counts what each collector
// sends. It tracks at most MaxCollectors collectors, the first ones it hears from. It is safe for
// concurrent use.
type Receiver struct {
	store  *Store
	logger logr.Logger
	warned [len(unknownWarnings)]sync.Once

	mu      sync.Mutex
	counts  map[string]Count
	tracked map[string]bool
}

// NewReceiver returns a receiver that stores what it receives in store and logs to logger.
func NewReceiver(store *Store, logger logr.Logger) *Receiver {
	return &Receiver{store: store, logger: logger, counts: map[string]Count{}, tracked: map[string]bool{}}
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

// collector returns the collector that sent the export of ctx and whether to store the export,
// and warns, once for each reason, about exports it counts under UnknownCollector.
func (r *Receiver) collector(ctx context.Context) (string, bool) {
	name, reason := collectorFrom(ctx)
	if reason == notUnknown && !r.track(name) {
		name, reason = UnknownCollector, tooManyCollectors
	}
	if reason != notUnknown {
		r.warned[reason].Do(func() { warn(r.logger, unknownWarnings[reason]) })
	}
	return name, reason == notUnknown
}

// track reports whether the receiver tracks collector, and starts tracking it while it tracks
// fewer than MaxCollectors.
func (r *Receiver) track(collector string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tracked[collector] {
		return true
	}
	if len(r.tracked) >= MaxCollectors {
		return false
	}
	r.tracked[collector] = true
	return true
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
