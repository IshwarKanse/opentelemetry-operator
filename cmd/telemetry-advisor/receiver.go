// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"maps"
	"slices"
	"sync"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/grpc"
	// The collectors' otlp exporter compresses with gzip by default; registering the codec lets
	// the server decompress it.
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"

	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

// unknownCollector stands for the collector of an export that does not name one. It is not a
// valid object name, so it cannot be mistaken for a collector.
const unknownCollector = "<unknown>"

// collectorName returns the collector that sent the export of ctx: the value of the gRPC
// metadata the collectors' tap sets (telemetrypolicy.AdvisorCollectorHeader), or
// unknownCollector.
func collectorName(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return unknownCollector
	}
	if values := md.Get(telemetrypolicy.AdvisorCollectorHeader); len(values) > 0 && values[0] != "" {
		return values[0]
	}
	return unknownCollector
}

// collectorCount is what the advisor has received from one collector since it started.
type collectorCount struct {
	collector string
	logs      int64
	spans     int64
}

// counter counts the log records and spans received from each collector. It is safe for
// concurrent use.
type counter struct {
	mu     sync.Mutex
	counts map[string]collectorCount
}

func newCounter() *counter {
	return &counter{counts: map[string]collectorCount{}}
}

// add counts logs log records and spans spans received from collector.
func (c *counter) add(collector string, logs, spans int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := c.counts[collector]
	count.collector = collector
	count.logs += int64(logs)
	count.spans += int64(spans)
	c.counts[collector] = count
}

// snapshot returns the counts of each collector, sorted by collector name.
func (c *counter) snapshot() []collectorCount {
	c.mu.Lock()
	defer c.mu.Unlock()
	counts := make([]collectorCount, 0, len(c.counts))
	for _, name := range slices.Sorted(maps.Keys(c.counts)) {
		counts = append(counts, c.counts[name])
	}
	return counts
}

// report logs one line per collector with the counts received from it since the advisor started.
func (c *counter) report(logger logr.Logger) {
	for _, count := range c.snapshot() {
		logger.Info("received", "collector", count.collector, "logs", count.logs, "spans", count.spans)
	}
}

// newGRPCServer returns a gRPC server with the OTLP logs and traces services, which count what
// they receive into c.
func newGRPCServer(c *counter) *grpc.Server {
	server := grpc.NewServer()
	plogotlp.RegisterGRPCServer(server, &logsReceiver{counter: c})
	ptraceotlp.RegisterGRPCServer(server, &tracesReceiver{counter: c})
	return server
}

// logsReceiver is the OTLP logs service of the advisor.
type logsReceiver struct {
	plogotlp.UnimplementedGRPCServer
	counter *counter
}

// Export counts the log records of req for the collector that sent it.
func (r *logsReceiver) Export(ctx context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	r.counter.add(collectorName(ctx), req.Logs().LogRecordCount(), 0)
	return plogotlp.NewExportResponse(), nil
}

// tracesReceiver is the OTLP traces service of the advisor.
type tracesReceiver struct {
	ptraceotlp.UnimplementedGRPCServer
	counter *counter
}

// Export counts the spans of req for the collector that sent it.
func (r *tracesReceiver) Export(ctx context.Context, req ptraceotlp.ExportRequest) (ptraceotlp.ExportResponse, error) {
	r.counter.add(collectorName(ctx), 0, req.Traces().SpanCount())
	return ptraceotlp.NewExportResponse(), nil
}
