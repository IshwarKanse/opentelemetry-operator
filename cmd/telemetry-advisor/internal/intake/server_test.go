// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package intake

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

// gzipCompressor is the name of the gzip codec (google.golang.org/grpc/encoding/gzip.Name).
const gzipCompressor = "gzip"

func TestCollectorName(t *testing.T) {
	assert.Equal(t, UnknownCollector, CollectorName(context.Background()))
	assert.Equal(t, UnknownCollector, CollectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("other", "gw"))))
	assert.Equal(t, UnknownCollector, CollectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-telemetry-collector", ""))))
	assert.Equal(t, "gw", CollectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-telemetry-collector", "gw"))))
	// gRPC metadata keys are case-insensitive.
	assert.Equal(t, "gw", CollectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("X-Telemetry-Collector", "gw"))))
	assert.Equal(t, strings.Repeat("a", 63), CollectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-telemetry-collector", strings.Repeat("a", 63)))))

	// Anyone can reach the advisor's Service and set the header: only a valid object name
	// (a DNS-1123 label) is taken as a collector.
	for _, invalid := range []string{"GW", "gw.example", "gw_1", "-gw", "gw-", "<unknown>", "gw\n", strings.Repeat("a", 64)} {
		assert.Equal(t, UnknownCollector, CollectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-telemetry-collector", invalid))), "%q", invalid)
	}
}

// testClients are OTLP clients of a receiver served in process.
type testClients struct {
	logs   plogotlp.GRPCClient
	traces ptraceotlp.GRPCClient
}

// serveInProcess serves r's OTLP services over an in-process connection.
func serveInProcess(t *testing.T, r *Receiver) testClients {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	r.Register(server)
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return testClients{logs: plogotlp.NewGRPCClient(conn), traces: ptraceotlp.NewGRPCClient(conn)}
}

func from(t *testing.T, collector string) context.Context {
	return metadata.AppendToOutgoingContext(t.Context(), "x-telemetry-collector", collector)
}

func TestReceiver_StoresAndCountsPerCollector(t *testing.T) {
	store, _ := newTestStore(time.Hour)
	r := NewReceiver(store, zap.New(zap.WriteTo(&bytes.Buffer{})))
	clients := serveInProcess(t, r)

	// The collector's otlp exporter compresses with gzip by default. The test does not import the
	// gzip codec itself, so that it only works when the intake registers it.
	_, err := clients.logs.Export(from(t, "gw"), plogotlp.NewExportRequestFromLogs(numberedLogs("gw", 3)), grpc.UseCompressor(gzipCompressor))
	require.NoError(t, err)
	_, err = clients.logs.Export(from(t, "gw"), plogotlp.NewExportRequestFromLogs(numberedLogs("gw-more", 2)))
	require.NoError(t, err)
	_, err = clients.traces.Export(from(t, "gw"), ptraceotlp.NewExportRequestFromTraces(tracesWithNames("a", "b", "c", "d")), grpc.UseCompressor(gzipCompressor))
	require.NoError(t, err)
	_, err = clients.logs.Export(from(t, "agent"), plogotlp.NewExportRequestFromLogs(numberedLogs("agent", 1)), grpc.UseCompressor(gzipCompressor))
	require.NoError(t, err)
	_, err = clients.traces.Export(t.Context(), ptraceotlp.NewExportRequestFromTraces(tracesWithNames("anonymous")))
	require.NoError(t, err)

	assert.Equal(t, []Count{
		{Collector: "agent", Logs: 1, Spans: 0},
		{Collector: "gw", Logs: 5, Spans: 4},
		{Collector: UnknownCollector, Logs: 0, Spans: 1},
	}, r.Counts())

	// What came from a named collector is stored under its name.
	assert.Equal(t, []string{"agent", "gw"}, store.Collectors())
	gw := store.Snapshot("gw")
	assert.Equal(t, []string{"gw-0", "gw-1", "gw-2", "gw-more-0", "gw-more-1"}, bodies(gw.Logs))
	assert.Equal(t, []string{"a", "b", "c", "d"}, spanNames(gw.Traces))
	// What came without a name is only counted.
	assert.Equal(t, 0, store.Snapshot(UnknownCollector).Traces.SpanCount())
}

func TestReceiver_CountsBeforeEviction(t *testing.T) {
	store, clk := newTestStore(time.Hour)
	r := NewReceiver(store, zap.New(zap.WriteTo(&bytes.Buffer{})))
	clients := serveInProcess(t, r)

	_, err := clients.logs.Export(from(t, "gw"), plogotlp.NewExportRequestFromLogs(numberedLogs("gw", 3)))
	require.NoError(t, err)
	clk.advance(2 * time.Hour)
	_, err = clients.logs.Export(from(t, "gw"), plogotlp.NewExportRequestFromLogs(numberedLogs("gw", 1)))
	require.NoError(t, err)

	// The count is of everything received; the store holds only the window.
	assert.Equal(t, []Count{{Collector: "gw", Logs: 4}}, r.Counts())
	assert.Equal(t, 1, store.Snapshot("gw").Logs.LogRecordCount())
}

func TestReceiver_WarnsOnceAboutUnknownCollector(t *testing.T) {
	var out bytes.Buffer
	store, _ := newTestStore(time.Hour)
	r := NewReceiver(store, zap.New(zap.WriteTo(&out)))
	clients := serveInProcess(t, r)

	for range 3 {
		_, err := clients.logs.Export(t.Context(), plogotlp.NewExportRequestFromLogs(numberedLogs("anonymous", 2)))
		require.NoError(t, err)
	}

	assert.Equal(t, []Count{{Collector: UnknownCollector, Logs: 6}}, r.Counts())
	assert.Empty(t, store.Collectors())

	// A collector really named "unknown" is stored, and does not warn.
	_, err := clients.logs.Export(from(t, UnknownCollector), plogotlp.NewExportRequestFromLogs(numberedLogs("named", 1)))
	require.NoError(t, err)
	assert.Equal(t, []string{UnknownCollector}, store.Collectors())
	assert.Equal(t, []string{"named-0"}, bodies(store.Snapshot(UnknownCollector).Logs))
	lines := logLines(t, &out)
	require.Len(t, lines, 1)
	assert.Equal(t, "warn", lines[0]["level"])
	assert.Contains(t, lines[0]["msg"], "x-telemetry-collector")
}

func TestReceiver_InvalidCollectorName(t *testing.T) {
	var out bytes.Buffer
	store, _ := newTestStore(time.Hour)
	r := NewReceiver(store, zap.New(zap.WriteTo(&out)))
	clients := serveInProcess(t, r)

	for _, name := range []string{"GW", strings.Repeat("a", 64)} {
		_, err := clients.logs.Export(from(t, name), plogotlp.NewExportRequestFromLogs(numberedLogs("bad", 2)))
		require.NoError(t, err)
	}

	assert.Equal(t, []Count{{Collector: UnknownCollector, Logs: 4}}, r.Counts())
	assert.Empty(t, store.Collectors())
	lines := logLines(t, &out)
	require.Len(t, lines, 1)
	assert.Equal(t, "warn", lines[0]["level"])
	assert.Contains(t, lines[0]["msg"], "not a valid collector name")
}

func TestReceiver_CollectorCap(t *testing.T) {
	require.Equal(t, 64, MaxCollectors)
	var out bytes.Buffer
	store, _ := newTestStore(time.Hour)
	r := NewReceiver(store, zap.New(zap.WriteTo(&out)))
	clients := serveInProcess(t, r)
	export := func(collector string) {
		t.Helper()
		_, err := clients.logs.Export(from(t, collector), plogotlp.NewExportRequestFromLogs(numberedLogs(collector, 1)))
		require.NoError(t, err)
		_, err = clients.traces.Export(from(t, collector), ptraceotlp.NewExportRequestFromTraces(tracesWithNames(collector)))
		require.NoError(t, err)
	}

	for i := range MaxCollectors + 2 {
		export(fmt.Sprintf("collector-%d", i))
	}
	// A collector already tracked is still stored.
	export("collector-0")

	counts := r.Counts()
	require.Len(t, counts, MaxCollectors+1)
	assert.Contains(t, counts, Count{Collector: "collector-0", Logs: 2, Spans: 2})
	assert.Contains(t, counts, Count{Collector: UnknownCollector, Logs: 2, Spans: 2})
	assert.NotContains(t, store.Collectors(), "collector-64")
	assert.NotContains(t, store.Collectors(), "collector-65")
	assert.Len(t, store.Collectors(), MaxCollectors)
	assert.Equal(t, []string{"collector-0-0", "collector-0-0"}, bodies(store.Snapshot("collector-0").Logs))
	lines := logLines(t, &out)
	require.Len(t, lines, 1)
	assert.Equal(t, "warn", lines[0]["level"])
	assert.Contains(t, lines[0]["msg"], "64")
}

func TestReport_LogLine(t *testing.T) {
	var out bytes.Buffer
	store, _ := newTestStore(time.Hour)
	r := NewReceiver(store, zap.New(zap.WriteTo(&bytes.Buffer{})))
	r.count("gw", 512, 0)
	r.count("agent", 0, 3)

	r.Report(zap.New(zap.WriteTo(&out)))

	lines := logLines(t, &out)
	require.Len(t, lines, 2)
	for i, want := range []Count{{Collector: "agent", Spans: 3}, {Collector: "gw", Logs: 512}} {
		assert.Equal(t, "info", lines[i]["level"])
		assert.Equal(t, "received", lines[i]["msg"])
		assert.Equal(t, want.Collector, lines[i]["collector"])
		assert.InDelta(t, want.Logs, lines[i]["logs"], 0)
		assert.InDelta(t, want.Spans, lines[i]["spans"], 0)
	}
}

func logLines(t *testing.T, out *bytes.Buffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for text := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		if text == "" {
			continue
		}
		var line map[string]any
		require.NoError(t, json.Unmarshal([]byte(text), &line), text)
		lines = append(lines, line)
	}
	return lines
}
