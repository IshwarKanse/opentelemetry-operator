// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

// gzipCompressor is the name of the gzip codec (google.golang.org/grpc/encoding/gzip.Name).
const gzipCompressor = "gzip"

func TestParseFlags_DeploymentArgs(t *testing.T) {
	// The arguments the operator gives the advisor's container.
	opts, err := parseFlags([]string{"--namespace=observability", "--advisor=advisor", "--listen=:4317"})

	require.NoError(t, err)
	assert.Equal(t, "observability", opts.namespace)
	assert.Equal(t, "advisor", opts.advisor)
	assert.Equal(t, ":4317", opts.listen)
	assert.Equal(t, 10*time.Minute, opts.interval)
	assert.Empty(t, opts.kubeconfig)
	assert.Empty(t, opts.modelKeyFile)
}

func TestParseFlags_Defaults(t *testing.T) {
	opts, err := parseFlags([]string{"--namespace=ns", "--advisor=a", "--interval=1m", "--kubeconfig=/tmp/kubeconfig", "--model-key-file=/var/run/key"})

	require.NoError(t, err)
	assert.Equal(t, ":4317", opts.listen)
	assert.Equal(t, time.Minute, opts.interval)
	assert.Equal(t, "/tmp/kubeconfig", opts.kubeconfig)
	assert.Equal(t, "/var/run/key", opts.modelKeyFile)
}

func TestParseFlags_Required(t *testing.T) {
	_, err := parseFlags([]string{"--advisor=a"})
	require.ErrorContains(t, err, "--namespace")
	_, err = parseFlags([]string{"--namespace=ns"})
	require.ErrorContains(t, err, "--advisor")
	_, err = parseFlags([]string{"--namespace=ns", "--advisor=a", "--interval=0s"})
	require.ErrorContains(t, err, "--interval")
}

func TestCollectorName(t *testing.T) {
	assert.Equal(t, unknownCollector, collectorName(context.Background()))
	assert.Equal(t, unknownCollector, collectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("other", "gw"))))
	assert.Equal(t, unknownCollector, collectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-telemetry-collector", ""))))
	assert.Equal(t, "gw", collectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-telemetry-collector", "gw"))))
	// gRPC metadata keys are case-insensitive.
	assert.Equal(t, "gw", collectorName(metadata.NewIncomingContext(context.Background(), metadata.Pairs("X-Telemetry-Collector", "gw"))))
}

func TestCounter(t *testing.T) {
	c := newCounter()
	c.add("gw", 3, 0)
	c.add("agent", 0, 2)
	c.add("gw", 2, 5)

	assert.Equal(t, []collectorCount{
		{collector: "agent", logs: 0, spans: 2},
		{collector: "gw", logs: 5, spans: 5},
	}, c.snapshot())
}

func TestReceiver_CountsRecordsPerCollector(t *testing.T) {
	c := newCounter()
	addr := startTestServer(t, c)
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	logsClient := plogotlp.NewGRPCClient(conn)
	tracesClient := ptraceotlp.NewGRPCClient(conn)
	from := func(collector string) context.Context {
		return metadata.AppendToOutgoingContext(t.Context(), "x-telemetry-collector", collector)
	}

	// The collector's otlp exporter compresses with gzip by default. The test does not import the
	// gzip codec itself, so that it only works when the advisor registers it.
	_, err = logsClient.Export(from("gw"), plogotlp.NewExportRequestFromLogs(testLogs(3)), grpc.UseCompressor(gzipCompressor))
	require.NoError(t, err)
	_, err = logsClient.Export(from("gw"), plogotlp.NewExportRequestFromLogs(testLogs(2)))
	require.NoError(t, err)
	_, err = tracesClient.Export(from("gw"), ptraceotlp.NewExportRequestFromTraces(testTraces(4)), grpc.UseCompressor(gzipCompressor))
	require.NoError(t, err)
	_, err = logsClient.Export(from("agent"), plogotlp.NewExportRequestFromLogs(testLogs(1)), grpc.UseCompressor(gzipCompressor))
	require.NoError(t, err)
	_, err = tracesClient.Export(t.Context(), ptraceotlp.NewExportRequestFromTraces(testTraces(1)))
	require.NoError(t, err)

	assert.Equal(t, []collectorCount{
		{collector: unknownCollector, logs: 0, spans: 1},
		{collector: "agent", logs: 1, spans: 0},
		{collector: "gw", logs: 5, spans: 4},
	}, c.snapshot())
}

func TestReport_LogLine(t *testing.T) {
	var out bytes.Buffer
	logger := zap.New(zap.WriteTo(&out))
	c := newCounter()
	c.add("gw", 512, 0)

	c.report(logger)

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 1)
	var line map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &line))
	assert.Equal(t, "received", line["msg"])
	assert.Equal(t, "gw", line["collector"])
	assert.InDelta(t, 512, line["logs"], 0)
	assert.InDelta(t, 0, line["spans"], 0)
}

func TestServe_StopsWhenCancelled(t *testing.T) {
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, lis, newCounter(), zap.New(zap.WriteTo(&bytes.Buffer{})), time.Hour)
	}()

	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after the context was cancelled")
	}
}

// startTestServer serves the advisor's OTLP receivers on a free local port, and returns its address.
func startTestServer(t *testing.T, c *counter) string {
	t.Helper()
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := newGRPCServer(c)
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)
	return lis.Addr().String()
}

func testLogs(records int) plog.Logs {
	logs := plog.NewLogs()
	scope := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	for range records {
		scope.LogRecords().AppendEmpty().Body().SetStr("hello")
	}
	return logs
}

func testTraces(spans int) ptrace.Traces {
	traces := ptrace.NewTraces()
	scope := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
	for range spans {
		scope.Spans().AppendEmpty().SetName("span")
	}
	return traces
}
