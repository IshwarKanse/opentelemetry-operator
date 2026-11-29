// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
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

	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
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

func TestServe_StopsWhenCancelled(t *testing.T) {
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	logger := zap.New(zap.WriteTo(&bytes.Buffer{}))
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, lis, intake.NewReceiver(intake.NewStore(time.Hour), logger), logger, time.Hour)
	}()

	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after the context was cancelled")
	}
}

func TestServe_ReceivesAndReports(t *testing.T) {
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var out syncBuffer
	logger := zap.New(zap.WriteTo(&out))
	store := intake.NewStore(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, lis, intake.NewReceiver(store, logger), logger, time.Hour)
	}()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	ctxGW := metadata.AppendToOutgoingContext(t.Context(), "x-telemetry-collector", "gw")
	// The collector's otlp exporter compresses with gzip by default.
	_, err = plogotlp.NewGRPCClient(conn).Export(ctxGW, plogotlp.NewExportRequestFromLogs(testLogs(3)), grpc.UseCompressor(gzipCompressor))
	require.NoError(t, err)
	_, err = ptraceotlp.NewGRPCClient(conn).Export(ctxGW, ptraceotlp.NewExportRequestFromTraces(testTraces(2)))
	require.NoError(t, err)
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after the context was cancelled")
	}

	// The store holds what was received, and the final report names the collector.
	sample := store.Snapshot("gw")
	assert.Equal(t, 3, sample.Logs.LogRecordCount())
	assert.Equal(t, 2, sample.Traces.SpanCount())
	var received []map[string]any
	for text := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		var line map[string]any
		require.NoError(t, json.Unmarshal([]byte(text), &line), text)
		if line["msg"] == "received" {
			received = append(received, line)
		}
	}
	require.Len(t, received, 1)
	assert.Equal(t, "gw", received[0]["collector"])
	assert.InDelta(t, 3, received[0]["logs"], 0)
	assert.InDelta(t, 2, received[0]["spans"], 0)
}

// syncBuffer is a bytes.Buffer that the server's goroutines and the test can share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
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
