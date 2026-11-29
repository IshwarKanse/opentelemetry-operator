// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
)

func TestPass_LogCapDoesNotShortenTheTraceWindow(t *testing.T) {
	// A store that holds 1000 log records, under a log load that fills it every minute, and a
	// trace sample received 30 minutes ago: the log cap moves the start of the log sample only,
	// so each signal's estimate scales by what its own sample covers (R72).
	clk := &testClock{t: time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)}
	store := intake.NewStoreWith(intake.StoreOptions{Window: time.Hour, MaxLogRecords: 1000, Now: clk.now})
	store.AddTraces(testCollector, probeAndOrderTraces(300, 20))
	c := newFakeClient(t, nil, testAdvisorObject(nil))
	a, _ := newTestAnalyzer(t, c, store)
	a.now, a.started = clk.now, clk.now()
	for i := range 30 {
		clk.advance(time.Minute)
		store.AddLogs(testCollector, orderLogs(1000, i*1000))
	}

	a.pass(context.Background())

	windows := map[string]string{}
	for _, rec := range recommendations(t, c) {
		windows[rec.Spec.Signal] = rec.Spec.Evidence.Window
	}
	require.Contains(t, windows, analyze.SignalLogs)
	require.Contains(t, windows, analyze.SignalTraces)
	assert.Equal(t, "1m0s", windows[analyze.SignalLogs], "the log cap shortened the log sample")
	assert.Equal(t, "30m0s", windows[analyze.SignalTraces], "but not the span sample")
}
