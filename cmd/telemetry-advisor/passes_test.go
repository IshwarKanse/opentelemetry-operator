// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/model"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/publish"
)

// testClock is a settable clock that a store and an analyzer share.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// orderLogs returns n "order placed" log records of shop/orders.
func orderLogs(n, first int) plog.Logs {
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("k8s.namespace.name", "shop")
	rl.Resource().Attributes().PutStr("k8s.container.name", "orders")
	records := rl.ScopeLogs().AppendEmpty().LogRecords()
	for i := range n {
		lr := records.AppendEmpty()
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr(fmt.Sprintf("order placed id=%d", first+i))
	}
	return logs
}

func TestPass_SustainedCapPressureStillStales(t *testing.T) {
	// A store that holds 1000 log records, under a load that fills it every minute: the cap
	// keeps moving the start of the sample, but the advisor has been receiving all along.
	clk := &testClock{t: time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)}
	store := intake.NewStoreWith(intake.StoreOptions{Window: time.Hour, MaxLogRecords: 1000, MaxSpans: 1000, Now: clk.now})
	store.AddLogs(testCollector, readProbeLogs(t))
	c := newFakeClient(t, nil, testAdvisorObject(nil))
	a, _ := newTestAnalyzer(t, c, store)
	a.now, a.started = clk.now, clk.now()

	clk.advance(20 * time.Minute)
	a.pass(context.Background())
	probe := probeRecommendation(t, c)
	require.Equal(t, v1alpha1.RecommendationStateProposed, probe.Status.State)

	load := func(minutes int) {
		for i := range minutes {
			clk.advance(time.Minute)
			store.AddLogs(testCollector, orderLogs(1000, i*1000))
		}
	}
	load(10)
	sample := store.Snapshot(testCollector)
	require.Equal(t, clk.now().Add(-time.Minute), sample.LogsSince, "the cap moved the start of the log sample")

	a.pass(context.Background())

	var orders v1alpha1.TelemetryRecommendation
	for _, rec := range recommendations(t, c) {
		switch {
		case rec.Name == probe.Name:
			assert.Equal(t, v1alpha1.RecommendationStateStale, rec.Status.State, "receiving for 30m: the probe finding is gone")
			assert.Equal(t, "1", rec.Annotations[publish.AnnotationStalePasses])
		case strings.Contains(rec.Spec.Manifest, "order placed"):
			orders = rec
		}
	}
	require.NotEmpty(t, orders.Name, "the new finding is published")
	assert.Equal(t, "1m0s", orders.Spec.Evidence.Window, "the estimate still scales by what the sample covers")

	load(10)
	a.pass(context.Background())
	for _, rec := range recommendations(t, c) {
		assert.NotContains(t, rec.Spec.Manifest, "ingress-nginx", "the gone findings are deleted")
	}
	assert.NotEmpty(t, recommendations(t, c))
}

func TestPass_DescribeBackoffCapsCallsAcrossPasses(t *testing.T) {
	srv := newModelServer(t, func(map[string]any) (int, string) {
		return http.StatusInternalServerError, `{"type":"error","error":{"type":"api_error","message":"internal"}}`
	})
	c := newFakeClient(t, nil, testAdvisorObject(srv.spec()), modelSecret())
	a, _ := newTestAnalyzer(t, c, probeStore(t))

	a.pass(context.Background())
	findings := srv.calls.Load()
	require.Positive(t, findings, "one call per published finding")

	// The next 6 passes skip every fingerprint whose description failed.
	for range describeBackoffPasses {
		a.pass(context.Background())
	}
	assert.Equal(t, findings, srv.calls.Load())

	// The 8th pass tries them again.
	a.pass(context.Background())
	assert.Equal(t, 2*findings, srv.calls.Load())
	assert.Equal(t, "Health probe logs in ingress-nginx/controller", probeRecommendation(t, c).Spec.Title)
}

func TestPass_StopsDescribingWhenTheModelIsUnavailable(t *testing.T) {
	hangUp := func(w http.ResponseWriter) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	for _, tt := range []struct {
		name   string
		answer func(w http.ResponseWriter)
	}{
		{name: "401", answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) }},
		{name: "403", answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }},
		{name: "transport", answer: hangUp},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				tt.answer(w)
			}))
			t.Cleanup(srv.Close)
			spec := &v1alpha1.AdvisorModel{Protocol: model.ProtocolAnthropic, Endpoint: srv.URL, CredentialsSecret: testSecret}
			c := newFakeClient(t, nil, testAdvisorObject(spec), modelSecret())
			a, logs := newTestAnalyzer(t, c, probeStore(t))

			a.pass(context.Background())
			assert.Equal(t, int32(1), calls.Load(), "no more calls in the pass")
			a.pass(context.Background())
			assert.Equal(t, int32(2), calls.Load(), "one call in the next pass, for another fingerprint")

			assert.Equal(t, 2, strings.Count(logs.String(), "the model is unavailable; describing the remaining findings by rule in this pass"), "logged once per pass")
			assert.Greater(t, len(recommendations(t, c)), 2)
		})
	}
}

func TestPass_LogCapDoesNotShortenTheTraceWindow(t *testing.T) {
	// A store that holds 1000 log records, under a log load that fills it every minute, and a
	// trace sample received 30 minutes ago: the log cap moves the start of the log sample only,
	// so each signal's estimate scales by what its own sample covers.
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
