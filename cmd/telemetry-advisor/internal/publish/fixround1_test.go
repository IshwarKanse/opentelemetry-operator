// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

func TestSync_CapPressureDoesNotHoldStaleness(t *testing.T) {
	// Under cap pressure the sample covers only the last minute, but the advisor has been
	// receiving for hours: the pass can tell that a finding is gone (R61).
	adv := *advisor(testCollector)
	p, rec := staleTarget(t, adv)
	pressed := Scale{SamplePercent: 1, LogsWindow: time.Minute, SpansWindow: time.Minute, Receiving: 6 * time.Hour}

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, pressed))
	assert.Equal(t, v1alpha1.RecommendationStateStale, rec().Status.State)
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, pressed))
	assert.Empty(t, recommendations(t, p.Client))
}

func TestSync_UnknownReceivingHoldsStaleness(t *testing.T) {
	adv := *advisor(testCollector)
	p, rec := staleTarget(t, adv)
	before := rec()

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour}))

	assert.Equal(t, before.ResourceVersion, rec().ResourceVersion, "a zero Receiving fails closed")
}

// switchingMetrics serves the filtered-logs counter of policy until the switch is set, then
// only that of another processor.
func switchingMetrics(t *testing.T, policy string) (*httptest.Server, *atomic.Bool) {
	t.Helper()
	var other atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		id := ProcessorID(policy)
		if other.Load() {
			id = "filter/policy-something-else"
		}
		_, _ = fmt.Fprintf(w, "otelcol_processor_filter_logs_filtered_total{filter=%q} 42\n", id)
	}))
	t.Cleanup(srv.Close)
	return srv, &other
}

func TestSync_NoSeriesKeepsMeasuredDropped(t *testing.T) {
	srv, other := switchingMetrics(t, "drop-probes")
	c := newTestClient(t, advisor(testCollector), appliedPolicy("drop-probes", fingerprint(1), metav1.ConditionTrue))
	var logs bytes.Buffer
	p := New(c, zap.New(zap.WriteTo(&logs), zap.Level(zapcore.Level(-10))))
	p.MetricsURL = func(string, string) string { return srv.URL }
	items := []Item{item(t, fingerprint(1), 100, 10)}
	require.NoError(t, p.Sync(context.Background(), *advisor(testCollector), testCollector, items, sixHours))
	require.Equal(t, int64(42), getRec(t, c, fingerprint(1)).Status.MeasuredDropped)

	// The scrape succeeds, but the policy's processor has no series.
	other.Store(true)
	require.NoError(t, p.Sync(context.Background(), *advisor(testCollector), testCollector, items, sixHours))

	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, v1alpha1.RecommendationStateApplied, rec.Status.State)
	assert.Equal(t, int64(42), rec.Status.MeasuredDropped, "the previous value stays")
	out := logs.String()
	assert.Contains(t, out, "the collector's metrics have no series for the policy's processor")
	for _, want := range []string{ProcessorID("drop-probes"), MetricLogsFiltered, MetricSpansFiltered, counterSuffix, LabelFilter, LabelProcessor} {
		assert.Contains(t, out, want)
	}
}
