// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestFilteredRecords_NameSpellingsAndLabelKeys(t *testing.T) {
	text := `# HELP otelcol_processor_filter_logs_filtered_total Number of logs dropped by the filter processor
# TYPE otelcol_processor_filter_logs_filtered_total counter
otelcol_processor_filter_logs_filtered_total{filter="filter/policy-a-1",otel_scope_name="filterprocessor"} 10
otelcol_processor_filter_logs_filtered_total{filter="filter/policy-a-1",otelcol_pipeline_id="logs/2"} 5
# TYPE otelcol_processor_filter_logs_filtered counter
otelcol_processor_filter_logs_filtered{processor="filter/policy-b-2"} 3
# TYPE otelcol_processor_filter_spans_filtered_total counter
otelcol_processor_filter_spans_filtered_total{filter="filter/policy-c-3"} 4
# TYPE otelcol_processor_filter_spans_filtered untyped
otelcol_processor_filter_spans_filtered{processor="filter/policy-d-4"} 6
# TYPE otelcol_processor_filter_datapoints_filtered_total counter
otelcol_processor_filter_datapoints_filtered_total{filter="filter/policy-a-1"} 100
# TYPE otelcol_exporter_sent_log_records_total counter
otelcol_exporter_sent_log_records_total{exporter="otlp"} 1000
# TYPE otelcol_processor_filter_logs_filtered_ratio_total counter
otelcol_processor_filter_logs_filtered_ratio_total{filter="filter/policy-e-5"} 8
`

	got, err := FilteredRecords(strings.NewReader(text))

	require.NoError(t, err)
	assert.Equal(t, map[string]int64{
		"filter/policy-a-1": 15,
		"filter/policy-b-2": 3,
		"filter/policy-c-3": 4,
		"filter/policy-d-4": 6,
	}, got)
}

func TestFilteredRecords_PrefersTheFilterLabel(t *testing.T) {
	got, err := FilteredRecords(strings.NewReader("otelcol_processor_filter_logs_filtered_total{processor=\"other\",filter=\"filter/policy-a-1\"} 2\n"))

	require.NoError(t, err)
	assert.Equal(t, map[string]int64{"filter/policy-a-1": 2}, got)
}

func TestFilteredRecords_DottedName(t *testing.T) {
	got, err := FilteredRecords(strings.NewReader("{\"otelcol_processor_filter_logs.filtered_total\",filter=\"filter/policy-a-1\"} 2\n"))

	require.NoError(t, err)
	assert.Equal(t, map[string]int64{"filter/policy-a-1": 2}, got)
}

func TestFilteredRecords_Malformed(t *testing.T) {
	_, err := FilteredRecords(strings.NewReader("otelcol_processor_filter_logs_filtered_total{filter=\"x\" 2\n"))

	require.Error(t, err)
}

func TestMetricsURL(t *testing.T) {
	assert.Equal(t, "http://gw-collector-monitoring.observability.svc:8888/metrics", MetricsURL("gw", "observability"))
}

func TestScrape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/metrics", r.URL.Path)
		_, _ = w.Write([]byte("otelcol_processor_filter_logs_filtered_total{filter=\"filter/policy-a-1\"} 9\n"))
	}))
	defer srv.Close()
	p := New(nil, zap.New(zap.WriteTo(&strings.Builder{})))
	p.MetricsURL = func(collector, namespace string) string {
		assert.Equal(t, "gw", collector)
		assert.Equal(t, "observability", namespace)
		return srv.URL + "/metrics"
	}

	got, err := p.scrape(context.Background(), "gw", "observability")

	require.NoError(t, err)
	assert.Equal(t, map[string]int64{"filter/policy-a-1": 9}, got)
}

func TestScrape_Errors(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer slow.Close()

	for name, url := range map[string]string{"status": failing.URL, "timeout": slow.URL} {
		t.Run(name, func(t *testing.T) {
			p := New(nil, zap.New(zap.WriteTo(&strings.Builder{})))
			p.HTTP.Timeout = 200 * time.Millisecond
			p.MetricsURL = func(string, string) string { return url }

			_, err := p.scrape(context.Background(), "gw", "observability")

			require.Error(t, err)
		})
	}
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
