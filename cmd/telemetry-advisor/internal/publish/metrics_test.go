// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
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
