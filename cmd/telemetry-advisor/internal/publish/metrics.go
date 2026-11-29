// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

// The filter processor counts the records it drops in these metrics, with the processor's ID in
// the LabelFilter label. The Prometheus exporter of the collector's own metrics may add the
// counter suffix "_total" to the names; older collectors named the label LabelProcessor.
const (
	MetricLogsFiltered  = "otelcol_processor_filter_logs_filtered"
	MetricSpansFiltered = "otelcol_processor_filter_spans_filtered"
	LabelFilter         = "filter"
	LabelProcessor      = "processor"
	counterSuffix       = "_total"
)

const (
	// MetricsPort is the port of a collector's own metrics.
	MetricsPort = 8888
	// MetricsTimeout bounds a read of a collector's own metrics.
	MetricsTimeout = 5 * time.Second
	// maxMetricsBytes bounds how much of a collector's own metrics is read.
	maxMetricsBytes = 16 << 20
)

// MetricsURL returns the URL of the own metrics of a collector in a namespace, through the
// collector's monitoring Service. The advisor reads it over the pod network.
func MetricsURL(collector, namespace string) string {
	return fmt.Sprintf("http://%s-collector-monitoring.%s.svc:%d/metrics", collector, namespace, MetricsPort)
}

// ProcessorID returns the ID of the filter processor that a TelemetryPolicy named policy
// renders to.
func ProcessorID(policy string) string {
	return "filter/policy-" + telemetrypolicy.ProcessorSuffix(policy)
}

// FilteredRecords reads the Prometheus text exposition of a collector's own metrics and returns,
// by processor ID, the sum of the filtered log records and spans counters of each filter
// processor.
func FilteredRecords(r io.Reader) (map[string]int64, error) {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(r)
	if err != nil {
		return nil, fmt.Errorf("parse the collector's metrics: %w", err)
	}
	counts := map[string]int64{}
	for name, family := range families {
		name = strings.TrimSuffix(strings.ReplaceAll(name, ".", "_"), counterSuffix)
		if name != MetricLogsFiltered && name != MetricSpansFiltered {
			continue
		}
		for _, metric := range family.GetMetric() {
			var filter, processor string
			for _, label := range metric.GetLabel() {
				switch label.GetName() {
				case LabelFilter:
					filter = label.GetValue()
				case LabelProcessor:
					processor = label.GetValue()
				}
			}
			id := filter
			if id == "" {
				id = processor
			}
			if id == "" {
				continue
			}
			value := metric.GetUntyped().GetValue()
			if metric.GetCounter() != nil {
				value = metric.GetCounter().GetValue()
			}
			counts[id] += int64(math.Round(value))
		}
	}
	return counts, nil
}

// scrape reads the filtered-record counters of a collector's own metrics.
func (p *Publisher) scrape(ctx context.Context, collector, namespace string) (map[string]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, MetricsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.MetricsURL(collector, namespace), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build the metrics request: %w", err)
	}
	req.Header.Set("Accept", "text/plain;version=0.0.4")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read the collector's metrics: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the collector's metrics endpoint returned status %d", resp.StatusCode)
	}
	return FilteredRecords(io.LimitReader(resp.Body, maxMetricsBytes))
}

// measurer reads a collector's metrics once per pass, when a recommendation needs them.
type measurer struct {
	p                    *Publisher
	ctx                  context.Context
	collector, namespace string
	log                  logr.Logger

	read   bool
	counts map[string]int64
	err    error
}

// dropped returns the number of records that the filter processor of policy dropped, and false
// when the collector's metrics could not be read or hold no series of that processor.
func (m *measurer) dropped(policy string) (int64, bool) {
	if !m.read {
		m.read = true
		m.counts, m.err = m.p.scrape(m.ctx, m.collector, m.namespace)
		if m.err != nil {
			m.log.Info("could not read the collector's metrics; keeping the measured drops", "error", m.err.Error())
		}
	}
	if m.err != nil {
		return 0, false
	}
	id := ProcessorID(policy)
	dropped, ok := m.counts[id]
	if !ok {
		m.log.V(1).Info("the collector's metrics have no series for the policy's processor; keeping the measured drops",
			"policy", policy,
			"metrics", []string{MetricLogsFiltered, MetricLogsFiltered + counterSuffix, MetricSpansFiltered, MetricSpansFiltered + counterSuffix},
			"labels", []string{LabelFilter, LabelProcessor},
			"processor", id)
		return 0, false
	}
	return dropped, true
}
