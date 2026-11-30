// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetrypolicy

import (
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
)

// AdvisorPort is the port on which the telemetry advisor's Service receives OTLP over gRPC.
const AdvisorPort int32 = 4317

// AdvisorCollectorHeader is the gRPC metadata key under which the tap sends the name of the
// collector the telemetry comes from.
const AdvisorCollectorHeader = "x-telemetry-collector"

// Component IDs of the tap.
const (
	tapExporterID  = "otlp/telemetryadvisor"
	tapTransformID = "transform/telemetryadvisor"
	// tapRandAttribute is the log record attribute that the logs sampler hashes. Log records
	// often have no trace ID, so the tap gives each a random value to sample on.
	tapRandAttribute = "telemetryadvisor.rand"
)

// tapSignals are the signals the tap can copy, in the order it handles them.
var tapSignals = []Signal{SignalLogs, SignalTraces}

func tapConnectorID(signal Signal) string {
	return "forward/telemetryadvisor-" + string(signal)
}

func tapSamplerID(signal Signal) string {
	return "probabilistic_sampler/telemetryadvisor-" + string(signal)
}

func tapPipelineName(signal Signal) string {
	return string(signal) + advisorPipelineSuffix
}

// ApplyTap adds a sampled copy of each logs and traces pipeline, sent to endpoint.
//
// For each signal that cfg has at least one tapped pipeline of, it appends the connector
// "forward/telemetryadvisor-<signal>" to the exporters of every such pipeline and adds the
// pipeline "<signal>/telemetryadvisor", which samples percent of what the connector receives and
// exports it to endpoint over OTLP, with the header x-telemetry-collector set to collectorName.
// Log records are sampled on a random attribute that the tap sets, since many have no trace ID.
// The exporter does not retry: while the advisor is down or slow, the tap drops what it cannot
// send rather than queueing it for minutes, which would fill its queue and could return errors
// to the tapped pipelines.
//
// The tapped pipelines are those of the signal ("logs", "logs/...", "traces", "traces/...",
// except "<signal>/telemetryadvisor") that have at least one exporter that is not a connector.
// A pipeline that only exports to connectors is an intermediate stage of a chain: what it
// passes on is tapped where it is exported, after the processors of the later stages, so it is
// neither sampled before those processors nor counted twice. A pipeline that only exports to
// connectors and feeds no other pipeline is not tapped either.
//
// signals limits the tap to the given signals; with none, logs and traces are tapped. A config
// with nothing to tap is left unchanged. The pipeline and component names ending in
// "telemetryadvisor" belong to the tap: ApplyTap replaces what cfg holds under them, so applying
// it twice gives the same config as applying it once.
func ApplyTap(cfg *v1beta1.Config, collectorName string, percent int32, endpoint string, signals ...Signal) {
	if len(signals) == 0 {
		signals = tapSignals
	}
	tapped := false
	for _, signal := range tapSignals {
		if !slices.Contains(signals, signal) {
			continue
		}
		pipelines := tapPipelines(cfg, signal)
		if len(pipelines) == 0 {
			continue
		}
		tapped = true

		connector := tapConnectorID(signal)
		for _, name := range pipelines {
			pipeline := cfg.Service.Pipelines[name]
			if !slices.Contains(pipeline.Exporters, connector) {
				pipeline.Exporters = slices.Concat(pipeline.Exporters, []string{connector})
			}
		}
		setComponent(&cfg.Connectors, connector, map[string]any{})

		sampler := tapSamplerID(signal)
		processors := []string{sampler}
		if signal == SignalLogs {
			processors = []string{tapTransformID, sampler}
			setComponent(&cfg.Processors, tapTransformID, map[string]any{
				"error_mode": "ignore",
				"log_statements": []any{map[string]any{
					"context":    "log",
					"statements": []any{fmt.Sprintf("set(log.attributes[%q], UUID())", tapRandAttribute)},
				}},
			})
		}
		setComponent(&cfg.Processors, sampler, samplerConfig(signal, percent))

		cfg.Service.Pipelines[tapPipelineName(signal)] = &v1beta1.Pipeline{
			Receivers:  []string{connector},
			Processors: processors,
			Exporters:  []string{tapExporterID},
		}
	}
	if !tapped {
		return
	}
	if cfg.Exporters.Object == nil {
		cfg.Exporters.Object = map[string]any{}
	}
	cfg.Exporters.Object[tapExporterID] = map[string]any{
		"endpoint":         endpoint,
		"tls":              map[string]any{"insecure": true},
		"headers":          map[string]any{AdvisorCollectorHeader: collectorName},
		"retry_on_failure": map[string]any{"enabled": false},
	}
}

// tapPipelines returns, sorted, the pipelines of signal that the tap copies: those that the
// policy overlay uses (signalPipelines) and that have at least one exporter that is not one of
// cfg's connectors.
func tapPipelines(cfg *v1beta1.Config, signal Signal) []string {
	isConnector := func(id string) bool {
		if cfg.Connectors == nil {
			return false
		}
		_, ok := cfg.Connectors.Object[id]
		return ok
	}
	var names []string
	for _, name := range signalPipelines(cfg, signal) {
		if slices.ContainsFunc(cfg.Service.Pipelines[name].Exporters, func(id string) bool { return !isConnector(id) }) {
			names = append(names, name)
		}
	}
	return names
}

// samplerConfig returns the configuration of the probabilistic sampler of signal. The
// percentage is a float64, the type a JSON round trip gives it, so a deep copy of the config
// stays equal to it.
func samplerConfig(signal Signal, percent int32) map[string]any {
	config := map[string]any{"sampling_percentage": float64(percent)}
	if signal == SignalLogs {
		config["attribute_source"] = "record"
		config["from_attribute"] = tapRandAttribute
	}
	return config
}

// setComponent sets the configuration of the component id in *components, creating the
// component map when it is missing.
func setComponent(components **v1beta1.AnyConfig, id string, config map[string]any) {
	if *components == nil {
		*components = &v1beta1.AnyConfig{}
	}
	if (*components).Object == nil {
		(*components).Object = map[string]any{}
	}
	(*components).Object[id] = config
}

// AdvisorSelects reports whether a selects col. An advisor only selects collectors in its own
// namespace. A nil or empty selector selects every collector there, and an invalid selector
// selects none.
func AdvisorSelects(a v1alpha1.TelemetryAdvisor, col v1beta1.OpenTelemetryCollector) bool {
	if a.Namespace != col.Namespace {
		return false
	}
	if a.Spec.Selector == nil {
		return true
	}
	selector, err := metav1.LabelSelectorAsSelector(a.Spec.Selector)
	if err != nil {
		return false
	}
	return selector.Matches(labels.Set(col.Labels))
}

// AdvisorFor returns the advisor that owns col, and the name of a conflicting one if two select it.
//
// When exactly one advisor selects col, it is returned as a copy and conflict is empty. When two
// or more do, owner is nil and conflict lists the names of all of them, sorted and
// comma-separated. When none does, both are empty.
func AdvisorFor(advisors []v1alpha1.TelemetryAdvisor, col v1beta1.OpenTelemetryCollector) (owner *v1alpha1.TelemetryAdvisor, conflict string) {
	var selecting []int
	for i := range advisors {
		if AdvisorSelects(advisors[i], col) {
			selecting = append(selecting, i)
		}
	}
	switch len(selecting) {
	case 0:
		return nil, ""
	case 1:
		return advisors[selecting[0]].DeepCopy(), ""
	}
	names := make([]string, 0, len(selecting))
	for _, i := range selecting {
		names = append(names, advisors[i].Name)
	}
	slices.Sort(names)
	return nil, strings.Join(names, ",")
}

// AdvisorSignals returns the signals a taps, logs before traces: those in spec.signals, or logs
// and traces when spec.signals is empty. Values other than "logs" and "traces" are ignored.
func AdvisorSignals(a v1alpha1.TelemetryAdvisor) []Signal {
	if len(a.Spec.Signals) == 0 {
		return slices.Clone(tapSignals)
	}
	signals := []Signal{}
	for _, signal := range tapSignals {
		if slices.Contains(a.Spec.Signals, string(signal)) {
			signals = append(signals, signal)
		}
	}
	return signals
}

// AdvisorEndpoint returns the OTLP gRPC endpoint of a's Service: "<service>.<namespace>.svc:4317".
func AdvisorEndpoint(a v1alpha1.TelemetryAdvisor) string {
	return fmt.Sprintf("%s:%d", naming.TelemetryAdvisorServiceFQDN(a.Name, a.Namespace), AdvisorPort)
}
