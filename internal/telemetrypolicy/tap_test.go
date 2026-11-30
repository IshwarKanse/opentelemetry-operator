// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetrypolicy_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

const tapEndpoint = "advisor-telemetry-advisor.observability.svc:4317"

// tapTestConfig returns a collector config whose pipelines each hold a batch processor and
// export to debug.
func tapTestConfig(pipelines ...string) *v1beta1.Config {
	byName := map[string][]string{}
	for _, name := range pipelines {
		byName[name] = []string{"batch"}
	}
	return testConfig([]string{"batch"}, byName)
}

func gatewayCollector(labels map[string]string) v1beta1.OpenTelemetryCollector {
	return v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{
		Name:      "gw",
		Namespace: overlayNamespace,
		Labels:    labels,
	}}
}

func advisor(name string, selector *metav1.LabelSelector) v1alpha1.TelemetryAdvisor {
	return v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: overlayNamespace},
		Spec:       v1alpha1.TelemetryAdvisorSpec{Selector: selector},
	}
}

func TestApplyTap_AddsSidePipelines(t *testing.T) {
	cfg := tapTestConfig("logs", "logs/b", "logs/a", "traces", "metrics")

	telemetrypolicy.ApplyTap(cfg, "gw", 10, tapEndpoint)

	pipelines := cfg.Service.Pipelines
	for _, name := range []string{"logs", "logs/a", "logs/b"} {
		assert.Equal(t, []string{"debug", "forward/telemetryadvisor-logs"}, pipelines[name].Exporters, name)
		assert.Equal(t, []string{"batch"}, pipelines[name].Processors, name)
	}
	assert.Equal(t, []string{"debug", "forward/telemetryadvisor-traces"}, pipelines["traces"].Exporters)
	assert.Equal(t, []string{"debug"}, pipelines["metrics"].Exporters, "metrics are not tapped")

	require.NotNil(t, cfg.Connectors)
	assert.Equal(t, map[string]any{
		"forward/telemetryadvisor-logs":   map[string]any{},
		"forward/telemetryadvisor-traces": map[string]any{},
	}, cfg.Connectors.Object)

	assert.Equal(t, &v1beta1.Pipeline{
		Receivers:  []string{"forward/telemetryadvisor-logs"},
		Processors: []string{"transform/telemetryadvisor", "probabilistic_sampler/telemetryadvisor-logs"},
		Exporters:  []string{"otlp/telemetryadvisor"},
	}, pipelines["logs/telemetryadvisor"])
	assert.Equal(t, &v1beta1.Pipeline{
		Receivers:  []string{"forward/telemetryadvisor-traces"},
		Processors: []string{"probabilistic_sampler/telemetryadvisor-traces"},
		Exporters:  []string{"otlp/telemetryadvisor"},
	}, pipelines["traces/telemetryadvisor"])

	// The tap drops what the advisor cannot take instead of retrying it.
	assert.Equal(t, map[string]any{
		"endpoint":         tapEndpoint,
		"tls":              map[string]any{"insecure": true},
		"headers":          map[string]any{"x-telemetry-collector": "gw"},
		"retry_on_failure": map[string]any{"enabled": false},
	}, cfg.Exporters.Object["otlp/telemetryadvisor"])
	assert.Contains(t, cfg.Exporters.Object, "debug", "user exporters are kept")

	require.NotNil(t, cfg.Processors)
	assert.Equal(t, map[string]any{
		"error_mode": "ignore",
		"log_statements": []any{map[string]any{
			"context":    "log",
			"statements": []any{`set(log.attributes["telemetryadvisor.rand"], UUID())`},
		}},
	}, cfg.Processors.Object["transform/telemetryadvisor"])
	tracesSampler, ok := cfg.Processors.Object["probabilistic_sampler/telemetryadvisor-traces"].(map[string]any)
	require.True(t, ok)
	assert.Len(t, tracesSampler, 1)
	assert.EqualValues(t, 10, tracesSampler["sampling_percentage"])
	assert.Contains(t, cfg.Processors.Object, "batch", "user processors are kept")

	// The config is deep-copied by a JSON round trip and hashed, so the tap must only hold
	// values that survive one unchanged.
	assert.Equal(t, cfg, cfg.DeepCopy())
}

func TestApplyTap_LogsSamplerUsesRecordAttribute(t *testing.T) {
	cfg := tapTestConfig("logs")

	telemetrypolicy.ApplyTap(cfg, "gw", 50, tapEndpoint)

	require.NotNil(t, cfg.Processors)
	sampler, ok := cfg.Processors.Object["probabilistic_sampler/telemetryadvisor-logs"].(map[string]any)
	require.True(t, ok)
	assert.EqualValues(t, 50, sampler["sampling_percentage"])
	assert.Equal(t, "record", sampler["attribute_source"])
	assert.Equal(t, "telemetryadvisor.rand", sampler["from_attribute"])
}

func TestApplyTap_SkipsSignalWithNoPipeline(t *testing.T) {
	cfg := tapTestConfig("logs", "metrics")

	telemetrypolicy.ApplyTap(cfg, "gw", 1, tapEndpoint)

	assert.Contains(t, cfg.Service.Pipelines, "logs/telemetryadvisor")
	assert.NotContains(t, cfg.Service.Pipelines, "traces/telemetryadvisor")
	require.NotNil(t, cfg.Connectors)
	assert.Contains(t, cfg.Connectors.Object, "forward/telemetryadvisor-logs")
	assert.NotContains(t, cfg.Connectors.Object, "forward/telemetryadvisor-traces")
	assert.NotContains(t, cfg.Processors.Object, "probabilistic_sampler/telemetryadvisor-traces")
}

func TestApplyTap_NothingToTap(t *testing.T) {
	for _, tt := range []struct {
		name      string
		pipelines []string
		signals   []telemetrypolicy.Signal
	}{
		{name: "metrics only", pipelines: []string{"metrics"}},
		{name: "no pipelines"},
		{name: "traces selected, logs only", pipelines: []string{"logs"}, signals: []telemetrypolicy.Signal{telemetrypolicy.SignalTraces}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tapTestConfig(tt.pipelines...)
			want := cfg.DeepCopy()

			telemetrypolicy.ApplyTap(cfg, "gw", 1, tapEndpoint, tt.signals...)

			assert.Equal(t, want, cfg, "a config with nothing to tap must not change")
		})
	}
}

func TestApplyTap_OnlySelectedSignals(t *testing.T) {
	logsOnly := advisor("logs-advisor", nil)
	logsOnly.Spec.Signals = []string{"logs"}
	cfg := tapTestConfig("logs", "traces")

	telemetrypolicy.ApplyTap(cfg, "gw", 1, tapEndpoint, telemetrypolicy.AdvisorSignals(logsOnly)...)

	assert.Contains(t, cfg.Service.Pipelines, "logs/telemetryadvisor")
	assert.NotContains(t, cfg.Service.Pipelines, "traces/telemetryadvisor")
	assert.Equal(t, []string{"debug"}, cfg.Service.Pipelines["traces"].Exporters)
	require.NotNil(t, cfg.Connectors)
	assert.NotContains(t, cfg.Connectors.Object, "forward/telemetryadvisor-traces")
	assert.NotContains(t, cfg.Processors.Object, "probabilistic_sampler/telemetryadvisor-traces")

	tracesOnly := advisor("traces-advisor", nil)
	tracesOnly.Spec.Signals = []string{"traces"}
	cfg = tapTestConfig("logs", "traces")

	telemetrypolicy.ApplyTap(cfg, "gw", 1, tapEndpoint, telemetrypolicy.AdvisorSignals(tracesOnly)...)

	assert.Contains(t, cfg.Service.Pipelines, "traces/telemetryadvisor")
	assert.NotContains(t, cfg.Service.Pipelines, "logs/telemetryadvisor")
	require.NotNil(t, cfg.Processors)
	assert.NotContains(t, cfg.Processors.Object, "transform/telemetryadvisor")

	both := advisor("both", nil)
	assert.Equal(t, []telemetrypolicy.Signal{telemetrypolicy.SignalLogs, telemetrypolicy.SignalTraces}, telemetrypolicy.AdvisorSignals(both))
	both.Spec.Signals = []string{"traces", "logs"}
	assert.Equal(t, []telemetrypolicy.Signal{telemetrypolicy.SignalLogs, telemetrypolicy.SignalTraces}, telemetrypolicy.AdvisorSignals(both))
}

func TestApplyTap_Idempotent(t *testing.T) {
	cfg := tapTestConfig("logs", "logs/a", "traces")
	telemetrypolicy.ApplyTap(cfg, "gw", 5, tapEndpoint)
	once := cfg.DeepCopy()

	telemetrypolicy.ApplyTap(cfg, "gw", 5, tapEndpoint)

	assert.Equal(t, once, cfg)

	// The same holds for a config that went through the JSON round trip of a deep copy.
	copied := once.DeepCopy()
	telemetrypolicy.ApplyTap(copied, "gw", 5, tapEndpoint)
	assert.Equal(t, once, copied)
}

func TestApplyTap_SkipsPipelinesThatOnlyFeedConnectors(t *testing.T) {
	// chained returns logs/in -> [routing/x] -> logs/out -> [debug].
	chained := func() *v1beta1.Config {
		cfg := tapTestConfig()
		cfg.Connectors = &v1beta1.AnyConfig{Object: map[string]any{"routing/x": map[string]any{}}}
		cfg.Service.Pipelines["logs/in"] = &v1beta1.Pipeline{
			Receivers: []string{"otlp"}, Processors: []string{"batch"}, Exporters: []string{"routing/x"},
		}
		cfg.Service.Pipelines["logs/out"] = &v1beta1.Pipeline{
			Receivers: []string{"routing/x"}, Processors: []string{"batch"}, Exporters: []string{"debug"},
		}
		return cfg
	}

	t.Run("only the stage that exports is tapped", func(t *testing.T) {
		cfg := chained()

		telemetrypolicy.ApplyTap(cfg, "gw", 1, tapEndpoint)

		assert.Equal(t, []string{"routing/x"}, cfg.Service.Pipelines["logs/in"].Exporters)
		assert.Equal(t, []string{"debug", "forward/telemetryadvisor-logs"}, cfg.Service.Pipelines["logs/out"].Exporters)
		assert.Contains(t, cfg.Service.Pipelines, "logs/telemetryadvisor")
		assert.Contains(t, cfg.Connectors.Object, "routing/x", "user connectors are kept")
	})

	t.Run("a stage that exports and feeds a connector is tapped", func(t *testing.T) {
		cfg := chained()
		cfg.Service.Pipelines["logs/in"].Exporters = []string{"routing/x", "debug"}

		telemetrypolicy.ApplyTap(cfg, "gw", 1, tapEndpoint)

		assert.Equal(t, []string{"routing/x", "debug", "forward/telemetryadvisor-logs"}, cfg.Service.Pipelines["logs/in"].Exporters)
		assert.Equal(t, []string{"debug", "forward/telemetryadvisor-logs"}, cfg.Service.Pipelines["logs/out"].Exporters)
	})

	t.Run("a pipeline that only feeds a connector is not tapped", func(t *testing.T) {
		cfg := chained()
		delete(cfg.Service.Pipelines, "logs/out")
		want := cfg.DeepCopy()

		telemetrypolicy.ApplyTap(cfg, "gw", 1, tapEndpoint)

		assert.Equal(t, want, cfg)
	})

	t.Run("the policy overlay still uses every stage", func(t *testing.T) {
		cfg := chained()

		outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{dropLogsPolicy("drop-debug", "^DEBUG")})

		require.Len(t, outcomes, 1)
		id := "filter/policy-" + telemetrypolicy.ProcessorSuffix("drop-debug")
		assert.Equal(t, []string{id, "batch"}, cfg.Service.Pipelines["logs/in"].Processors)
		assert.Equal(t, []string{id, "batch"}, cfg.Service.Pipelines["logs/out"].Processors)
	})
}

func TestApplyTap_Deterministic(t *testing.T) {
	first := tapTestConfig("logs/c", "logs", "logs/a", "logs/b", "traces/x", "traces")
	telemetrypolicy.ApplyTap(first, "gw", 5, tapEndpoint)
	for range 20 {
		cfg := tapTestConfig("logs/c", "logs", "logs/a", "logs/b", "traces/x", "traces")
		telemetrypolicy.ApplyTap(cfg, "gw", 5, tapEndpoint)
		require.Equal(t, first, cfg)
	}
}

func TestAdvisorFor_Conflict(t *testing.T) {
	col := gatewayCollector(map[string]string{"tier": "gateway"})
	advisors := []v1alpha1.TelemetryAdvisor{
		advisor("second", &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "gateway"}}),
		advisor("first", nil),
	}

	owner, conflict := telemetrypolicy.AdvisorFor(advisors, col)

	assert.Nil(t, owner)
	assert.Contains(t, conflict, "first")
	assert.Contains(t, conflict, "second")
	assert.Equal(t, "first,second", conflict)
}

func TestAdvisorFor_Selection(t *testing.T) {
	col := gatewayCollector(map[string]string{"tier": "gateway"})
	matching := &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "gateway"}}
	notMatching := &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "agent"}}
	invalid := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "tier", Operator: "Bogus", Values: []string{"gateway"}},
	}}
	otherNamespace := advisor("other-namespace", nil)
	otherNamespace.Namespace = "elsewhere"

	for _, tt := range []struct {
		name         string
		advisors     []v1alpha1.TelemetryAdvisor
		wantOwner    string
		wantConflict string
	}{
		{name: "no advisors"},
		{name: "nil selector", advisors: []v1alpha1.TelemetryAdvisor{advisor("a", nil)}, wantOwner: "a"},
		{name: "empty selector", advisors: []v1alpha1.TelemetryAdvisor{advisor("a", &metav1.LabelSelector{})}, wantOwner: "a"},
		{name: "matching selector", advisors: []v1alpha1.TelemetryAdvisor{advisor("a", matching)}, wantOwner: "a"},
		{name: "selector that does not match", advisors: []v1alpha1.TelemetryAdvisor{advisor("a", notMatching)}},
		{name: "invalid selector", advisors: []v1alpha1.TelemetryAdvisor{advisor("a", invalid)}},
		{name: "advisor in another namespace", advisors: []v1alpha1.TelemetryAdvisor{otherNamespace}},
		{
			name:      "one of several selects",
			advisors:  []v1alpha1.TelemetryAdvisor{advisor("a", notMatching), advisor("b", matching), advisor("c", invalid), otherNamespace},
			wantOwner: "b",
		},
		{
			name:         "three select",
			advisors:     []v1alpha1.TelemetryAdvisor{advisor("c", nil), advisor("a", matching), advisor("b", &metav1.LabelSelector{}), advisor("d", notMatching)},
			wantConflict: "a,b,c",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			owner, conflict := telemetrypolicy.AdvisorFor(tt.advisors, col)

			if tt.wantOwner == "" {
				assert.Nil(t, owner)
			} else {
				require.NotNil(t, owner)
				assert.Equal(t, tt.wantOwner, owner.Name)
			}
			assert.Equal(t, tt.wantConflict, conflict)
		})
	}
}

func TestAdvisorEndpoint(t *testing.T) {
	assert.Equal(t, tapEndpoint, telemetrypolicy.AdvisorEndpoint(advisor("advisor", nil)))
}
