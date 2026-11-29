// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetrypolicy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

const overlayNamespace = "observability"

// dropLogsPolicy returns a policy that drops the log records whose body matches regex and
// that names the collector "gw".
func dropLogsPolicy(name, regex string) v1alpha1.TelemetryPolicy {
	return v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: overlayNamespace},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "gw"}},
			Policy: v1alpha1.PolicySpec{
				ID:   name,
				Name: name,
				Log: &v1alpha1.LogTarget{
					Match: []v1alpha1.Matcher{{LogField: "body", Regex: &regex}},
					Keep:  "none",
				},
			},
		},
	}
}

// dropSpansPolicy returns a policy that drops the spans with the given name.
func dropSpansPolicy(name, spanName string) v1alpha1.TelemetryPolicy {
	return v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: overlayNamespace},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "gw"}},
			Policy: v1alpha1.PolicySpec{
				ID:   name,
				Name: name,
				Trace: &v1alpha1.TraceTarget{
					Match: []v1alpha1.Matcher{{TraceField: "name", Exact: &spanName}},
					Keep:  &v1alpha1.TraceKeep{Percentage: 0},
				},
			},
		},
	}
}

func rendered(t *testing.T, p v1alpha1.TelemetryPolicy) telemetrypolicy.Rendered {
	t.Helper()
	r, err := telemetrypolicy.Render(p)
	require.NoError(t, err)
	return r
}

// testConfig returns a collector config with the given pipelines, each holding the given
// processors. processors lists the processors defined under cfg.processors; nil leaves
// cfg.processors unset.
func testConfig(processors []string, pipelines map[string][]string) *v1beta1.Config {
	cfg := &v1beta1.Config{
		Receivers: v1beta1.AnyConfig{Object: map[string]any{"otlp": map[string]any{}}},
		Exporters: v1beta1.AnyConfig{Object: map[string]any{"debug": map[string]any{}}},
		Service:   v1beta1.Service{Pipelines: map[string]*v1beta1.Pipeline{}},
	}
	if processors != nil {
		cfg.Processors = &v1beta1.AnyConfig{Object: map[string]any{}}
		for _, p := range processors {
			cfg.Processors.Object[p] = map[string]any{}
		}
	}
	for name, procs := range pipelines {
		cfg.Service.Pipelines[name] = &v1beta1.Pipeline{
			Receivers:  []string{"otlp"},
			Processors: procs,
			Exporters:  []string{"debug"},
		}
	}
	return cfg
}

func policyNames(policies []v1alpha1.TelemetryPolicy) []string {
	names := make([]string, 0, len(policies))
	for _, p := range policies {
		names = append(names, p.Name)
	}
	return names
}

func TestSelect_ByNameAndBySelector(t *testing.T) {
	collector := func(name, tier string) v1beta1.OpenTelemetryCollector {
		return v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: overlayNamespace,
			Labels:    map[string]string{"tier": tier},
		}}
	}
	gw := collector("gw", "gateway")
	agent := collector("agent", "agent")

	withSelector := func(name string, selector *metav1.LabelSelector) v1alpha1.TelemetryPolicy {
		p := dropLogsPolicy(name, "^DEBUG")
		p.Spec.TargetRefs = nil
		p.Spec.Selector = selector
		return p
	}
	disabled := func(p v1alpha1.TelemetryPolicy) v1alpha1.TelemetryPolicy {
		p.Spec.Policy.Enabled = new(false)
		return p
	}
	explicitlyEnabled := dropLogsPolicy("h-enabled", "^DEBUG")
	explicitlyEnabled.Spec.Policy.Enabled = new(true)
	otherNamespace := dropLogsPolicy("f-other-namespace", "^DEBUG")
	otherNamespace.Namespace = "elsewhere"

	policies := []v1alpha1.TelemetryPolicy{
		withSelector("e-by-selector", &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "gateway"}}),
		dropLogsPolicy("d-by-name", "^DEBUG"),
		disabled(dropLogsPolicy("c-disabled", "^DEBUG")),
		withSelector("b-empty-selector", &metav1.LabelSelector{}),
		withSelector("a-bad-selector", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "tier", Operator: "Bogus", Values: []string{"gateway"}},
		}}),
		otherNamespace,
		disabled(withSelector("g-disabled-empty-selector", &metav1.LabelSelector{})),
		explicitlyEnabled,
	}
	inputOrder := policyNames(policies)

	assert.Equal(t, []string{"b-empty-selector", "d-by-name", "e-by-selector", "h-enabled"}, policyNames(telemetrypolicy.Select(policies, gw)))
	assert.Equal(t, []string{"b-empty-selector"}, policyNames(telemetrypolicy.Select(policies, agent)))
	assert.Equal(t, inputOrder, policyNames(policies), "Select must not reorder its input")
	assert.Empty(t, telemetrypolicy.Select(nil, gw))
}

func TestApply_InsertsBeforeBatch(t *testing.T) {
	policy := dropLogsPolicy("drop-debug", "^DEBUG")
	r := rendered(t, policy)
	id := "filter/policy-" + telemetrypolicy.ProcessorSuffix("drop-debug")
	require.Equal(t, id, r.ProcessorID)

	for _, tt := range []struct {
		name       string
		processors []string
		want       []string
	}{
		{name: "batch", processors: []string{"memory_limiter", "batch"}, want: []string{"memory_limiter", id, "batch"}},
		{name: "named batch", processors: []string{"memory_limiter", "batch/large"}, want: []string{"memory_limiter", id, "batch/large"}},
		{name: "first of several batches", processors: []string{"batch/a", "k8sattributes", "batch"}, want: []string{id, "batch/a", "k8sattributes", "batch"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(tt.processors, map[string][]string{"logs": tt.processors})

			outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{policy})

			require.Len(t, outcomes, 1)
			assert.Equal(t, "drop-debug", outcomes[0].Policy)
			assert.True(t, outcomes[0].Applied)
			assert.Empty(t, outcomes[0].Reason)
			assert.Equal(t, tt.want, cfg.Service.Pipelines["logs"].Processors)
			assert.Equal(t, r.Config, cfg.Processors.Object[id])
		})
	}
}

func TestApply_AppendsWhenNoBatch(t *testing.T) {
	policy := dropLogsPolicy("drop-debug", "^DEBUG")
	r := rendered(t, policy)
	id := r.ProcessorID

	for _, tt := range []struct {
		name       string
		processors []string
		want       []string
	}{
		{name: "k8sattributes", processors: []string{"k8sattributes"}, want: []string{"k8sattributes", id}},
		{name: "no processors", processors: nil, want: []string{id}},
		{name: "a name that only starts with batch", processors: []string{"batchy", "batchy/x"}, want: []string{"batchy", "batchy/x", id}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// cfg.processors is unset when the pipeline uses none, so Apply must create it.
			cfg := testConfig(tt.processors, map[string][]string{"logs": tt.processors})

			outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{policy})

			require.Len(t, outcomes, 1)
			assert.True(t, outcomes[0].Applied)
			assert.Equal(t, tt.want, cfg.Service.Pipelines["logs"].Processors)
			require.NotNil(t, cfg.Processors)
			assert.Equal(t, r.Config, cfg.Processors.Object[id])
		})
	}
}

func TestApply_NoMatchingPipeline(t *testing.T) {
	for _, tt := range []struct {
		name       string
		processors []string
	}{
		{name: "processors unset", processors: nil},
		{name: "processors set", processors: []string{"batch"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newConfig := func() *v1beta1.Config {
				return testConfig(tt.processors, map[string][]string{"logs": tt.processors})
			}
			cfg := newConfig()

			outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{dropSpansPolicy("drop-health", "health")})

			require.Len(t, outcomes, 1)
			assert.Equal(t, "drop-health", outcomes[0].Policy)
			assert.False(t, outcomes[0].Applied)
			assert.Equal(t, "NoMatchingPipeline", outcomes[0].Reason)
			assert.NotEmpty(t, outcomes[0].Message)
			assert.Equal(t, newConfig(), cfg)
		})
	}
}

func TestApply_SkipsBadPolicyAndKeepsGoodOne(t *testing.T) {
	bad := dropLogsPolicy("a-bad", "(")
	good := dropLogsPolicy("b-good", "^DEBUG")
	unsupported := dropLogsPolicy("c-unsupported", "^DEBUG")
	unsupported.Spec.Policy.Log.Keep = "10%"
	goodID := rendered(t, good).ProcessorID
	cfg := testConfig([]string{"batch"}, map[string][]string{"logs": {"batch"}})

	outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{bad, good, unsupported})

	require.Len(t, outcomes, 3)
	assert.Equal(t, "a-bad", outcomes[0].Policy)
	assert.False(t, outcomes[0].Applied)
	assert.Equal(t, "Invalid", outcomes[0].Reason)
	assert.NotEmpty(t, outcomes[0].Message)
	assert.Equal(t, telemetrypolicy.Outcome{Policy: "b-good", Applied: true, Message: outcomes[1].Message}, outcomes[1])
	assert.Equal(t, "c-unsupported", outcomes[2].Policy)
	assert.False(t, outcomes[2].Applied)
	assert.Equal(t, "Unsupported", outcomes[2].Reason)
	assert.NotEmpty(t, outcomes[2].Message)

	assert.Equal(t, []string{goodID, "batch"}, cfg.Service.Pipelines["logs"].Processors)
	assert.Len(t, cfg.Processors.Object, 2)
	assert.Contains(t, cfg.Processors.Object, goodID)
	assert.Contains(t, cfg.Processors.Object, "batch")
}

func TestApply_IgnoresAdvisorTapPipeline(t *testing.T) {
	policy := dropLogsPolicy("drop-debug", "^DEBUG")
	id := rendered(t, policy).ProcessorID
	cfg := testConfig([]string{"batch"}, map[string][]string{
		"logs":                  {"batch"},
		"logs/telemetryadvisor": {"batch"},
	})

	outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{policy})

	require.Len(t, outcomes, 1)
	assert.True(t, outcomes[0].Applied)
	assert.Equal(t, []string{id, "batch"}, cfg.Service.Pipelines["logs"].Processors)
	assert.Equal(t, []string{"batch"}, cfg.Service.Pipelines["logs/telemetryadvisor"].Processors)
}

func TestApply_PlacesProcessorInPipelinesOfItsSignal(t *testing.T) {
	logPolicy := dropLogsPolicy("drop-debug", "^DEBUG")
	tracePolicy := dropSpansPolicy("drop-health", "health")
	logID := rendered(t, logPolicy).ProcessorID
	traceID := rendered(t, tracePolicy).ProcessorID
	cfg := testConfig(nil, map[string][]string{
		"logs":                    nil,
		"logs/extra":              nil,
		"logsx":                   nil,
		"metrics":                 nil,
		"traces":                  nil,
		"traces/extra":            nil,
		"tracesx":                 nil,
		"traces/telemetryadvisor": nil,
	})
	// A null pipeline must not crash the overlay.
	cfg.Service.Pipelines["logs/null"] = nil

	outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{tracePolicy, logPolicy})

	require.Len(t, outcomes, 2)
	assert.True(t, outcomes[0].Applied)
	assert.True(t, outcomes[1].Applied)
	pipelines := cfg.Service.Pipelines
	assert.Equal(t, []string{logID}, pipelines["logs"].Processors)
	assert.Equal(t, []string{logID}, pipelines["logs/extra"].Processors)
	assert.Empty(t, pipelines["logsx"].Processors)
	assert.Empty(t, pipelines["metrics"].Processors)
	assert.Equal(t, []string{traceID}, pipelines["traces"].Processors)
	assert.Equal(t, []string{traceID}, pipelines["traces/extra"].Processors)
	assert.Empty(t, pipelines["tracesx"].Processors)
	assert.Empty(t, pipelines["traces/telemetryadvisor"].Processors)
	assert.Nil(t, pipelines["logs/null"])
	assert.Len(t, cfg.Processors.Object, 2)
}

func TestApply_InNameOrder(t *testing.T) {
	first := dropLogsPolicy("a-first", "^DEBUG")
	second := dropLogsPolicy("b-second", "^TRACE")
	cfg := testConfig([]string{"batch"}, map[string][]string{"logs": {"batch"}})

	outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{second, first})

	require.Len(t, outcomes, 2)
	assert.Equal(t, "a-first", outcomes[0].Policy)
	assert.Equal(t, "b-second", outcomes[1].Policy)
	assert.Equal(t, []string{rendered(t, first).ProcessorID, rendered(t, second).ProcessorID, "batch"}, cfg.Service.Pipelines["logs"].Processors)
}

func TestApply_DoesNotAddProcessorTwice(t *testing.T) {
	policy := dropLogsPolicy("drop-debug", "^DEBUG")
	id := rendered(t, policy).ProcessorID
	cfg := testConfig([]string{"batch"}, map[string][]string{"logs": {"batch"}})

	telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{policy})
	outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{policy})

	require.Len(t, outcomes, 1)
	assert.True(t, outcomes[0].Applied)
	assert.Equal(t, []string{id, "batch"}, cfg.Service.Pipelines["logs"].Processors)
}

func TestApply_EscapesDollarsForConfmap(t *testing.T) {
	for _, tt := range []struct {
		name      string
		regex     string
		rendered  string // a fragment of the rendered config
		inserted  string // the same fragment in the collector config
		forbidden string // a fragment the rendered config must not hold
	}{
		{name: "end anchor", regex: "foo$", rendered: `foo$\"`, inserted: `foo$$\"`, forbidden: `foo$$`},
		{name: "expansion syntax", regex: "${x}", rendered: `${x}`, inserted: `$${x}`, forbidden: `$${x}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policy := dropLogsPolicy("dollar", tt.regex)
			cfg := testConfig([]string{"batch"}, map[string][]string{"logs": {"batch"}})

			outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{policy})
			require.Len(t, outcomes, 1)
			require.True(t, outcomes[0].Applied, outcomes[0].Message)

			r := rendered(t, policy)
			renderedJSON, err := json.Marshal(r.Config)
			require.NoError(t, err)
			insertedJSON, err := json.Marshal(cfg.Processors.Object[r.ProcessorID])
			require.NoError(t, err)

			assert.Contains(t, string(renderedJSON), tt.rendered)
			assert.NotContains(t, string(renderedJSON), tt.forbidden)
			assert.Contains(t, string(insertedJSON), tt.inserted)
			assert.Equal(t, strings.ReplaceAll(string(renderedJSON), "$", "$$"), string(insertedJSON))
		})
	}
}

func TestEscapeDollars_MatchesApply(t *testing.T) {
	policy := dropLogsPolicy("dollar", "^GET ${x} /healthz$")
	cfg := testConfig([]string{"batch"}, map[string][]string{"logs": {"batch"}})

	outcomes := telemetrypolicy.Apply(cfg, []v1alpha1.TelemetryPolicy{policy})
	require.Len(t, outcomes, 1)
	require.True(t, outcomes[0].Applied, outcomes[0].Message)

	r := rendered(t, policy)
	assert.Equal(t, cfg.Processors.Object[r.ProcessorID], telemetrypolicy.EscapeDollars(r.Config))
}
