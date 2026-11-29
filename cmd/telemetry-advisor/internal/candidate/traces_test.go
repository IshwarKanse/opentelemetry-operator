// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package candidate

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
)

// traceProbeFinding is a trace finding of health probe spans, as the analysis makes it.
func traceProbeFinding() analyze.Finding {
	return analyze.Finding{
		Signal:      analyze.SignalTraces,
		Kind:        analyze.KindProbe,
		Fingerprint: "abcdef012345",
		Title:       "Health probe spans of checkout: /healthz",
		Match: []v1alpha1.Matcher{
			{ResourceAttribute: "service.name", Exact: new("checkout")},
			{SpanAttribute: "http.route", Exact: new("/healthz")},
		},
		Records: 300,
	}
}

func TestPolicy_Trace(t *testing.T) {
	// A trace policy carries no log exclusions, only one per protected namespace.
	r := rules(t, v1alpha1.AdvisorProtect{LogTypes: []string{"audit"}, Namespaces: []string{"payments", "openshift-etcd"}})
	f := traceProbeFinding()

	p := Policy(f, "gw", "observability", r)

	assert.Equal(t, "advisor-abcdef012345", p.Name)
	assert.Equal(t, "observability", p.Namespace)
	assert.Equal(t, v1alpha1.GroupVersion.String(), p.APIVersion)
	assert.Equal(t, "TelemetryPolicy", p.Kind)
	require.Len(t, p.Spec.TargetRefs, 1)
	assert.Equal(t, "gw", p.Spec.TargetRefs[0].Name)

	policy := p.Spec.Policy
	assert.Equal(t, p.Name, policy.ID)
	assert.Equal(t, f.Title, policy.Name)
	assert.Nil(t, policy.Log)
	require.NotNil(t, policy.Trace)
	assert.Equal(t, []v1alpha1.Matcher{
		{ResourceAttribute: "service.name", Exact: new("checkout")},
		{SpanAttribute: "http.route", Exact: new("/healthz")},
		{ResourceAttribute: "k8s.namespace.name", Exact: new("payments"), Negate: true},
		{ResourceAttribute: "k8s.namespace.name", Exact: new("openshift-etcd"), Negate: true},
	}, policy.Trace.Match)
	require.NotNil(t, policy.Trace.Keep)
	assert.Equal(t, int32(0), policy.Trace.Keep.Percentage)
}

func TestPolicy_TraceDoesNotShareTheFindingsMatchers(t *testing.T) {
	f := traceProbeFinding()

	p := Policy(f, "gw", "observability", rules(t, v1alpha1.AdvisorProtect{}))
	*p.Spec.Policy.Trace.Match[0].Exact = "changed"
	p.Spec.Policy.Trace.Match[1].Negate = true

	assert.Equal(t, "checkout", *f.Match[0].Exact)
	assert.False(t, f.Match[1].Negate)
}

func TestPolicy_TraceWithoutProtectedNamespaces(t *testing.T) {
	f := traceProbeFinding()

	p := Policy(f, "gw", "observability", rules(t, v1alpha1.AdvisorProtect{}))

	assert.Equal(t, f.Match, p.Spec.Policy.Trace.Match)
}

func TestManifest_Trace(t *testing.T) {
	v := newCRDValidator(t)
	p := Policy(traceProbeFinding(), "gw", "observability", rules(t, v1alpha1.AdvisorProtect{Namespaces: []string{"payments"}}))

	manifest, err := Manifest(p, "advisor-abcdef012345")
	require.NoError(t, err)
	t.Logf("manifest:\n%s", manifest)

	assert.Contains(t, manifest, "percentage: 0")
	assert.Contains(t, manifest, "negate: true")
	assert.NotContains(t, manifest, "log:")
	assert.Empty(t, v.validate(t, manifest), manifest)

	var got v1alpha1.TelemetryPolicy
	require.NoError(t, yaml.UnmarshalStrict([]byte(manifest), &got))
	assert.Equal(t, p.Spec, got.Spec)
	assert.Equal(t, "advisor-abcdef012345", got.Annotations[v1alpha1.AdvisorAnnotationRecommendation])

	var doc map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(manifest), &doc))
	assertNoEmptyValues(t, "", doc)
}

// TestManifest_TraceFindingPassesTheCRDValidation validates the manifest of a trace finding as the
// analysis makes it.
func TestManifest_TraceFindingPassesTheCRDValidation(t *testing.T) {
	v := newCRDValidator(t)
	r := rules(t, v1alpha1.AdvisorProtect{})
	traces := ptrace.NewTraces()
	spans := traces.ResourceSpans().AppendEmpty()
	spans.Resource().Attributes().PutStr("service.name", "checkout")
	for i := range 10 {
		span := spans.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		span.SetTraceID([16]byte{1, byte(i)})
		span.SetSpanID([8]byte{1, byte(i)})
		span.SetName("GET /metrics")
		span.Attributes().PutStr("http.route", "/metrics")
		span.Attributes().PutStr("user_agent.original", "Prometheus/2.53.0")
	}
	findings := analyze.Traces(traces, r)
	require.Len(t, findings, 1)
	require.Equal(t, analyze.KindScrape, findings[0].Kind)

	manifest, err := Manifest(Policy(findings[0], "gw", "observability", r), "advisor-"+findings[0].Fingerprint)
	require.NoError(t, err)

	assert.Empty(t, v.validate(t, manifest), manifest)
}
