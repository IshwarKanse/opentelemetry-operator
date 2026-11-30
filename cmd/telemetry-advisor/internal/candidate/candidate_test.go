// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package candidate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// rules returns the protection rules of a spec.protect, failing the test on an error.
func rules(t *testing.T, spec v1alpha1.AdvisorProtect) protect.Rules {
	t.Helper()
	r, err := protect.FromSpec(spec)
	require.NoError(t, err)
	return r
}

// probeFinding is a log finding of health probe lines, as the analysis makes it.
func probeFinding(hasSeverity bool) analyze.Finding {
	return analyze.Finding{
		Signal:      analyze.SignalLogs,
		Kind:        analyze.KindProbe,
		Fingerprint: "0123456789ab",
		Title:       "Health probe logs in ingress-nginx/controller",
		Match: []v1alpha1.Matcher{
			{ResourceAttribute: "k8s.namespace.name", Exact: new("ingress-nginx")},
			{ResourceAttribute: "k8s.container.name", Exact: new("controller")},
			{LogField: "body", Regex: new(`^GET /healthz 200 \S* kube-probe/1\.31\s*$`)},
		},
		HasSeverity: hasSeverity,
		Records:     600,
	}
}

func TestPolicy_CarriesExclusions(t *testing.T) {
	r := rules(t, v1alpha1.AdvisorProtect{})
	f := probeFinding(true)

	p := Policy(f, "gw", "observability", r)

	assert.Equal(t, "advisor-gw-0123456789ab", p.Name)
	assert.Equal(t, "observability", p.Namespace)
	assert.Equal(t, v1alpha1.GroupVersion.String(), p.APIVersion)
	assert.Equal(t, "TelemetryPolicy", p.Kind)
	require.Len(t, p.Spec.TargetRefs, 1)
	assert.Equal(t, "gw", p.Spec.TargetRefs[0].Name)
	assert.Nil(t, p.Spec.Selector)

	policy := p.Spec.Policy
	assert.Equal(t, p.Name, policy.ID)
	assert.Equal(t, f.Title, policy.Name)
	assert.Nil(t, policy.Trace)
	require.NotNil(t, policy.Log)
	assert.Equal(t, "none", policy.Log.Keep)
	assert.Nil(t, policy.Log.Transform)

	// The finding's matchers, then the exclusions of the protection rules.
	exclusions := r.Exclusions(true)
	require.NotEmpty(t, exclusions)
	require.Len(t, policy.Log.Match, len(f.Match)+len(exclusions))
	assert.Equal(t, f.Match, policy.Log.Match[:len(f.Match)])
	assert.Equal(t, exclusions, policy.Log.Match[len(f.Match):])

	severity := policy.Log.Match[len(f.Match)]
	assert.Equal(t, "severity_text", severity.LogField)
	assert.True(t, severity.Negate)
	assert.True(t, severity.CaseInsensitive)
	require.NotNil(t, severity.Regex)
	assert.Contains(t, *severity.Regex, "error")

	// The default rules protect audit records, on the resource and on the record.
	assert.Equal(t, []v1alpha1.Matcher{
		{ResourceAttribute: "openshift.log.type", Exact: new("audit"), Negate: true},
		{LogAttribute: "openshift.log.type", Exact: new("audit"), Negate: true},
	}, policy.Log.Match[len(policy.Log.Match)-2:])
}

// TestPolicy_NamesThePolicyPerCollector: two collectors in one namespace with the same finding
// get distinct policies, so committing one never replaces the other.
func TestPolicy_NamesThePolicyPerCollector(t *testing.T) {
	r := rules(t, v1alpha1.AdvisorProtect{})
	for _, f := range []analyze.Finding{probeFinding(true), traceProbeFinding()} {
		gw := Policy(f, "gw", "observability", r)
		edge := Policy(f, "edge", "observability", r)

		assert.Equal(t, "advisor-gw-"+f.Fingerprint, gw.Name, f.Signal)
		assert.Equal(t, gw.Name, gw.Spec.Policy.ID, f.Signal)
		assert.Equal(t, "advisor-edge-"+f.Fingerprint, edge.Name, f.Signal)
		assert.Equal(t, edge.Name, edge.Spec.Policy.ID, f.Signal)
	}
}

func TestPolicy_NameStaysAValidObjectName(t *testing.T) {
	r := rules(t, v1alpha1.AdvisorProtect{})
	f := probeFinding(true)
	// "advisor-", "-" and the 12-character fingerprint leave 232 characters for the collector.
	longest := strings.Repeat("a", validation.DNS1123SubdomainMaxLength)
	for name, tc := range map[string]struct {
		collector string
		want      string
	}{
		"fits":                 {collector: "gw.edge-1", want: "advisor-gw.edge-1-0123456789ab"},
		"too long":             {collector: longest, want: "advisor-" + longest[:232] + "-0123456789ab"},
		"dash at the cut":      {collector: strings.Repeat("a", 231) + "-" + strings.Repeat("b", 21), want: "advisor-" + strings.Repeat("a", 231) + "-0123456789ab"},
		"too long with dots":   {collector: strings.Repeat("ab.", 84) + "c", want: "advisor-" + strings.Repeat("ab-", 77) + "a-0123456789ab"},
		"not a name fragment":  {collector: "GW_Main", want: "advisor-gw-main-0123456789ab"},
		"nothing usable":       {collector: "__", want: "advisor-collector-0123456789ab"},
		"leading dot or dash":  {collector: ".gw-", want: "advisor-gw-0123456789ab"},
		"uppercase only fixed": {collector: "Gw", want: "advisor-gw-0123456789ab"},
	} {
		t.Run(name, func(t *testing.T) {
			p := Policy(f, tc.collector, "observability", r)

			assert.Equal(t, tc.want, p.Name)
			assert.Empty(t, validation.IsDNS1123Subdomain(p.Name))
			assert.Equal(t, p.Name, p.Spec.Policy.ID)
			assert.NotEqual(t, "advisor-"+f.Fingerprint, p.Name, "the console's policy for all collectors keeps that name")
			assert.Equal(t, tc.collector, p.Spec.TargetRefs[0].Name, "the target keeps the collector's own name")
		})
	}
}

func TestPolicy_WithoutSeverityExcludesByBody(t *testing.T) {
	r := rules(t, v1alpha1.AdvisorProtect{LogTypes: []string{"audit"}})
	f := probeFinding(false)

	p := Policy(f, "gw", "observability", r)

	exclusions := r.Exclusions(false)
	require.Len(t, p.Spec.Policy.Log.Match, len(f.Match)+len(exclusions))
	assert.Equal(t, exclusions, p.Spec.Policy.Log.Match[len(f.Match):])
	var body, logType bool
	for _, m := range p.Spec.Policy.Log.Match[len(f.Match):] {
		assert.True(t, m.Negate)
		body = body || m.LogField == "body"
		logType = logType || m.ResourceAttribute == protect.LogTypeAttribute
	}
	assert.True(t, body, "a body exclusion")
	assert.True(t, logType, "a log type exclusion")
}

func TestPolicy_DoesNotShareTheFindingsMatchers(t *testing.T) {
	r := rules(t, v1alpha1.AdvisorProtect{})
	f := probeFinding(true)

	p := Policy(f, "gw", "observability", r)
	*p.Spec.Policy.Log.Match[0].Exact = "changed"
	p.Spec.Policy.Log.Match[1].Negate = true

	assert.Equal(t, "ingress-nginx", *f.Match[0].Exact)
	assert.False(t, f.Match[1].Negate)
}

func TestManifest_HasLinkAnnotation(t *testing.T) {
	p := Policy(probeFinding(true), "gw", "observability", rules(t, v1alpha1.AdvisorProtect{}))

	manifest, err := Manifest(p, "advisor-0123456789ab")
	require.NoError(t, err)
	t.Logf("manifest:\n%s", manifest)

	var got v1alpha1.TelemetryPolicy
	require.NoError(t, yaml.UnmarshalStrict([]byte(manifest), &got))
	assert.Equal(t, "advisor-0123456789ab", got.Annotations[v1alpha1.AdvisorAnnotationRecommendation])
	assert.Equal(t, v1alpha1.GroupVersion.String(), got.APIVersion)
	assert.Equal(t, "TelemetryPolicy", got.Kind)
	assert.Equal(t, p.Name, got.Name)
	assert.Equal(t, p.Namespace, got.Namespace)
	assert.Equal(t, p.Spec, got.Spec)
}

func TestManifest_IsClean(t *testing.T) {
	r := rules(t, v1alpha1.AdvisorProtect{})
	for name, p := range map[string]v1alpha1.TelemetryPolicy{
		"hand-built finding": Policy(probeFinding(true), "gw", "observability", r),
		"probe fixture":      Policy(fixtureProbeFinding(t, r), "gw", "observability", r),
	} {
		t.Run(name, func(t *testing.T) {
			manifest, err := Manifest(p, "advisor-0123456789ab")
			require.NoError(t, err)

			var doc map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(manifest), &doc))
			assert.ElementsMatch(t, []string{"apiVersion", "kind", "metadata", "spec"}, keys(doc))
			metadata, ok := doc["metadata"].(map[string]any)
			require.True(t, ok)
			assert.ElementsMatch(t, []string{"name", "namespace", "annotations"}, keys(metadata))
			assertNoEmptyValues(t, "", doc)
			assert.NotContains(t, manifest, "status")
			assert.NotContains(t, manifest, "creationTimestamp")
		})
	}
}

// fixtureProbeFinding returns the first finding of the analysis of the shared probe fixture: its
// health probe lines.
func fixtureProbeFinding(t *testing.T, r protect.Rules) analyze.Finding {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "logs-probe.json"))
	require.NoError(t, err)
	logs, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(data)
	require.NoError(t, err)
	findings := analyze.Logs(logs, r)
	require.NotEmpty(t, findings)
	require.Equal(t, analyze.KindProbe, findings[0].Kind)
	return findings[0]
}

func TestManifest_RoundTripPassesTheCRDRules(t *testing.T) {
	for name, protectSpec := range map[string]v1alpha1.AdvisorProtect{
		"default":   {},
		"log types": {LogTypes: []string{"audit", "infrastructure"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := Policy(probeFinding(true), "gw", "observability", rules(t, protectSpec))

			manifest, err := Manifest(p, "advisor-0123456789ab")
			require.NoError(t, err)

			var got v1alpha1.TelemetryPolicy
			require.NoError(t, yaml.UnmarshalStrict([]byte(manifest), &got))
			assertValidPolicy(t, got)
		})
	}
}

func TestManifest_Errors(t *testing.T) {
	r := rules(t, v1alpha1.AdvisorProtect{})

	_, err := Manifest(Policy(probeFinding(true), "gw", "observability", r), "")
	require.Error(t, err, "an empty recommendation name")

	tooMany := probeFinding(true)
	for len(tooMany.Match) <= maxMatchers {
		tooMany.Match = append(tooMany.Match, v1alpha1.Matcher{LogAttribute: "a", Exists: new(true)})
	}
	_, err = Manifest(Policy(tooMany, "gw", "observability", r), "advisor-0123456789ab")
	require.Error(t, err, "more matchers than the CRD allows")
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// matchKeys are the match keys of a matcher. An empty string under one is a value to compare
// with, such as exact: "" for a record without a severity text, not an empty field.
var matchKeys = map[string]bool{"exact": true, "regex": true, "startsWith": true, "endsWith": true, "contains": true}

// assertNoEmptyValues fails for an empty string other than a match key's value, an empty map or
// list, or a null, anywhere in v.
func assertNoEmptyValues(t *testing.T, path string, v any) {
	t.Helper()
	switch value := v.(type) {
	case nil:
		t.Errorf("%s is null", path)
	case string:
		key := path[strings.LastIndex(path, ".")+1:]
		if !matchKeys[key] {
			assert.NotEmpty(t, value, path)
		}
	case map[string]any:
		assert.NotEmpty(t, value, path)
		for k, item := range value {
			assertNoEmptyValues(t, path+"."+k, item)
		}
	case []any:
		assert.NotEmpty(t, value, path)
		for i, item := range value {
			assertNoEmptyValues(t, fmt.Sprintf("%s[%d]", path, i), item)
		}
	}
}

// keepPattern is the CRD's pattern of spec.policy.log.keep, verbatim.
var keepPattern = regexp.MustCompile(`^(all|none|(100|[1-9]?[0-9])%|[0-9]+/(s|m))$`) //nolint:gocritic // the CRD's pattern, kept verbatim

// assertValidPolicy checks a policy against the structural and CEL rules of the TelemetryPolicy
// CRD: exactly one of targetRefs or selector, exactly one of log or trace, 1 to 32 matchers, each
// with exactly one field key and one match key, and the enums and pattern of the fields it sets.
func assertValidPolicy(t *testing.T, p v1alpha1.TelemetryPolicy) {
	t.Helper()
	assert.NotEmpty(t, p.Name)
	assert.NotEqual(t, len(p.Spec.TargetRefs) > 0, p.Spec.Selector != nil, "exactly one of targetRefs or selector")
	for _, ref := range p.Spec.TargetRefs {
		assert.NotEmpty(t, ref.Name)
	}
	policy := p.Spec.Policy
	assert.NotEmpty(t, policy.ID)
	assert.NotEmpty(t, policy.Name)
	require.NotEqual(t, policy.Log != nil, policy.Trace != nil, "exactly one of log or trace")
	require.NotNil(t, policy.Log)
	assert.Regexp(t, keepPattern, policy.Log.Keep)
	assert.GreaterOrEqual(t, len(policy.Log.Match), 1)
	assert.LessOrEqual(t, len(policy.Log.Match), 32)
	for i, m := range policy.Log.Match {
		fields := count(m.LogField != "", m.LogAttribute != "", m.ResourceAttribute != "", m.ScopeAttribute != "", m.TraceField != "", m.SpanAttribute != "")
		assert.Equal(t, 1, fields, "match[%d] field keys", i)
		keys := count(m.Exact != nil, m.Regex != nil, m.StartsWith != nil, m.EndsWith != nil, m.Contains != nil, m.Exists != nil)
		assert.Equal(t, 1, keys, "match[%d] match keys", i)
		if m.LogField != "" {
			assert.Contains(t, []string{"body", "severity_text"}, m.LogField, "match[%d] logField", i)
		}
		assert.Empty(t, m.TraceField, "match[%d] traceField in a log policy", i)
		assert.Empty(t, m.SpanAttribute, "match[%d] spanAttribute in a log policy", i)
		if m.Regex != nil {
			_, err := regexp.Compile(*m.Regex)
			assert.NoError(t, err, "match[%d] regex", i)
		}
	}
	assert.False(t, strings.ContainsAny(policy.Name, "\n\r"), "a single-line name")
}

func count(values ...bool) int {
	n := 0
	for _, v := range values {
		if v {
			n++
		}
	}
	return n
}
