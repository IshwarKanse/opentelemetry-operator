// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetrypolicy

import (
	"encoding/json"
	"errors"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

const testPolicyName = "drop-probes"

func testPolicy(spec v1alpha1.PolicySpec) v1alpha1.TelemetryPolicy {
	spec.ID = "drop-probes"
	spec.Name = "Drop probe logs"
	return v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: testPolicyName, Namespace: "observability"},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "gateway"}},
			Policy:     spec,
		},
	}
}

func logDrop(match ...v1alpha1.Matcher) v1alpha1.PolicySpec {
	return v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{Match: match, Keep: "none"}}
}

func traceDrop(match ...v1alpha1.Matcher) v1alpha1.PolicySpec {
	return v1alpha1.PolicySpec{Trace: &v1alpha1.TraceTarget{Match: match, Keep: &v1alpha1.TraceKeep{Percentage: 0}}}
}

func logFilter(condition string) Rendered {
	return Rendered{
		ProcessorID: "filter/policy-" + ProcessorSuffix(testPolicyName),
		Signal:      SignalLogs,
		Config:      map[string]any{"error_mode": "ignore", "log_conditions": []any{condition}},
	}
}

func traceFilter(condition string) Rendered {
	return Rendered{
		ProcessorID: "filter/policy-" + ProcessorSuffix(testPolicyName),
		Signal:      SignalTraces,
		Config:      map[string]any{"error_mode": "ignore", "trace_conditions": []any{condition}},
	}
}

func logTransform(condition string, statements ...any) Rendered {
	return Rendered{
		ProcessorID: "transform/policy-" + ProcessorSuffix(testPolicyName),
		Signal:      SignalLogs,
		Config: map[string]any{
			"error_mode": "ignore",
			"log_statements": []any{map[string]any{
				"context":    "log",
				"conditions": []any{condition},
				"statements": statements,
			}},
		},
	}
}

var (
	ingressNamespace = v1alpha1.Matcher{ResourceAttribute: "k8s.namespace.name", Exact: new("ingress-nginx")}
	probeBody        = v1alpha1.Matcher{LogField: "body", Regex: new("GET /(healthz|readyz) 200")}
	notWarnOrWorse   = v1alpha1.Matcher{
		LogField:        "severity_text",
		Regex:           new("^(warn|error|fatal)"),
		CaseInsensitive: true,
		Negate:          true,
	}
)

const ingressProbeCondition = `resource.attributes["k8s.namespace.name"] == "ingress-nginx" and IsMatch(log.body, "GET /(healthz|readyz) 200")`

func TestRender(t *testing.T) {
	tests := []struct {
		name    string
		spec    v1alpha1.PolicySpec
		want    Rendered
		wantErr error
	}{
		{
			name: "log drop on a resource attribute and the body",
			spec: logDrop(ingressNamespace, probeBody),
			want: logFilter(ingressProbeCondition),
		},
		{
			name: "log drop with a negated case-insensitive severity matcher",
			spec: logDrop(ingressNamespace, probeBody, notWarnOrWorse),
			want: logFilter(ingressProbeCondition + ` and not (IsMatch(log.severity_text, "(?i)^(warn|error|fatal)"))`),
		},
		{
			name: "contains escapes the value for regex and for OTTL",
			spec: logDrop(v1alpha1.Matcher{LogField: "body", Contains: new(`a"b\c`)}),
			want: logFilter(`IsMatch(log.body, "a\"b\\\\c")`),
		},
		{
			name: "trace drop on a span attribute",
			spec: traceDrop(v1alpha1.Matcher{SpanAttribute: "http.route", Exact: new("/healthz")}),
			want: traceFilter(`span.attributes["http.route"] == "/healthz"`),
		},
		{
			name: "log transform removes a log attribute",
			spec: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
				Match:     []v1alpha1.Matcher{ingressNamespace},
				Transform: &v1alpha1.LogTransform{Remove: []v1alpha1.FieldRef{{LogAttribute: "kubernetes.annotations"}}},
			}},
			want: logTransform(
				`resource.attributes["k8s.namespace.name"] == "ingress-nginx"`,
				`delete_key(log.attributes, "kubernetes.annotations")`,
			),
		},
		{
			name:    "regex that does not compile",
			spec:    logDrop(v1alpha1.Matcher{LogField: "body", Regex: new("(")}),
			wantErr: ErrInvalid,
		},
		{
			name: "log keep percentage",
			spec: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
				Match: []v1alpha1.Matcher{ingressNamespace},
				Keep:  "10%",
			}},
			wantErr: ErrUnsupported,
		},
		{
			name: "trace keep percentage",
			spec: v1alpha1.PolicySpec{Trace: &v1alpha1.TraceTarget{
				Match: []v1alpha1.Matcher{{SpanAttribute: "http.route", Exact: new("/healthz")}},
				Keep:  &v1alpha1.TraceKeep{Percentage: 10},
			}},
			wantErr: ErrUnsupported,
		},
		{
			name: "log transform with keep all removes a resource attribute",
			spec: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
				Match: []v1alpha1.Matcher{ingressNamespace},
				Keep:  "all",
				Transform: &v1alpha1.LogTransform{Remove: []v1alpha1.FieldRef{
					{LogAttribute: "kubernetes.annotations"},
					{ResourceAttribute: "k8s.pod.uid"},
				}},
			}},
			want: logTransform(
				`resource.attributes["k8s.namespace.name"] == "ingress-nginx"`,
				`delete_key(log.attributes, "kubernetes.annotations")`,
				`delete_key(resource.attributes, "k8s.pod.uid")`,
			),
		},
		{
			name: "log transform conditioned on a scope attribute",
			spec: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
				Match:     []v1alpha1.Matcher{{ScopeAttribute: "otel.library", Exact: new("logback")}},
				Transform: &v1alpha1.LogTransform{Remove: []v1alpha1.FieldRef{{LogAttribute: "kubernetes.annotations"}}},
			}},
			want: logTransform(
				`scope.attributes["otel.library"] == "logback"`,
				`delete_key(log.attributes, "kubernetes.annotations")`,
			),
		},
		{
			name: "log keep none with a transform renders the filter only",
			spec: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
				Match:     []v1alpha1.Matcher{ingressNamespace},
				Keep:      "none",
				Transform: &v1alpha1.LogTransform{Remove: []v1alpha1.FieldRef{{LogAttribute: "kubernetes.annotations"}}},
			}},
			want: logFilter(`resource.attributes["k8s.namespace.name"] == "ingress-nginx"`),
		},
		{
			name: "a disabled policy renders like an enabled one",
			spec: v1alpha1.PolicySpec{
				Enabled: new(false),
				Log:     &v1alpha1.LogTarget{Match: []v1alpha1.Matcher{ingressNamespace}, Keep: "none"},
			},
			want: logFilter(`resource.attributes["k8s.namespace.name"] == "ingress-nginx"`),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(testPolicy(tt.spec))
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Equal(t, Rendered{}, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRender_Conditions(t *testing.T) {
	tests := []struct {
		name   string
		spec   v1alpha1.PolicySpec
		want   string
		signal Signal
	}{
		{
			name: "exact",
			spec: logDrop(v1alpha1.Matcher{LogAttribute: "level", Exact: new("debug")}),
			want: `log.attributes["level"] == "debug"`,
		},
		{
			name: "exact, case-insensitive",
			spec: logDrop(v1alpha1.Matcher{LogAttribute: "level", Exact: new("de.bug"), CaseInsensitive: true}),
			want: `IsMatch(log.attributes["level"], "(?i)^de\\.bug$")`,
		},
		{
			name: "regex, case-insensitive",
			spec: logDrop(v1alpha1.Matcher{LogField: "body", Regex: new(`\d+ ok`), CaseInsensitive: true}),
			want: `IsMatch(log.body, "(?i)\\d+ ok")`,
		},
		{
			name: "startsWith",
			spec: logDrop(v1alpha1.Matcher{LogField: "body", StartsWith: new("GET /a.b")}),
			want: `IsMatch(log.body, "^GET /a\\.b")`,
		},
		{
			name: "startsWith, case-insensitive",
			spec: logDrop(v1alpha1.Matcher{LogField: "body", StartsWith: new("get"), CaseInsensitive: true}),
			want: `IsMatch(log.body, "(?i)^get")`,
		},
		{
			name: "endsWith",
			spec: logDrop(v1alpha1.Matcher{LogField: "body", EndsWith: new("(200)")}),
			want: `IsMatch(log.body, "\\(200\\)$")`,
		},
		{
			name: "contains, case-insensitive",
			spec: logDrop(v1alpha1.Matcher{LogField: "body", Contains: new("probe"), CaseInsensitive: true}),
			want: `IsMatch(log.body, "(?i)probe")`,
		},
		{
			name: "exists",
			spec: logDrop(v1alpha1.Matcher{ScopeAttribute: "library.kind", Exists: new(true)}),
			want: `scope.attributes["library.kind"] != nil`,
		},
		{
			name: "exists on the body",
			spec: logDrop(v1alpha1.Matcher{LogField: "body", Exists: new(true)}),
			want: `log.body != nil`,
		},
		{
			name: "negated exists",
			spec: logDrop(v1alpha1.Matcher{LogAttribute: "trace_id", Exists: new(true), Negate: true}),
			want: `not (log.attributes["trace_id"] != nil)`,
		},
		{
			name: "negated exact",
			spec: logDrop(v1alpha1.Matcher{LogField: "severity_text", Exact: new("ERROR"), Negate: true}),
			want: `not (log.severity_text == "ERROR")`,
		},
		{
			name: "attribute names are OTTL-escaped",
			spec: logDrop(v1alpha1.Matcher{LogAttribute: `we"ird\key`, Exact: new("x")}),
			want: `log.attributes["we\"ird\\key"] == "x"`,
		},
		{
			name:   "span name",
			spec:   traceDrop(v1alpha1.Matcher{TraceField: "name", StartsWith: new("GET /healthz")}),
			want:   `IsMatch(span.name, "^GET /healthz")`,
			signal: SignalTraces,
		},
		{
			name: "resource and scope attributes on a trace target",
			spec: traceDrop(
				v1alpha1.Matcher{ResourceAttribute: "service.name", Exact: new("checkout")},
				v1alpha1.Matcher{ScopeAttribute: "otel.library", Exists: new(true)},
			),
			want:   `resource.attributes["service.name"] == "checkout" and scope.attributes["otel.library"] != nil`,
			signal: SignalTraces,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(testPolicy(tt.spec))
			require.NoError(t, err)
			if tt.signal == SignalTraces {
				assert.Equal(t, traceFilter(tt.want), got)
				return
			}
			assert.Equal(t, logFilter(tt.want), got)
		})
	}
}

func TestRender_Rejects(t *testing.T) {
	validLog := &v1alpha1.LogTarget{Match: []v1alpha1.Matcher{ingressNamespace}, Keep: "none"}
	validTrace := &v1alpha1.TraceTarget{
		Match: []v1alpha1.Matcher{{SpanAttribute: "http.route", Exact: new("/healthz")}},
		Keep:  &v1alpha1.TraceKeep{Percentage: 0},
	}
	keepAll := func(remove ...v1alpha1.FieldRef) v1alpha1.PolicySpec {
		return v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
			Match:     []v1alpha1.Matcher{ingressNamespace},
			Transform: &v1alpha1.LogTransform{Remove: remove},
		}}
	}
	keepNone := func(remove ...v1alpha1.FieldRef) v1alpha1.PolicySpec {
		spec := keepAll(remove...)
		spec.Log.Keep = "none"
		return spec
	}
	tests := []struct {
		name    string
		spec    v1alpha1.PolicySpec
		wantErr error
	}{
		{name: "both log and trace", spec: v1alpha1.PolicySpec{Log: validLog, Trace: validTrace}, wantErr: ErrInvalid},
		{name: "neither log nor trace", spec: v1alpha1.PolicySpec{}, wantErr: ErrInvalid},
		{name: "empty log match", spec: logDrop(), wantErr: ErrInvalid},
		{name: "empty trace match", spec: traceDrop(), wantErr: ErrInvalid},
		{
			name:    "matcher without a field key",
			spec:    logDrop(v1alpha1.Matcher{Exact: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "matcher with an empty attribute name",
			spec:    traceDrop(v1alpha1.Matcher{SpanAttribute: "", Exact: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "matcher with two field keys",
			spec:    logDrop(v1alpha1.Matcher{LogAttribute: "a", ResourceAttribute: "b", Exact: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "matcher without a match key",
			spec:    logDrop(v1alpha1.Matcher{LogAttribute: "a"}),
			wantErr: ErrInvalid,
		},
		{
			name:    "matcher with two match keys",
			spec:    logDrop(v1alpha1.Matcher{LogAttribute: "a", Exact: new("x"), Regex: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "logField on a trace target",
			spec:    traceDrop(v1alpha1.Matcher{LogField: "body", Exact: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "logAttribute on a trace target",
			spec:    traceDrop(v1alpha1.Matcher{LogAttribute: "a", Exact: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "traceField on a log target",
			spec:    logDrop(v1alpha1.Matcher{TraceField: "name", Exact: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "spanAttribute on a log target",
			spec:    logDrop(v1alpha1.Matcher{SpanAttribute: "a", Exact: new("x")}),
			wantErr: ErrInvalid,
		},
		{
			name:    "case-insensitive regex that does not compile",
			spec:    logDrop(v1alpha1.Matcher{LogField: "body", Regex: new("a[b"), CaseInsensitive: true}),
			wantErr: ErrInvalid,
		},
		{
			name:    "remove with both attribute keys",
			spec:    keepAll(v1alpha1.FieldRef{LogAttribute: "a", ResourceAttribute: "b"}),
			wantErr: ErrInvalid,
		},
		{
			name:    "remove with neither attribute key",
			spec:    keepAll(v1alpha1.FieldRef{}),
			wantErr: ErrInvalid,
		},
		{
			name:    "remove with both attribute keys under keep none",
			spec:    keepNone(v1alpha1.FieldRef{LogAttribute: "a", ResourceAttribute: "b"}),
			wantErr: ErrInvalid,
		},
		{
			name:    "remove with neither attribute key under keep none",
			spec:    keepNone(v1alpha1.FieldRef{}),
			wantErr: ErrInvalid,
		},
		{
			name:    "unknown logField",
			spec:    logDrop(v1alpha1.Matcher{LogField: "trace_id", Exact: new("x")}),
			wantErr: ErrUnsupported,
		},
		{
			name:    "unknown traceField",
			spec:    traceDrop(v1alpha1.Matcher{TraceField: "kind", Exact: new("x")}),
			wantErr: ErrUnsupported,
		},
		{
			name:    "exists false",
			spec:    logDrop(v1alpha1.Matcher{LogAttribute: "a", Exists: new(false)}),
			wantErr: ErrUnsupported,
		},
		{
			name:    "exists on severity_text, which is always set",
			spec:    logDrop(v1alpha1.Matcher{LogField: "severity_text", Exists: new(true)}),
			wantErr: ErrUnsupported,
		},
		{
			name:    "exists on the span name, which is always set",
			spec:    traceDrop(v1alpha1.Matcher{TraceField: "name", Exists: new(true)}),
			wantErr: ErrUnsupported,
		},
		{
			name: "log keep rate",
			spec: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
				Match: []v1alpha1.Matcher{ingressNamespace},
				Keep:  "100/s",
			}},
			wantErr: ErrUnsupported,
		},
		{
			name: "log keep all without a transform",
			spec: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{
				Match: []v1alpha1.Matcher{ingressNamespace},
				Keep:  "all",
			}},
			wantErr: ErrUnsupported,
		},
		{name: "log transform that removes nothing", spec: keepAll(), wantErr: ErrUnsupported},
		{
			name: "trace without keep",
			spec: v1alpha1.PolicySpec{Trace: &v1alpha1.TraceTarget{
				Match: []v1alpha1.Matcher{{SpanAttribute: "http.route", Exact: new("/healthz")}},
			}},
			wantErr: ErrUnsupported,
		},
		{
			name: "trace keep everything",
			spec: v1alpha1.PolicySpec{Trace: &v1alpha1.TraceTarget{
				Match: []v1alpha1.Matcher{{SpanAttribute: "http.route", Exact: new("/healthz")}},
				Keep:  &v1alpha1.TraceKeep{Percentage: 100},
			}},
			wantErr: ErrUnsupported,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(testPolicy(tt.spec))
			require.ErrorIs(t, err, tt.wantErr)
			other := ErrUnsupported
			if errors.Is(tt.wantErr, ErrUnsupported) {
				other = ErrInvalid
			}
			assert.NotErrorIs(t, err, other)
			assert.Equal(t, Rendered{}, got)
		})
	}
}

func TestRender_ConfigSurvivesJSONRoundTrip(t *testing.T) {
	specs := map[string]v1alpha1.PolicySpec{
		"log filter":   logDrop(ingressNamespace, probeBody, notWarnOrWorse),
		"trace filter": traceDrop(v1alpha1.Matcher{SpanAttribute: "http.route", Exact: new("/healthz")}),
		"log transform": {Log: &v1alpha1.LogTarget{
			Match:     []v1alpha1.Matcher{ingressNamespace},
			Transform: &v1alpha1.LogTransform{Remove: []v1alpha1.FieldRef{{LogAttribute: "kubernetes.annotations"}}},
		}},
	}
	for name, spec := range specs {
		t.Run(name, func(t *testing.T) {
			rendered, err := Render(testPolicy(spec))
			require.NoError(t, err)

			data, err := json.Marshal(rendered.Config)
			require.NoError(t, err)
			var roundTripped map[string]any
			require.NoError(t, json.Unmarshal(data, &roundTripped))
			assert.Equal(t, rendered.Config, roundTripped)
		})
	}
}

func TestProcessorSuffix_UniqueAndValid(t *testing.T) {
	valid := regexp.MustCompile(`^[a-z0-9-]+$`)
	first := ProcessorSuffix("Drop.Probes")
	second := ProcessorSuffix("drop-probes")

	assert.NotEqual(t, first, second)
	assert.Regexp(t, valid, first)
	assert.Regexp(t, valid, second)
}

func TestProcessorSuffix(t *testing.T) {
	// The suffix is the sanitized name, a dash and the first 8 hex characters of the
	// SHA-256 of the original name.
	assert.Equal(t, "drop-probes-7301c3ef", ProcessorSuffix("Drop.Probes"))
	assert.Equal(t, "drop-probes-0d27b1f4", ProcessorSuffix("drop-probes"))
}
