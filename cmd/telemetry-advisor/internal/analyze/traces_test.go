// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// sp is a span for tests. Its IDs are small numbers; a parent of 0 makes a root span.
type sp struct {
	trace, id, parent uint64
	service           string
	namespace         string
	name              string
	attrs             map[string]string
	// intAttrs are span attributes of type int, such as an HTTP status code.
	intAttrs map[string]int64
	err      bool
}

func testTraceID(n uint64) pcommon.TraceID {
	var id [16]byte
	binary.BigEndian.PutUint64(id[8:], n)
	return id
}

func testSpanID(n uint64) pcommon.SpanID {
	var id [8]byte
	binary.BigEndian.PutUint64(id[:], n)
	return id
}

// buildTraces returns traces with one resource per span, in the order given, so that the spans of
// a trace sit under different resources.
func buildTraces(spans ...sp) ptrace.Traces {
	traces := ptrace.NewTraces()
	for _, s := range spans {
		rs := traces.ResourceSpans().AppendEmpty()
		if s.service != "" {
			rs.Resource().Attributes().PutStr("service.name", s.service)
		}
		if s.namespace != "" {
			rs.Resource().Attributes().PutStr("k8s.namespace.name", s.namespace)
		}
		span := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		span.SetTraceID(testTraceID(s.trace))
		span.SetSpanID(testSpanID(s.id))
		if s.parent != 0 {
			span.SetParentSpanID(testSpanID(s.parent))
		}
		span.SetName(s.name)
		for k, v := range s.attrs {
			span.Attributes().PutStr(k, v)
		}
		for k, v := range s.intAttrs {
			span.Attributes().PutInt(k, v)
		}
		if s.err {
			span.Status().SetCode(ptrace.StatusCodeError)
		}
	}
	return traces
}

// probeSpan is the single span of a kubelet probe trace of service on route.
func probeSpan(trace uint64, service, route string) sp {
	return sp{
		trace: trace, id: trace * 10, service: service, name: "GET " + route,
		attrs: map[string]string{"http.route": route, "url.path": route, "user_agent.original": "kube-probe/1.31"},
	}
}

// probes returns n single-span probe traces of service on route, numbered from first.
func probes(n int, first uint64, service, route string) []sp {
	out := make([]sp, 0, n)
	for i := range uint64(n) {
		out = append(out, probeSpan(first+i, service, route))
	}
	return out
}

// orders returns n three-span order traces of checkout, numbered from first: a server span and two
// children.
func orders(n int, first uint64) []sp {
	out := make([]sp, 0, 3*n)
	for i := range uint64(n) {
		trace := first + i
		root := trace * 10
		out = append(out,
			sp{trace: trace, id: root, service: "checkout", name: "POST /orders", attrs: map[string]string{"http.route": "/orders", "user_agent.original": "Mozilla/5.0"}},
			sp{trace: trace, id: root + 1, parent: root, service: "checkout", name: "SELECT orders", attrs: map[string]string{"db.system": "postgresql"}},
			sp{trace: trace, id: root + 2, parent: root, service: "checkout", name: "GET /stock", attrs: map[string]string{"url.path": "/stock"}},
		)
	}
	return out
}

func traceRules(t *testing.T, tracesWithErrors bool) protect.Rules {
	t.Helper()
	r, err := protect.FromSpec(v1alpha1.AdvisorProtect{TracesWithErrors: new(tracesWithErrors)})
	require.NoError(t, err)
	return r
}

// oneSpanSize is the OTLP size of a span on its own, without resource or scope attributes.
func oneSpanSize(span ptrace.Span) int64 {
	traces := ptrace.NewTraces()
	span.CopyTo(traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
	return int64((&ptrace.ProtoMarshaler{}).TracesSize(traces))
}

func forEachSpan(traces ptrace.Traces, f func(res pcommon.Resource, span ptrace.Span)) {
	for _, rs := range traces.ResourceSpans().All() {
		for _, ss := range rs.ScopeSpans().All() {
			for _, span := range ss.Spans().All() {
				f(rs.Resource(), span)
			}
		}
	}
}

func logTraceFindings(t *testing.T, findings []Finding) {
	t.Helper()
	for _, f := range findings {
		t.Logf("%-6s %3d%% %4d spans %6d bytes %s %q %v", f.Kind, f.SharePercent, f.Records, f.Bytes, f.Fingerprint, f.Title, f.Samples)
	}
}

func TestTraces_FindsSingleSpanProbes(t *testing.T) {
	traces := buildTraces(append(probes(300, 1, "checkout", "/healthz"), orders(100, 1001)...)...)

	findings := Traces(traces, traceRules(t, true))
	logTraceFindings(t, findings)

	require.Len(t, findings, 1)
	f := findings[0]
	assert.Equal(t, SignalTraces, f.Signal)
	assert.Equal(t, KindProbe, f.Kind)
	assert.Equal(t, 300, f.Records)
	assert.False(t, f.HasSeverity)
	assert.Equal(t, []v1alpha1.Matcher{
		{ResourceAttribute: "service.name", Exact: new("checkout")},
		{SpanAttribute: "http.route", Exact: new("/healthz")},
	}, f.Match)
	assert.Equal(t, traceFingerprint("checkout", "http.route", "/healthz"), f.Fingerprint)
	assert.Equal(t, []string{"GET /healthz /healthz", "GET /healthz /healthz", "GET /healthz /healthz"}, f.Samples)
	assert.Positive(t, f.SharePercent)
}

func TestTraces_SkipsTracesWithErrors(t *testing.T) {
	failed := probeSpan(999, "checkout", "/healthz")
	failed.err = true
	traces := buildTraces(append(probes(300, 1, "checkout", "/healthz"), failed)...)

	findings := Traces(traces, traceRules(t, true))
	require.Len(t, findings, 1)
	assert.Equal(t, 300, findings[0].Records, "the failed probe is not counted")

	// Without the protection, the failed probe is one more probe.
	findings = Traces(traces, traceRules(t, false))
	require.Len(t, findings, 1)
	assert.Equal(t, 301, findings[0].Records)
}

func TestTraces_SkipsWhenOnlyRootMatches(t *testing.T) {
	for name, child := range map[string]sp{
		"child without a route":        {trace: 7, id: 71, parent: 70, service: "checkout", name: "SELECT 1", attrs: map[string]string{"db.system": "postgresql"}},
		"child on another route":       {trace: 7, id: 71, parent: 70, service: "checkout", name: "GET /orders", attrs: map[string]string{"http.route": "/orders"}},
		"child on another probe route": {trace: 7, id: 71, parent: 70, service: "checkout", name: "GET /readyz", attrs: map[string]string{"http.route": "/readyz"}},
		"child of another service":     {trace: 7, id: 71, parent: 70, service: "inventory", name: "GET /healthz", attrs: map[string]string{"http.route": "/healthz"}},
		"child with url.path only":     {trace: 7, id: 71, parent: 70, service: "checkout", name: "GET /healthz", attrs: map[string]string{"url.path": "/healthz"}},
	} {
		t.Run(name, func(t *testing.T) {
			mixed := []sp{probeSpan(7, "checkout", "/healthz"), child}

			assert.Empty(t, Traces(buildTraces(mixed...), traceRules(t, true)))

			findings := Traces(buildTraces(append(probes(300, 100, "checkout", "/healthz"), mixed...)...), traceRules(t, true))
			require.NotEmpty(t, findings)
			assert.Equal(t, 300, findings[0].Records, "the mixed trace is not counted")
		})
	}
}

func TestTraces_SkipsPartiallySampledTraces(t *testing.T) {
	// A probe span whose parent is not in the sample: the rest of its trace was evicted or not
	// sampled.
	partial := probeSpan(7, "checkout", "/healthz")
	partial.parent = 69

	assert.Empty(t, Traces(buildTraces(partial), traceRules(t, true)))

	findings := Traces(buildTraces(append(probes(300, 100, "checkout", "/healthz"), partial)...), traceRules(t, true))
	require.Len(t, findings, 1)
	assert.Equal(t, 300, findings[0].Records)
}

func TestTraces_WholeTraceAcrossResources(t *testing.T) {
	// Two-span probe traces whose spans sit under two resources of the same service.
	var spans []sp
	for i := range uint64(100) {
		trace := 1 + i
		spans = append(spans,
			sp{trace: trace, id: trace * 10, service: "checkout", name: "GET /livez", attrs: map[string]string{"http.route": "/livez"}},
			sp{trace: trace, id: trace*10 + 1, parent: trace * 10, service: "checkout", name: "check", attrs: map[string]string{"http.route": "/livez"}},
		)
	}

	findings := Traces(buildTraces(spans...), traceRules(t, true))

	require.Len(t, findings, 1)
	assert.Equal(t, 200, findings[0].Records)
	assert.Equal(t, KindProbe, findings[0].Kind)
}

func TestTraces_MetricsScrapeIsKindScrape(t *testing.T) {
	var spans []sp
	for i := range uint64(100) {
		spans = append(spans,
			sp{trace: 1 + i, id: 10 + i, service: "checkout", name: "GET /metrics", attrs: map[string]string{"http.route": "/metrics"}},
			sp{trace: 1001 + i, id: 2000 + i, service: "checkout", name: "GET /livez", attrs: map[string]string{"http.route": "/livez", "user_agent.original": "Prometheus/2.53.0"}},
			sp{trace: 3001 + i, id: 4000 + i, service: "checkout", name: "GET /readyz", attrs: map[string]string{"http.route": "/readyz", "user_agent.original": "kube-probe/1.31"}},
		)
	}

	findings := Traces(buildTraces(spans...), traceRules(t, true))
	logTraceFindings(t, findings)

	kinds := map[string]string{}
	for _, f := range findings {
		kinds[*f.Match[1].Exact] = f.Kind
	}
	assert.Equal(t, map[string]string{"/metrics": KindScrape, "/livez": KindScrape, "/readyz": KindProbe}, kinds)
}

func TestTraces_UserAgentOnlyProbeWithoutRouteIsNoFinding(t *testing.T) {
	var spans []sp
	for i := range uint64(300) {
		spans = append(spans, sp{trace: 1 + i, id: 10 + i, service: "checkout", name: "GET", attrs: map[string]string{"user_agent.original": "kube-probe/1.31"}})
	}

	assert.Empty(t, Traces(buildTraces(spans...), traceRules(t, true)))
}

// TestTraces_UserAgentOnRouteOutsideTheListIsNoFinding: a probe or scrape whose routes are outside
// the list is no finding, since a matcher on its route would select every span of that route,
// probe or not.
func TestTraces_UserAgentOnRouteOutsideTheListIsNoFinding(t *testing.T) {
	var spans []sp
	for i := range uint64(100) {
		spans = append(spans,
			sp{trace: 1 + i, id: 10 + i, service: "checkout", name: "GET /", attrs: map[string]string{"http.route": "/", "url.path": "/", "user_agent.original": "kube-probe/1.31"}},
			sp{trace: 1001 + i, id: 2000 + i, service: "checkout", name: "GET /stats", attrs: map[string]string{"http.route": "/stats", "user_agent.original": "Prometheus/2.53.0"}},
		)
	}

	assert.Empty(t, Traces(buildTraces(spans...), traceRules(t, true)))
}

func TestTraces_RouteKey(t *testing.T) {
	var spans []sp
	for i := range uint64(100) {
		spans = append(spans,
			// url.path when there is no http.route.
			sp{trace: 1 + i, id: 10 + i, service: "checkout", name: "GET", attrs: map[string]string{"url.path": "/readyz"}},
			// http.route when both have a listed value.
			sp{trace: 1001 + i, id: 2000 + i, service: "checkout", name: "GET", attrs: map[string]string{"http.route": "/livez", "url.path": "/livez"}},
			// url.path when only it has a listed value: a catch-all route.
			sp{trace: 3001 + i, id: 4000 + i, service: "checkout", name: "GET", attrs: map[string]string{"http.route": "/{path}", "url.path": "/healthz"}},
			// http.route when only it has a listed value.
			sp{trace: 5001 + i, id: 6000 + i, service: "inventory", name: "GET", attrs: map[string]string{"http.route": "/metrics", "url.path": "/internal/metrics"}},
		)
	}

	findings := Traces(buildTraces(spans...), traceRules(t, true))

	var matchers [][]v1alpha1.Matcher
	for _, f := range findings {
		matchers = append(matchers, f.Match)
	}
	assert.ElementsMatch(t, [][]v1alpha1.Matcher{
		{{ResourceAttribute: "service.name", Exact: new("checkout")}, {SpanAttribute: "url.path", Exact: new("/readyz")}},
		{{ResourceAttribute: "service.name", Exact: new("checkout")}, {SpanAttribute: "http.route", Exact: new("/livez")}},
		{{ResourceAttribute: "service.name", Exact: new("checkout")}, {SpanAttribute: "url.path", Exact: new("/healthz")}},
		{{ResourceAttribute: "service.name", Exact: new("inventory")}, {SpanAttribute: "http.route", Exact: new("/metrics")}},
	}, matchers)
	for _, f := range findings {
		assert.Contains(t, []string{"/healthz", "/readyz", "/livez", "/metrics"}, *f.Match[1].Exact, "a finding matches only a listed path")
	}
}

// TestTraces_ListedValueOnTheOtherAttributeIsNotTheSameRoute: a trace whose spans carry the listed
// path on different attributes is no candidate, since one matcher would not select them all.
func TestTraces_ListedValueOnTheOtherAttributeIsNotTheSameRoute(t *testing.T) {
	var spans []sp
	for i := range uint64(100) {
		trace := 1 + i
		spans = append(spans,
			sp{trace: trace, id: trace * 10, service: "checkout", name: "GET", attrs: map[string]string{"http.route": "/healthz"}},
			sp{trace: trace, id: trace*10 + 1, parent: trace * 10, service: "checkout", name: "check", attrs: map[string]string{"http.route": "/{path}", "url.path": "/healthz"}},
		)
	}

	assert.Empty(t, Traces(buildTraces(spans...), traceRules(t, true)))
}

// TestTraces_SkipsProtectedNamespaces: a span in a protected namespace is never a candidate.
func TestTraces_SkipsProtectedNamespaces(t *testing.T) {
	r, err := protect.FromSpec(v1alpha1.AdvisorProtect{Namespaces: []string{"payments"}})
	require.NoError(t, err)
	shop := probes(100, 1, "checkout", "/healthz")
	payments := probes(50, 1001, "checkout", "/healthz")
	for i := range shop {
		shop[i].namespace = "shop"
	}
	for i := range payments {
		payments[i].namespace = "payments"
	}
	// A two-span trace with one span in the protected namespace.
	mixed := []sp{
		{trace: 9001, id: 90010, service: "checkout", namespace: "shop", name: "GET /healthz", attrs: map[string]string{"http.route": "/healthz"}},
		{trace: 9001, id: 90011, parent: 90010, service: "checkout", namespace: "payments", name: "check", attrs: map[string]string{"http.route": "/healthz"}},
	}

	findings := Traces(buildTraces(slices.Concat(shop, payments, mixed)...), r)

	require.Len(t, findings, 1)
	assert.Equal(t, 100, findings[0].Records)

	// Without the protection, every probe span counts.
	findings = Traces(buildTraces(slices.Concat(shop, payments, mixed)...), traceRules(t, true))
	require.Len(t, findings, 1)
	assert.Equal(t, 152, findings[0].Records)
}

func TestTraces_OneFindingPerServiceAndRoute(t *testing.T) {
	spans := slices.Concat(
		probes(100, 1, "checkout", "/healthz"),
		probes(100, 1001, "checkout", "/readyz"),
		probes(100, 2001, "inventory", "/healthz"),
		probes(100, 3001, "checkout", "/healthz"),
	)

	findings := Traces(buildTraces(spans...), traceRules(t, true))
	logTraceFindings(t, findings)

	records := map[string]int{}
	for _, f := range findings {
		records[*f.Match[0].Exact+" "+*f.Match[1].Exact] = f.Records
	}
	assert.Equal(t, map[string]int{"checkout /healthz": 200, "checkout /readyz": 100, "inventory /healthz": 100}, records)
	assert.True(t, slices.IsSortedFunc(findings, func(a, b Finding) int { return int(b.Bytes - a.Bytes) }))
}

func TestTraces_SkipsSpansWithoutService(t *testing.T) {
	assert.Empty(t, Traces(buildTraces(probes(300, 1, "", "/healthz")...), traceRules(t, true)))
}

func TestTraces_SharesAndBytes(t *testing.T) {
	failed := probeSpan(999, "checkout", "/healthz")
	failed.err = true
	traces := buildTraces(slices.Concat(probes(300, 1, "checkout", "/healthz"), orders(100, 1001), []sp{failed})...)

	findings := Traces(traces, traceRules(t, true))

	require.Len(t, findings, 1)
	f := findings[0]
	var total, own int64
	forEachSpan(traces, func(_ pcommon.Resource, span ptrace.Span) {
		size := oneSpanSize(span)
		total += size
		if span.Name() == "GET /healthz" && span.Status().Code() != ptrace.StatusCodeError {
			own += size
		}
	})
	assert.Equal(t, own, f.Bytes)
	assert.Equal(t, int(own*100/total), f.SharePercent)
	assert.Less(t, f.SharePercent, 100)
}

func TestTraces_SpanSizeIgnoresResource(t *testing.T) {
	plain := buildTraces(probes(10, 1, "checkout", "/healthz")...)
	heavy := buildTraces(probes(10, 1, "checkout", "/healthz")...)
	for _, rs := range heavy.ResourceSpans().All() {
		rs.Resource().Attributes().PutStr("k8s.pod.uid", strings.Repeat("u", 200))
		rs.ScopeSpans().At(0).Scope().SetName(strings.Repeat("s", 200))
	}

	assert.Equal(t, Traces(plain, traceRules(t, true))[0].Bytes, Traces(heavy, traceRules(t, true))[0].Bytes)
}

func TestTraces_BelowOnePercentIsNoFinding(t *testing.T) {
	traces := buildTraces(append(orders(1000, 1001), probeSpan(1, "checkout", "/healthz"))...)

	assert.Empty(t, Traces(traces, traceRules(t, true)))
}

func TestTraces_TitleAndSamples(t *testing.T) {
	service := strings.Repeat("é", 200)
	route := "/healthz"
	spans := probes(5, 1, service, route)
	spans[0].name = "GET\n" + strings.Repeat("n", 400)

	findings := Traces(buildTraces(spans...), traceRules(t, true))

	require.Len(t, findings, 1)
	f := findings[0]
	assert.LessOrEqual(t, utf8.RuneCountInString(f.Title), 120)
	assert.NotContains(t, f.Title, "\n")
	assert.True(t, strings.HasPrefix(f.Title, "Health probe spans of "), f.Title)
	require.Len(t, f.Samples, 3)
	assert.Equal(t, 300, utf8.RuneCountInString(f.Samples[0]))
	assert.Equal(t, "GET /healthz /healthz", f.Samples[1])

	scrape := Traces(buildTraces(sp{trace: 1, id: 1, service: "checkout", name: "GET /metrics", attrs: map[string]string{"http.route": "/metrics"}}), traceRules(t, true))
	require.Len(t, scrape, 1)
	assert.Equal(t, "Metrics scrape spans of checkout: /metrics", scrape[0].Title)
	assert.Equal(t, "Health probe spans of checkout: /healthz", Traces(buildTraces(probeSpan(1, "checkout", "/healthz")), traceRules(t, true))[0].Title)
}

func TestTraceFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("traces\x00checkout\x00http.route\x00/healthz"))

	got := traceFingerprint("checkout", "http.route", "/healthz")

	assert.Equal(t, hex.EncodeToString(sum[:])[:12], got)
	assert.NotEqual(t, got, traceFingerprint("checkout", "url.path", "/healthz"))
	assert.NotEqual(t, got, traceFingerprint("checkou", "thttp.route", "/healthz"))
}

func TestTraces_Deterministic(t *testing.T) {
	spans := slices.Concat(probes(100, 1, "checkout", "/healthz"), probes(100, 1001, "inventory", "/healthz"), orders(50, 3001))
	traces := buildTraces(spans...)
	rules := traceRules(t, true)

	first := Traces(traces, rules)
	require.Len(t, first, 2)
	for range 5 {
		assert.Equal(t, first, Traces(traces, rules))
	}
}

func TestTraces_Empty(t *testing.T) {
	assert.Empty(t, Traces(ptrace.NewTraces(), traceRules(t, true)))
	assert.Empty(t, Traces(ptrace.Traces{}, traceRules(t, true)))
}

func TestTraces_ProbesOfManyTraces(t *testing.T) {
	// Probe traces whose spans are spread across the sample: all the roots first, then all the
	// children.
	var roots, children []sp
	for i := range uint64(200) {
		trace := 1 + i
		roots = append(roots, sp{trace: trace, id: trace * 10, service: "checkout", name: "GET /healthz", attrs: map[string]string{"http.route": "/healthz"}})
		children = append(children, sp{trace: trace, id: trace*10 + 1, parent: trace * 10, service: "checkout", name: fmt.Sprintf("check %d", i), attrs: map[string]string{"http.route": "/healthz"}})
	}

	findings := Traces(buildTraces(append(roots, children...)...), traceRules(t, true))

	require.Len(t, findings, 1)
	assert.Equal(t, 400, findings[0].Records)
}

// withStatus returns spans with the int span attribute key set to code.
func withStatus(spans []sp, key string, code int64) []sp {
	out := slices.Clone(spans)
	for i := range out {
		out[i].intAttrs = map[string]int64{key: code}
	}
	return out
}

func TestTraces_StatusCodeMatcher(t *testing.T) {
	successful := v1alpha1.Matcher{SpanAttribute: "http.response.status_code", Regex: new("^[23][0-9][0-9]$")}
	legacy := v1alpha1.Matcher{SpanAttribute: "http.status_code", Regex: new("^[23][0-9][0-9]$")}
	route := []v1alpha1.Matcher{
		{ResourceAttribute: "service.name", Exact: new("checkout")},
		{SpanAttribute: "http.route", Exact: new("/healthz")},
	}
	for _, tt := range []struct {
		name  string
		spans []sp
		want  []v1alpha1.Matcher
	}{
		{
			name:  "every span has the status code",
			spans: slices.Concat(withStatus(probes(50, 1, "checkout", "/healthz"), "http.response.status_code", 200), withStatus(probes(50, 51, "checkout", "/healthz"), "http.response.status_code", 204)),
			want:  append(slices.Clone(route), successful),
		},
		{
			name:  "every span has the legacy status code",
			spans: withStatus(probes(100, 1, "checkout", "/healthz"), "http.status_code", 200),
			want:  append(slices.Clone(route), legacy),
		},
		{
			name:  "no span has a status code",
			spans: probes(100, 1, "checkout", "/healthz"),
			want:  route,
		},
		{
			name:  "a span has no status code",
			spans: slices.Concat(withStatus(probes(99, 1, "checkout", "/healthz"), "http.response.status_code", 200), probes(1, 100, "checkout", "/healthz")),
			want:  route,
		},
		{
			name:  "the spans have the status code under different attributes",
			spans: slices.Concat(withStatus(probes(50, 1, "checkout", "/healthz"), "http.response.status_code", 200), withStatus(probes(50, 51, "checkout", "/healthz"), "http.status_code", 200)),
			want:  route,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			findings := Traces(buildTraces(tt.spans...), traceRules(t, true))
			require.Len(t, findings, 1)
			assert.Equal(t, tt.want, findings[0].Match)
			assert.Equal(t, 100, findings[0].Records)
			assert.Equal(t, traceFingerprint("checkout", "http.route", "/healthz"), findings[0].Fingerprint, "the status code does not change the fingerprint")
		})
	}
}

func TestTraces_SkipsTracesWithAFailingStatusCode(t *testing.T) {
	// A failing probe without an error status: the finding's status code matcher would keep it,
	// so the finding does not count it.
	for _, key := range []string{"http.response.status_code", "http.status_code"} {
		spans := slices.Concat(withStatus(probes(100, 1, "checkout", "/healthz"), key, 200), withStatus(probes(5, 101, "checkout", "/healthz"), key, 503))
		findings := Traces(buildTraces(spans...), traceRules(t, true))
		require.Len(t, findings, 1, key)
		assert.Equal(t, 100, findings[0].Records, key)
	}
}
