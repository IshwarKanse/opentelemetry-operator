// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package replay

import (
	"context"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/candidate"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/ottlrun"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

// tspan is a span of a test sample. Its IDs are small numbers; a parent of 0 makes a root span.
type tspan struct {
	trace, id, parent uint64
	// service, namespace and pod name the span's resource: spans with the same ones share a
	// resource and a scope.
	service, namespace, pod string
	name                    string
	attrs                   map[string]string
	// intAttrs are span attributes of type int, such as an HTTP status code.
	intAttrs map[string]int64
	err      bool
}

func traceIDOf(n uint64) pcommon.TraceID {
	var id [16]byte
	binary.BigEndian.PutUint64(id[8:], n)
	return id
}

func spanIDOf(n uint64) pcommon.SpanID {
	var id [8]byte
	binary.BigEndian.PutUint64(id[:], n)
	return id
}

// buildSpans builds traces with one resource and scope per service and pod, in the order the
// spans first name them.
func buildSpans(spans ...tspan) ptrace.Traces {
	traces := ptrace.NewTraces()
	groups := map[string]ptrace.SpanSlice{}
	for _, s := range spans {
		key := s.service + "\x00" + s.namespace + "\x00" + s.pod
		slice, ok := groups[key]
		if !ok {
			rs := traces.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", s.service)
			if s.namespace != "" {
				rs.Resource().Attributes().PutStr("k8s.namespace.name", s.namespace)
			}
			if s.pod != "" {
				rs.Resource().Attributes().PutStr("k8s.pod.name", s.pod)
			}
			ss := rs.ScopeSpans().AppendEmpty()
			ss.Scope().SetName("test")
			slice = ss.Spans()
			groups[key] = slice
		}
		span := slice.AppendEmpty()
		span.SetTraceID(traceIDOf(s.trace))
		span.SetSpanID(spanIDOf(s.id))
		if s.parent != 0 {
			span.SetParentSpanID(spanIDOf(s.parent))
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

// probeTraces returns n single-span kubelet probe traces of checkout on /healthz, numbered from
// first.
func probeTraces(n int, first uint64) []tspan {
	out := make([]tspan, 0, n)
	for i := range uint64(n) {
		trace := first + i
		out = append(out, tspan{
			trace: trace, id: trace * 10, service: "checkout", name: "GET /healthz",
			attrs: map[string]string{"http.route": "/healthz", "user_agent.original": "kube-probe/1.31"},
		})
	}
	return out
}

// orderTrace returns a three-span order trace of checkout: a server span, a database span and an
// outgoing call. filler, when not empty, is a span attribute of each span.
func orderTrace(trace uint64, filler string) []tspan {
	root := trace * 10
	spans := []tspan{
		{trace: trace, id: root, service: "checkout", name: "POST /orders", attrs: map[string]string{"http.route": "/orders"}},
		{trace: trace, id: root + 1, parent: root, service: "checkout", name: "SELECT orders", attrs: map[string]string{"db.system": "postgresql"}},
		{trace: trace, id: root + 2, parent: root, service: "checkout", name: "GET /stock", attrs: map[string]string{"url.path": "/stock"}},
	}
	if filler != "" {
		for i := range spans {
			spans[i].attrs["filler"] = filler
		}
	}
	return spans
}

func orderTraces(n int, first uint64) []tspan {
	var out []tspan
	for i := range uint64(n) {
		out = append(out, orderTrace(first+i, "")...)
	}
	return out
}

// interleavedOrders returns n order traces, numbered from 1, with every root first and then every
// child, and the children under another pod's resource, so that no trace is contiguous in the
// sample. filler, when not empty, is a span attribute of each span.
func interleavedOrders(n int, filler string) []tspan {
	var roots, children []tspan
	for i := range uint64(n) {
		spans := orderTrace(1+i, filler)
		roots = append(roots, spans[0])
		for _, child := range spans[1:] {
			child.pod = "worker"
			children = append(children, child)
		}
	}
	return append(roots, children...)
}

// tracePolicy returns a trace policy that drops the spans its matchers select.
func tracePolicy(matchers ...v1alpha1.Matcher) v1alpha1.TelemetryPolicy {
	return v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-trace-policy", Namespace: "observability"},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "gw"}},
			Policy: v1alpha1.PolicySpec{
				ID:    "test-trace-policy",
				Name:  "Test trace policy",
				Trace: &v1alpha1.TraceTarget{Match: matchers, Keep: &v1alpha1.TraceKeep{Percentage: 0}},
			},
		},
	}
}

func spanName(name string) v1alpha1.Matcher {
	return v1alpha1.Matcher{TraceField: "name", Exact: new(name)}
}

func rulesWithErrors(t *testing.T, tracesWithErrors bool) protect.Rules {
	t.Helper()
	r, err := protect.FromSpec(v1alpha1.AdvisorProtect{TracesWithErrors: new(tracesWithErrors)})
	require.NoError(t, err)
	return r
}

func TestRun_Traces_CountsOrphans(t *testing.T) {
	traces := buildSpans(orderTraces(50, 1)...)

	// Only the root span of each order trace: its two children are kept without it.
	res := Run(context.Background(), tracePolicy(spanName("POST /orders")), intake.Sample{Traces: traces}, defaultRules(t))
	t.Logf("result: %+v", res)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(150), res.RecordsIn)
	assert.Equal(t, int64(50), res.Dropped)
	assert.Equal(t, int64(100), res.Kept)
	assert.Equal(t, int64(100), res.OrphanedSpans)
	assert.Equal(t, int64(0), res.ProtectedDropped)
	// Each trace is also partly dropped, which the replay checks before orphans.
	assert.Equal(t, int64(50), res.PartialTraces)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonPartialTrace, res.Reason)
	assert.Equal(t, ottlrun.EngineVersion, res.EngineVersion)
}

func TestRun_Traces_DroppingALeafIsAPartialTrace(t *testing.T) {
	traces := buildSpans(orderTraces(50, 1)...)

	res := Run(context.Background(), tracePolicy(spanName("SELECT orders")), intake.Sample{Traces: traces}, defaultRules(t))

	assert.Equal(t, int64(50), res.Dropped)
	assert.Equal(t, int64(0), res.OrphanedSpans, "a leaf has no child to orphan")
	assert.Equal(t, int64(50), res.PartialTraces)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonPartialTrace, res.Reason)
}

// TestRun_Traces_DropsWholeProbeTraces replays the policy of a trace finding as the analysis and
// the candidate make it.
func TestRun_Traces_DropsWholeProbeTraces(t *testing.T) {
	traces := buildSpans(append(probeTraces(300, 1), orderTraces(100, 1001)...)...)
	rules := defaultRules(t)
	findings := analyze.Traces(traces, rules)
	require.Len(t, findings, 1)
	finding := findings[0]
	require.Equal(t, analyze.KindProbe, finding.Kind)
	require.Equal(t, 300, finding.Records)
	policy := candidate.Policy(finding, "gw", "observability", rules)
	manifest, err := candidate.Manifest(policy, policy.Name)
	require.NoError(t, err)
	t.Logf("finding: %s %s, %d spans, %d bytes, %d%%, samples %q", finding.Kind, finding.Fingerprint, finding.Records, finding.Bytes, finding.SharePercent, finding.Samples)
	t.Logf("candidate for %q:\n%s", finding.Title, manifest)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, rules)
	t.Logf("result: %+v", res)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(600), res.RecordsIn)
	assert.Equal(t, int64(finding.Records), res.Dropped)
	assert.Equal(t, int64(300), res.Kept)
	assert.Equal(t, int64(0), res.OrphanedSpans)
	assert.Equal(t, int64(0), res.ProtectedDropped)
	assert.Equal(t, int64(0), res.Skipped)
	assert.True(t, res.Accepted)
	assert.Empty(t, res.Reason)
}

// withStatusCode returns spans with the int span attribute http.response.status_code set to code.
func withStatusCode(spans []tspan, code int64) []tspan {
	out := slices.Clone(spans)
	for i := range out {
		out[i].intAttrs = map[string]int64{"http.response.status_code": code}
	}
	return out
}

// TestRun_Traces_KeepsFailingProbesOutsideTheSample replays the policy of a probe finding whose
// spans carry their HTTP status code on failing probes that the sample did not hold.
func TestRun_Traces_KeepsFailingProbesOutsideTheSample(t *testing.T) {
	rules := defaultRules(t)
	sample := buildSpans(append(withStatusCode(probeTraces(300, 1), 200), orderTraces(100, 1001)...)...)
	findings := analyze.Traces(sample, rules)
	require.Len(t, findings, 1)
	policy := candidate.Policy(findings[0], "gw", "observability", rules)
	manifest, err := candidate.Manifest(policy, policy.Name)
	require.NoError(t, err)
	t.Logf("candidate:\n%s", manifest)

	// The replay still proves the policy on the sample.
	res := Run(context.Background(), policy, intake.Sample{Traces: sample}, rules)
	require.Empty(t, res.Message)
	assert.True(t, res.Accepted)
	assert.Equal(t, int64(300), res.Dropped)

	// Failing probes: a 503 with an error status, a 503 without one, and a 404.
	failing := withStatusCode(probeTraces(3, 5001), 503)
	failing[0].err = true
	failing[2].intAttrs = map[string]int64{"http.response.status_code": 404}
	res = Run(context.Background(), policy, intake.Sample{Traces: buildSpans(failing...)}, rules)
	require.Empty(t, res.Message)
	assert.Equal(t, int64(3), res.RecordsIn)
	assert.Zero(t, res.Dropped, "the policy drops a failing probe")
	assert.Zero(t, res.ProtectedDropped)

	// A succeeding probe that the sample did not hold is dropped.
	res = Run(context.Background(), policy, intake.Sample{Traces: buildSpans(withStatusCode(probeTraces(1, 6001), 204)...)}, rules)
	assert.Equal(t, int64(1), res.Dropped)
}

func TestRun_Traces_RejectsWhenAnErrorTraceWouldDrop(t *testing.T) {
	failed := probeTraces(1, 999)
	failed[0].err = true
	traces := buildSpans(slices.Concat(probeTraces(300, 1), orderTraces(100, 1001), failed)...)
	rules := defaultRules(t)
	findings := analyze.Traces(traces, rules)
	require.Len(t, findings, 1)
	require.Equal(t, 300, findings[0].Records, "the analysis leaves the failed probe out")
	policy := candidate.Policy(findings[0], "gw", "observability", rules)

	// The policy cannot tell the failed probe from the others.
	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, rules)

	assert.Equal(t, int64(301), res.Dropped)
	assert.Equal(t, int64(1), res.ProtectedDropped)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonProtectedDropped, res.Reason)

	// Without the protection, the failed probe is one more probe.
	res = Run(context.Background(), policy, intake.Sample{Traces: traces}, rulesWithErrors(t, false))
	assert.Equal(t, int64(301), res.Dropped)
	assert.Equal(t, int64(0), res.ProtectedDropped)
	assert.True(t, res.Accepted)
}

func TestRun_Traces_ProtectedDroppedCountsSpansOfErrorTraces(t *testing.T) {
	spans := orderTraces(10, 1)
	// The outgoing call of the first trace failed.
	spans[2].err = true
	traces := buildSpans(spans...)

	for name, tc := range map[string]struct {
		span          string
		wantProtected int64
		wantOrphans   int64
	}{
		// A span of the failed trace that is not itself an error.
		"a sibling of the error span": {span: "SELECT orders", wantProtected: 1},
		// The error span itself: the trace is still one with an error.
		"the error span": {span: "GET /stock", wantProtected: 1},
		// The root of every trace: protected comes first.
		"the root": {span: "POST /orders", wantProtected: 1, wantOrphans: 20},
	} {
		t.Run(name, func(t *testing.T) {
			res := Run(context.Background(), tracePolicy(spanName(tc.span)), intake.Sample{Traces: traces}, defaultRules(t))

			assert.Empty(t, res.Message)
			assert.Equal(t, int64(10), res.Dropped)
			assert.Equal(t, tc.wantProtected, res.ProtectedDropped)
			assert.Equal(t, tc.wantOrphans, res.OrphanedSpans)
			assert.False(t, res.Accepted)
			assert.Equal(t, ReasonProtectedDropped, res.Reason)
		})
	}
}

func TestRun_Traces_ChunksKeepTracesWhole(t *testing.T) {
	const traces = 3_000
	sample := buildSpans(interleavedOrders(traces, strings.Repeat("x", 300))...)
	doc, err := (&ptrace.JSONMarshaler{}).MarshalTraces(sample)
	require.NoError(t, err)
	require.Greater(t, len(doc), 3<<20, "the sample must be over 3 MiB of OTLP JSON")

	res := Run(context.Background(), tracePolicy(spanName("POST /orders")), intake.Sample{Traces: sample}, defaultRules(t))
	t.Logf("result: %+v", res)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(3*traces), res.RecordsIn)
	assert.Equal(t, int64(traces), res.Dropped)
	assert.Equal(t, int64(2*traces), res.Kept)
	// Every child is orphaned and every trace partly dropped: each chunk holds whole traces.
	assert.Equal(t, int64(2*traces), res.OrphanedSpans)
	assert.Equal(t, int64(traces), res.PartialTraces)
	assert.Equal(t, int64(0), res.Skipped)
	assert.Equal(t, ReasonPartialTrace, res.Reason)
}

func TestTraceChunks_HoldWholeTracesWithinTheLimit(t *testing.T) {
	const traces = 600
	sample := buildSpans(interleavedOrders(traces, strings.Repeat("y", 100))...)
	const limit = 32 << 10

	chunkOf := map[pcommon.TraceID]int{}
	var total, chunks int
	skipped, err := forEachTraceChunk(sample, defaultRules(t), limit, func(c traceChunk) bool {
		chunks++
		assert.LessOrEqual(t, len(c.doc), limit)
		got, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces(c.doc)
		require.NoError(t, err)
		assert.Equal(t, c.spans, got.SpanCount())
		assert.Len(t, c.input, c.spans)
		total += got.SpanCount()
		for _, rs := range got.ResourceSpans().All() {
			service, ok := rs.Resource().Attributes().Get("service.name")
			require.True(t, ok)
			assert.Equal(t, "checkout", service.Str())
			_, worker := rs.Resource().Attributes().Get("k8s.pod.name")
			for _, ss := range rs.ScopeSpans().All() {
				assert.Equal(t, "test", ss.Scope().Name())
				for _, span := range ss.Spans().All() {
					// The children are under the worker's resource, the roots are not.
					assert.Equal(t, worker, !span.ParentSpanID().IsEmpty())
					if previous, seen := chunkOf[span.TraceID()]; seen {
						assert.Equal(t, previous, chunks, "a trace is split across chunks")
					}
					chunkOf[span.TraceID()] = chunks
				}
			}
		}
		return true
	})
	require.NoError(t, err)
	assert.Equal(t, int64(0), skipped)
	assert.Equal(t, 3*traces, total)
	assert.Len(t, chunkOf, traces)
	assert.Greater(t, chunks, 5)
}

// TestRunTraces_SameCountsAsOneChunk replays one sample in one document and in many, with a
// policy that orphans spans and drops a span of a trace with an error.
func TestRunTraces_SameCountsAsOneChunk(t *testing.T) {
	spans := slices.Concat(interleavedOrders(300, strings.Repeat("z", 100)), probeTraces(200, 5001))
	spans[0].err = true
	sample := buildSpans(spans...)
	rules := defaultRules(t)
	policy := tracePolicy(spanName("POST /orders"))
	rendered, err := telemetrypolicy.Render(policy)
	require.NoError(t, err)
	component, _, _ := strings.Cut(rendered.ProcessorID, "/")
	config, _ := telemetrypolicy.EscapeDollars(rendered.Config).(map[string]any)

	var oneChunk int
	_, err = forEachTraceChunk(sample, rules, ottlrun.MaxInputBytes, func(traceChunk) bool { oneChunk++; return true })
	require.NoError(t, err)
	require.Equal(t, 1, oneChunk, "the sample must fit one document")
	var manyChunks int
	_, err = forEachTraceChunk(sample, rules, 16<<10, func(traceChunk) bool { manyChunks++; return true })
	require.NoError(t, err)
	require.Greater(t, manyChunks, 10)

	whole := runTraces(context.Background(), Result{EngineVersion: ottlrun.EngineVersion}, component, config, sample, rules, ottlrun.MaxInputBytes)
	chunked := runTraces(context.Background(), Result{EngineVersion: ottlrun.EngineVersion}, component, config, sample, rules, 16<<10)
	t.Logf("one chunk: %+v", whole)
	t.Logf("%d chunks: %+v", manyChunks, chunked)

	assert.Equal(t, whole, chunked)
	assert.Equal(t, int64(300*3+200), whole.RecordsIn)
	assert.Equal(t, int64(300), whole.Dropped)
	assert.Equal(t, int64(600), whole.OrphanedSpans)
	assert.Equal(t, int64(1), whole.ProtectedDropped)
	assert.Equal(t, int64(300), whole.PartialTraces)
}

func TestRun_Traces_SkipsATraceLargerThanTheLimit(t *testing.T) {
	huge := orderTrace(999, "")
	huge[1].attrs["filler"] = strings.Repeat("z", ottlrun.MaxInputBytes)
	traces := buildSpans(slices.Concat(probeTraces(5, 1), huge, orderTraces(5, 1001))...)
	policy := tracePolicy(
		v1alpha1.Matcher{ResourceAttribute: "service.name", Exact: new("checkout")},
		v1alpha1.Matcher{SpanAttribute: "http.route", Exact: new("/healthz")},
	)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, defaultRules(t))

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(3), res.Skipped, "the whole trace is left out")
	assert.Equal(t, int64(20), res.RecordsIn)
	assert.Equal(t, int64(5), res.Dropped)
	assert.Equal(t, int64(15), res.Kept)
	assert.True(t, res.Accepted)
}

func TestRun_Traces_EmptySampleDropsNothing(t *testing.T) {
	for name, traces := range map[string]ptrace.Traces{
		"empty":      ptrace.NewTraces(),
		"zero value": {},
	} {
		t.Run(name, func(t *testing.T) {
			res := Run(context.Background(), tracePolicy(spanName("GET /healthz")), intake.Sample{Traces: traces}, defaultRules(t))

			assert.Empty(t, res.Message)
			assert.Equal(t, int64(0), res.RecordsIn)
			assert.False(t, res.Accepted)
			assert.Equal(t, ReasonNothingDropped, res.Reason)
		})
	}
}

func TestRun_Traces_NothingDropped(t *testing.T) {
	traces := buildSpans(orderTraces(10, 1)...)

	res := Run(context.Background(), tracePolicy(spanName("no such span")), intake.Sample{Traces: traces}, defaultRules(t))

	assert.Equal(t, int64(30), res.RecordsIn)
	assert.Equal(t, int64(30), res.Kept)
	assert.Equal(t, ReasonNothingDropped, res.Reason)
}

func TestRun_Traces_DoesNotChangeTheSample(t *testing.T) {
	traces := buildSpans(append(interleavedOrders(20, ""), probeTraces(20, 101)...)...)
	before, err := (&ptrace.JSONMarshaler{}).MarshalTraces(traces)
	require.NoError(t, err)

	Run(context.Background(), tracePolicy(spanName("POST /orders")), intake.Sample{Traces: traces}, defaultRules(t))

	after, err := (&ptrace.JSONMarshaler{}).MarshalTraces(traces)
	require.NoError(t, err)
	assert.JSONEq(t, string(before), string(after))
}

func TestRun_Traces_EngineError(t *testing.T) {
	traces := buildSpans(probeTraces(10, 1)...)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	res := Run(cancelled, tracePolicy(spanName("GET /healthz")), intake.Sample{Traces: traces}, defaultRules(t))

	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonEngineError, res.Reason)
	assert.Contains(t, res.Message, "cancel")
	assert.NotContains(t, res.Message, "kube-probe", "the message never holds sample content")
}

func TestRun_Traces_LogPolicyIgnoresTheSpans(t *testing.T) {
	// A log policy replays the logs of the sample, whatever spans it holds.
	res := Run(context.Background(), logPolicy(v1alpha1.Matcher{LogField: "body", Contains: new("healthz")}), intake.Sample{Logs: readProbeFixture(t), Traces: buildSpans(probeTraces(10, 1)...)}, defaultRules(t))

	assert.Equal(t, int64(1000), res.RecordsIn)
	assert.Equal(t, int64(600), res.Dropped)
}

// TestRun_Traces_KeptSpanWithAnUnsampledParentIsNoOrphan keeps a span whose parent was never in the
// sample, as after an eviction: dropping nothing of its trace does not orphan it.
func TestRun_Traces_KeptSpanWithAnUnsampledParentIsNoOrphan(t *testing.T) {
	partial := tspan{trace: 77, id: 771, parent: 770, service: "checkout", name: "SELECT orders"}
	traces := buildSpans(append(probeTraces(10, 1), partial)...)
	policy := tracePolicy(
		v1alpha1.Matcher{ResourceAttribute: "service.name", Exact: new("checkout")},
		v1alpha1.Matcher{SpanAttribute: "http.route", Exact: new("/healthz")},
	)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, defaultRules(t))

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(10), res.Dropped)
	assert.Equal(t, int64(1), res.Kept)
	assert.Equal(t, int64(0), res.OrphanedSpans)
	assert.True(t, res.Accepted)
}

// TestRun_Traces_KeepsProtectedNamespaces replays the policy of a trace finding with a protected
// namespace: the real filter processor keeps the probes of that namespace.
func TestRun_Traces_KeepsProtectedNamespaces(t *testing.T) {
	shop := probeTraces(100, 1)
	payments := probeTraces(50, 1001)
	for i := range shop {
		shop[i].namespace = "shop"
	}
	for i := range payments {
		payments[i].namespace = "payments"
	}
	traces := buildSpans(append(shop, payments...)...)
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{Namespaces: []string{"payments"}})
	require.NoError(t, err)
	findings := analyze.Traces(traces, rules)
	require.Len(t, findings, 1)
	require.Equal(t, 100, findings[0].Records)
	policy := candidate.Policy(findings[0], "gw", "observability", rules)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, rules)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(150), res.RecordsIn)
	assert.Equal(t, int64(100), res.Dropped)
	assert.Equal(t, int64(50), res.Kept, "the protected namespace's probes are kept")
	assert.True(t, res.Accepted)
}

// TestRun_Traces_ProbeLeafInsideALargerTraceIsAPartialTrace: a /healthz span inside a larger
// trace matches a probe finding's policy, which would drop part of that trace.
func TestRun_Traces_ProbeLeafInsideALargerTraceIsAPartialTrace(t *testing.T) {
	larger := orderTrace(999, "")
	larger = append(larger, tspan{
		trace: 999, id: 9999, parent: larger[0].id, service: "checkout", name: "GET /healthz",
		attrs: map[string]string{"http.route": "/healthz"},
	})
	traces := buildSpans(append(probeTraces(300, 1), larger...)...)
	rules := defaultRules(t)
	findings := analyze.Traces(traces, rules)
	require.Len(t, findings, 1)
	require.Equal(t, 300, findings[0].Records, "the analysis leaves the larger trace out")
	policy := candidate.Policy(findings[0], "gw", "observability", rules)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, rules)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(301), res.Dropped)
	assert.Equal(t, int64(1), res.PartialTraces)
	assert.Equal(t, int64(0), res.OrphanedSpans)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonPartialTrace, res.Reason)
}

// TestRun_Traces_DroppedSpanWithAnUnsampledParentIsAPartialTrace: dropping a span whose parent
// was never sampled drops part of a trace that the sample does not hold whole.
func TestRun_Traces_DroppedSpanWithAnUnsampledParentIsAPartialTrace(t *testing.T) {
	lone := probeTraces(1, 999)
	lone[0].parent = 69
	traces := buildSpans(append(probeTraces(300, 1), lone...)...)
	rules := defaultRules(t)
	findings := analyze.Traces(traces, rules)
	require.Len(t, findings, 1)
	require.Equal(t, 300, findings[0].Records, "the analysis leaves the partly sampled trace out")
	policy := candidate.Policy(findings[0], "gw", "observability", rules)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, rules)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(301), res.Dropped)
	assert.Equal(t, int64(1), res.PartialTraces)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonPartialTrace, res.Reason)
}

// TestRun_Traces_PartialTraceComesAfterProtected: a partial drop of an error trace is rejected as
// protected first.
func TestRun_Traces_PartialTraceComesAfterProtected(t *testing.T) {
	spans := orderTraces(10, 1)
	spans[2].err = true

	res := Run(context.Background(), tracePolicy(spanName("SELECT orders")), intake.Sample{Traces: buildSpans(spans...)}, defaultRules(t))

	assert.Equal(t, int64(10), res.PartialTraces)
	assert.Equal(t, int64(1), res.ProtectedDropped)
	assert.Equal(t, ReasonProtectedDropped, res.Reason)
}

// TestRun_Traces_ProtectedNamespaceWithoutNegations: a hand-built policy without the namespace
// negations drops the spans of a protected namespace.
func TestRun_Traces_ProtectedNamespaceWithoutNegations(t *testing.T) {
	shop := probeTraces(100, 1)
	payments := probeTraces(50, 1001)
	for i := range shop {
		shop[i].namespace = "shop"
	}
	for i := range payments {
		payments[i].namespace = "payments"
	}
	traces := buildSpans(append(shop, payments...)...)
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{Namespaces: []string{"payments"}})
	require.NoError(t, err)
	policy := tracePolicy(
		v1alpha1.Matcher{ResourceAttribute: "service.name", Exact: new("checkout")},
		v1alpha1.Matcher{SpanAttribute: "http.route", Exact: new("/healthz")},
	)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, rules)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(150), res.Dropped)
	assert.Equal(t, int64(50), res.ProtectedDropped)
	assert.Equal(t, int64(0), res.PartialTraces)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonProtectedDropped, res.Reason)
}

// TestRun_Traces_SkippedSpansOfAProtectedNamespace counts the spans of a skipped trace in a
// protected namespace as protected.
func TestRun_Traces_SkippedSpansOfAProtectedNamespace(t *testing.T) {
	huge := orderTrace(999, "")
	huge[1].attrs["filler"] = strings.Repeat("z", ottlrun.MaxInputBytes)
	for i := range huge {
		huge[i].namespace = "payments"
	}
	traces := buildSpans(append(probeTraces(5, 1), huge...)...)
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{Namespaces: []string{"payments"}})
	require.NoError(t, err)

	res := Run(context.Background(), tracePolicy(spanName("GET /healthz")), intake.Sample{Traces: traces}, rules)

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(3), res.Skipped)
	assert.Equal(t, int64(3), res.SkippedProtected)
}
