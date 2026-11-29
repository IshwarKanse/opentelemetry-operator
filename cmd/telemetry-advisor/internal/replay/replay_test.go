// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package replay

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/candidate"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/ottlrun"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// The tests in this package do not run in parallel: ottlrun runs one pass at a time and a caller
// waits at most a few seconds for its turn.

func defaultRules(t *testing.T) protect.Rules {
	t.Helper()
	r, err := protect.FromSpec(v1alpha1.AdvisorProtect{})
	require.NoError(t, err)
	return r
}

// readProbeFixture reads the OTLP/JSON logs of the shared probe fixture: 1000 records of one
// workload, 600 of them health probe lines, 10 ERROR and 20 WARN.
func readProbeFixture(t *testing.T) plog.Logs {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "logs-probe.json"))
	require.NoError(t, err)
	logs, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(data)
	require.NoError(t, err)
	return logs
}

// logPolicy returns a log policy, without exclusions, that drops the records its matchers select.
func logPolicy(matchers ...v1alpha1.Matcher) v1alpha1.TelemetryPolicy {
	return v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-policy", Namespace: "observability"},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "gw"}},
			Policy: v1alpha1.PolicySpec{
				ID:   "test-policy",
				Name: "Test policy",
				Log:  &v1alpha1.LogTarget{Match: matchers, Keep: "none"},
			},
		},
	}
}

// record is a log record of a test sample.
type record struct {
	namespace, scope, severity, body string
}

// sample builds logs with one resource per namespace and one scope per scope name, in the order
// the records first name them.
func sample(records ...record) plog.Logs {
	logs := plog.NewLogs()
	resources := map[string]plog.ResourceLogs{}
	scopes := map[string]plog.ScopeLogs{}
	for _, r := range records {
		rl, ok := resources[r.namespace]
		if !ok {
			rl = logs.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("k8s.namespace.name", r.namespace)
			resources[r.namespace] = rl
		}
		key := r.namespace + "\x00" + r.scope
		sl, ok := scopes[key]
		if !ok {
			sl = rl.ScopeLogs().AppendEmpty()
			sl.Scope().SetName("test")
			if r.scope != "" {
				sl.Scope().Attributes().PutStr("library", r.scope)
			}
			scopes[key] = sl
		}
		lr := sl.LogRecords().AppendEmpty()
		lr.Body().SetStr(r.body)
		if r.severity != "" {
			lr.SetSeverityText(r.severity)
			lr.SetSeverityNumber(map[string]plog.SeverityNumber{"INFO": plog.SeverityNumberInfo, "ERROR": plog.SeverityNumberError}[r.severity])
		}
	}
	return logs
}

func TestRun_DropsOnlyTheMatch(t *testing.T) {
	logs := readProbeFixture(t)
	rules := defaultRules(t)
	findings := analyze.Logs(logs, rules)
	require.NotEmpty(t, findings)
	finding := findings[0]
	require.Equal(t, analyze.KindProbe, finding.Kind)
	require.Equal(t, 600, finding.Records)
	policy := candidate.Policy(finding, "gw", "observability", rules)
	manifest, err := candidate.Manifest(policy, policy.Name)
	require.NoError(t, err)
	t.Logf("candidate for %q:\n%s", finding.Title, manifest)

	res := Run(context.Background(), policy, intake.Sample{Logs: logs}, rules)
	t.Logf("result: %+v", res)

	assert.Equal(t, int64(1000), res.RecordsIn)
	assert.Equal(t, int64(600), res.Dropped)
	assert.Equal(t, int64(400), res.Kept)
	assert.Equal(t, int64(0), res.ProtectedDropped)
	assert.Equal(t, int64(0), res.OrphanedSpans)
	assert.Equal(t, int64(0), res.Skipped)
	assert.Equal(t, ottlrun.EngineVersion, res.EngineVersion)
	assert.True(t, res.Accepted)
	assert.Empty(t, res.Reason)
	assert.Empty(t, res.Message)
}

func TestRun_RejectsWhenProtectedRecordWouldDrop(t *testing.T) {
	logs := readProbeFixture(t)
	// Every record of the workload, with no exclusions: its 10 ERROR and 20 WARN records are protected.
	policy := logPolicy(v1alpha1.Matcher{ResourceAttribute: "k8s.namespace.name", Exact: new("ingress-nginx")})

	res := Run(context.Background(), policy, intake.Sample{Logs: logs}, defaultRules(t))

	assert.Equal(t, int64(1000), res.RecordsIn)
	assert.Equal(t, int64(1000), res.Dropped)
	assert.Equal(t, int64(0), res.Kept)
	assert.Equal(t, int64(30), res.ProtectedDropped)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonProtectedDropped, res.Reason)
}

func TestRun_ProtectedDroppedCountsOnlyProtectedRecords(t *testing.T) {
	logs := sample(
		record{namespace: "shop", severity: "INFO", body: "served /cart"},
		record{namespace: "shop", severity: "ERROR", body: "served /cart failed"},
		record{namespace: "shop", severity: "INFO", body: "served /checkout"},
	)
	policy := logPolicy(v1alpha1.Matcher{LogField: "body", StartsWith: new("served /cart")})

	res := Run(context.Background(), policy, intake.Sample{Logs: logs}, defaultRules(t))

	assert.Equal(t, int64(2), res.Dropped)
	assert.Equal(t, int64(1), res.Kept)
	assert.Equal(t, int64(1), res.ProtectedDropped)
	assert.Equal(t, ReasonProtectedDropped, res.Reason)
}

func TestRun_ChunksLargeSamples(t *testing.T) {
	const records = 12_000
	filler := strings.Repeat("x", 300)
	all := make([]record, 0, records)
	for i := range records {
		r := record{namespace: fmt.Sprintf("ns-%d", i%7), scope: fmt.Sprintf("lib-%d", i%3), severity: "INFO"}
		if i%2 == 0 {
			r.body = fmt.Sprintf("probe %d %s", i, filler)
		} else {
			r.body = fmt.Sprintf("request %d %s", i, filler)
		}
		all = append(all, r)
	}
	logs := sample(all...)
	doc, err := (&plog.JSONMarshaler{}).MarshalLogs(logs)
	require.NoError(t, err)
	require.Greater(t, len(doc), 3<<20, "the sample must be over 3 MiB of OTLP JSON")

	res := Run(context.Background(), logPolicy(v1alpha1.Matcher{LogField: "body", StartsWith: new("probe ")}), intake.Sample{Logs: logs}, defaultRules(t))
	t.Logf("result: %+v", res)

	assert.NotEqual(t, ReasonEngineError, res.Reason, res.Message)
	assert.Equal(t, int64(records), res.RecordsIn)
	assert.Equal(t, int64(records/2), res.Dropped)
	assert.Equal(t, int64(records/2), res.Kept)
	assert.Equal(t, int64(0), res.Skipped)
	assert.True(t, res.Accepted)
}

func TestChunks_StayWithinTheLimitAndKeepResourceAndScope(t *testing.T) {
	const records = 2_000
	all := make([]record, 0, records)
	for i := range records {
		all = append(all, record{namespace: fmt.Sprintf("ns-%d", i%5), scope: fmt.Sprintf("lib-%d", i%2), body: fmt.Sprintf("line %d %s", i, strings.Repeat("y", 200))})
	}
	logs := sample(all...)
	const limit = 64 << 10

	var total, chunks int
	skipped, err := forEachChunk(logs, defaultRules(t), limit, func(c chunk) bool {
		chunks++
		assert.LessOrEqual(t, len(c.doc), limit)
		got, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(c.doc)
		require.NoError(t, err)
		assert.Equal(t, c.records, got.LogRecordCount())
		total += got.LogRecordCount()
		for i := range got.ResourceLogs().Len() {
			rl := got.ResourceLogs().At(i)
			namespace, ok := rl.Resource().Attributes().Get("k8s.namespace.name")
			require.True(t, ok)
			for j := range rl.ScopeLogs().Len() {
				sl := rl.ScopeLogs().At(j)
				library, ok := sl.Scope().Attributes().Get("library")
				require.True(t, ok)
				assert.Equal(t, "test", sl.Scope().Name())
				for k := range sl.LogRecords().Len() {
					var n int
					_, err := fmt.Sscanf(sl.LogRecords().At(k).Body().Str(), "line %d", &n)
					require.NoError(t, err)
					assert.Equal(t, fmt.Sprintf("ns-%d", n%5), namespace.Str())
					assert.Equal(t, fmt.Sprintf("lib-%d", n%2), library.Str())
				}
			}
		}
		return true
	})
	require.NoError(t, err)
	assert.Equal(t, int64(0), skipped)
	assert.Equal(t, records, total)
	assert.Greater(t, chunks, 5)
}

func TestRun_SkipsARecordLargerThanTheLimit(t *testing.T) {
	logs := sample(
		record{namespace: "shop", severity: "INFO", body: "probe small"},
		record{namespace: "shop", severity: "INFO", body: "probe " + strings.Repeat("z", ottlrun.MaxInputBytes)},
		record{namespace: "shop", severity: "INFO", body: "request small"},
	)

	res := Run(context.Background(), logPolicy(v1alpha1.Matcher{LogField: "body", StartsWith: new("probe ")}), intake.Sample{Logs: logs}, defaultRules(t))

	assert.NotEqual(t, ReasonEngineError, res.Reason, res.Message)
	assert.Equal(t, int64(1), res.Skipped)
	assert.Equal(t, int64(2), res.RecordsIn)
	assert.Equal(t, int64(1), res.Dropped)
	assert.Equal(t, int64(1), res.Kept)
	assert.True(t, res.Accepted)
}

func TestRun_NothingDropped(t *testing.T) {
	logs := readProbeFixture(t)
	policy := logPolicy(v1alpha1.Matcher{LogField: "body", Regex: new("^no such line$")})

	res := Run(context.Background(), policy, intake.Sample{Logs: logs}, defaultRules(t))

	assert.Equal(t, int64(1000), res.RecordsIn)
	assert.Equal(t, int64(0), res.Dropped)
	assert.Equal(t, int64(1000), res.Kept)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonNothingDropped, res.Reason)
}

func TestRun_EmptySampleDropsNothing(t *testing.T) {
	res := Run(context.Background(), logPolicy(v1alpha1.Matcher{LogField: "body", Contains: new("x")}), intake.Sample{Logs: plog.NewLogs()}, defaultRules(t))

	assert.Equal(t, int64(0), res.RecordsIn)
	assert.False(t, res.Accepted)
	assert.Equal(t, ReasonNothingDropped, res.Reason)
}

// TestRun_ScopeAndResourceMatchers runs a scope-only and a resource and scope policy through the
// real filter processor.
func TestRun_ScopeAndResourceMatchers(t *testing.T) {
	logs := sample(
		record{namespace: "a", scope: "noisy", severity: "INFO", body: "one"},
		record{namespace: "a", scope: "noisy", severity: "INFO", body: "two"},
		record{namespace: "a", scope: "quiet", severity: "INFO", body: "three"},
		record{namespace: "b", scope: "noisy", severity: "INFO", body: "four"},
		record{namespace: "b", scope: "quiet", severity: "INFO", body: "five"},
	)
	scope := v1alpha1.Matcher{ScopeAttribute: "library", Exact: new("noisy")}
	resource := v1alpha1.Matcher{ResourceAttribute: "k8s.namespace.name", Exact: new("a")}

	for name, tc := range map[string]struct {
		policy      v1alpha1.TelemetryPolicy
		wantDropped int64
	}{
		"scope only":         {policy: logPolicy(scope), wantDropped: 3},
		"resource and scope": {policy: logPolicy(resource, scope), wantDropped: 2},
	} {
		t.Run(name, func(t *testing.T) {
			res := Run(context.Background(), tc.policy, intake.Sample{Logs: logs}, defaultRules(t))

			assert.NotEqual(t, ReasonEngineError, res.Reason, res.Message)
			assert.Equal(t, int64(5), res.RecordsIn)
			assert.Equal(t, tc.wantDropped, res.Dropped)
			assert.Equal(t, 5-tc.wantDropped, res.Kept)
			assert.True(t, res.Accepted)
		})
	}
}

// TestRun_DollarSignsMatchLikeGo proves that matcher values reach the filter processor as the
// renderer wrote them: a "$" is not taken for an end of line, "$$" is not turned into "$", and
// "${x}" is not taken for a reference to expand.
func TestRun_DollarSignsMatchLikeGo(t *testing.T) {
	bodies := []string{"foo", "barfoo", "foo bar", "price $$5", "price $$5", "price $5", "${x}", "${x}", "set ${x} now", "set $x now"}
	logs := plog.NewLogs()
	records := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	for _, body := range bodies {
		records.AppendEmpty().Body().SetStr(body)
	}

	for name, tc := range map[string]struct {
		matcher v1alpha1.Matcher
		matches func(string) bool
	}{
		"regex foo$":      {matcher: v1alpha1.Matcher{LogField: "body", Regex: new("foo$")}, matches: regexp.MustCompile("foo$").MatchString},
		"regex price $$5": {matcher: v1alpha1.Matcher{LogField: "body", Regex: new(`^price \$\$5$`)}, matches: regexp.MustCompile(`^price \$\$5$`).MatchString},
		"exact price $$5": {matcher: v1alpha1.Matcher{LogField: "body", Exact: new("price $$5")}, matches: func(s string) bool { return s == "price $$5" }},
		"exact ${x}":      {matcher: v1alpha1.Matcher{LogField: "body", Exact: new("${x}")}, matches: func(s string) bool { return s == "${x}" }},
		"contains ${x}":   {matcher: v1alpha1.Matcher{LogField: "body", Contains: new("${x}")}, matches: func(s string) bool { return strings.Contains(s, "${x}") }},
	} {
		t.Run(name, func(t *testing.T) {
			var want int64
			for _, body := range bodies {
				if tc.matches(body) {
					want++
				}
			}
			require.Positive(t, want)

			res := Run(context.Background(), logPolicy(tc.matcher), intake.Sample{Logs: logs}, defaultRules(t))

			assert.NotEqual(t, ReasonEngineError, res.Reason, res.Message)
			assert.Equal(t, want, res.Dropped)
			assert.Equal(t, int64(len(bodies))-want, res.Kept)
		})
	}
}

func TestRun_DoesNotChangeTheSample(t *testing.T) {
	logs := readProbeFixture(t)
	before, err := (&plog.JSONMarshaler{}).MarshalLogs(logs)
	require.NoError(t, err)

	Run(context.Background(), logPolicy(v1alpha1.Matcher{LogField: "body", Contains: new("healthz")}), intake.Sample{Logs: logs}, defaultRules(t))

	after, err := (&plog.JSONMarshaler{}).MarshalLogs(logs)
	require.NoError(t, err)
	assert.JSONEq(t, string(before), string(after))
}

func TestRun_EngineErrors(t *testing.T) {
	logs := readProbeFixture(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	trace := logPolicy()
	trace.Spec.Policy.Log = nil
	trace.Spec.Policy.Trace = &v1alpha1.TraceTarget{
		Match: []v1alpha1.Matcher{{TraceField: "name", Exact: new("GET /healthz")}},
		Keep:  &v1alpha1.TraceKeep{Percentage: 0},
	}
	unrenderable := logPolicy(v1alpha1.Matcher{LogField: "body", Contains: new("healthz")})
	unrenderable.Spec.Policy.Log.Keep = "10%"

	for name, tc := range map[string]struct {
		ctx    context.Context
		policy v1alpha1.TelemetryPolicy
		want   string
	}{
		"cancelled":    {ctx: cancelled, policy: logPolicy(v1alpha1.Matcher{LogField: "body", Contains: new("healthz")}), want: "cancel"},
		"trace":        {ctx: context.Background(), policy: trace, want: "not implemented"},
		"unrenderable": {ctx: context.Background(), policy: unrenderable, want: "render"},
	} {
		t.Run(name, func(t *testing.T) {
			res := Run(tc.ctx, tc.policy, intake.Sample{Logs: logs}, defaultRules(t))

			assert.False(t, res.Accepted)
			assert.Equal(t, ReasonEngineError, res.Reason)
			assert.Contains(t, res.Message, tc.want)
			assert.NotContains(t, res.Message, "kube-probe", "the message never holds sample content")
			assert.Equal(t, ottlrun.EngineVersion, res.EngineVersion)
		})
	}
}
