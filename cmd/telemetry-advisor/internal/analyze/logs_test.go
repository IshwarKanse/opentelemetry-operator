// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/faceair/drain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// defaultRules are the protection rules of an advisor that leaves spec.protect to its CRD
// defaults.
func defaultRules(t *testing.T) protect.Rules {
	t.Helper()
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{
		MinSeverity:  "WARN",
		BodyPatterns: []string{"(?i)(error|fail|panic|exception|fatal|warn)"},
	})
	require.NoError(t, err)
	return rules
}

// readFixture reads OTLP/JSON logs from the testdata directory.
func readFixture(t *testing.T, name string) plog.Logs {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", name))
	require.NoError(t, err)
	logs, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(data)
	require.NoError(t, err)
	return logs
}

// rec is a log record for tests.
type rec struct {
	namespace, container string
	sevText              string
	sevNum               plog.SeverityNumber
	body                 string
}

// buildLogs returns logs with one resource per record, in the order given.
func buildLogs(records ...rec) plog.Logs {
	logs := plog.NewLogs()
	for _, r := range records {
		rl := logs.ResourceLogs().AppendEmpty()
		if r.namespace != "" {
			rl.Resource().Attributes().PutStr("k8s.namespace.name", r.namespace)
		}
		if r.container != "" {
			rl.Resource().Attributes().PutStr("k8s.container.name", r.container)
		}
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetSeverityText(r.sevText)
		lr.SetSeverityNumber(r.sevNum)
		lr.Body().SetStr(r.body)
	}
	return logs
}

func repeat(n int, f func(i int) rec) []rec {
	out := make([]rec, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

func forEachRecord(logs plog.Logs, f func(res pcommon.Resource, lr plog.LogRecord)) {
	for _, rl := range logs.ResourceLogs().All() {
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				f(rl.Resource(), lr)
			}
		}
	}
}

// matches evaluates matchers against a log record as a TelemetryPolicy does: all of them
// must match. It supports the fields and match keys that the advisor uses.
func matches(t *testing.T, matchers []v1alpha1.Matcher, res pcommon.Resource, lr plog.LogRecord) bool {
	t.Helper()
	for _, m := range matchers {
		var value string
		var present bool
		switch {
		case m.ResourceAttribute != "":
			v, ok := res.Attributes().Get(m.ResourceAttribute)
			value, present = v.AsString(), ok
		case m.LogAttribute != "":
			v, ok := lr.Attributes().Get(m.LogAttribute)
			value, present = v.AsString(), ok
		case m.LogField == "body":
			value, present = lr.Body().AsString(), true
		case m.LogField == "severity_text":
			value, present = lr.SeverityText(), true
		default:
			t.Fatalf("unsupported matcher field: %+v", m)
		}
		var ok bool
		switch {
		case m.Exact != nil:
			ok = present && (value == *m.Exact || (m.CaseInsensitive && strings.EqualFold(value, *m.Exact)))
		case m.Regex != nil:
			pattern := *m.Regex
			if m.CaseInsensitive {
				pattern = "(?i)" + pattern
			}
			ok = present && regexp.MustCompile(pattern).MatchString(value)
		default:
			t.Fatalf("unsupported match key: %+v", m)
		}
		if ok == m.Negate {
			return false
		}
	}
	return true
}

func TestLogs_FindsProbePattern(t *testing.T) {
	logs := readFixture(t, "logs-probe.json")

	findings := Logs(logs, defaultRules(t))

	require.NotEmpty(t, findings)
	for _, f := range findings {
		t.Logf("%-8s %3d%% %4d records %6d bytes %s %q %s", f.Kind, f.SharePercent, f.Records, f.Bytes, f.Fingerprint, f.Title, *f.Match[len(f.Match)-1].Regex)
	}
	first := findings[0]
	assert.Equal(t, SignalLogs, first.Signal)
	assert.Equal(t, KindProbe, first.Kind)
	assert.GreaterOrEqual(t, first.SharePercent, 50)
	assert.Equal(t, 600, first.Records)
	assert.True(t, first.HasSeverity)
	assert.Regexp(t, `^[0-9a-f]{12}$`, first.Fingerprint)
	assert.LessOrEqual(t, len(first.Samples), 3)
	assert.NotEmpty(t, first.Samples)
	for _, sample := range first.Samples {
		assert.Contains(t, sample, "kube-probe")
	}

	// Namespace and container exact, then the body.
	require.Len(t, first.Match, 3)
	assert.Equal(t, "k8s.namespace.name", first.Match[0].ResourceAttribute)
	assert.Equal(t, "ingress-nginx", *first.Match[0].Exact)
	assert.Equal(t, "k8s.container.name", first.Match[1].ResourceAttribute)
	assert.Equal(t, "controller", *first.Match[1].Exact)
	assert.Equal(t, "body", first.Match[2].LogField)
	require.NotNil(t, first.Match[2].Regex)
	assert.True(t, strings.HasPrefix(*first.Match[2].Regex, "^"))
	for _, m := range first.Match {
		assert.False(t, m.Negate)
		assert.False(t, m.CaseInsensitive)
	}

	// The match selects every probe line and nothing else.
	probes := 0
	forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
		body := lr.Body().AsString()
		isProbe := strings.HasPrefix(body, "GET /healthz 200 ") && strings.HasSuffix(body, " kube-probe/1.31")
		if isProbe {
			probes++
		}
		assert.Equal(t, isProbe, matches(t, first.Match, res, lr), body)
	})
	assert.Equal(t, 600, probes)

	// Sorted by bytes, descending; each at least 1% of the bytes.
	assert.True(t, slices.IsSortedFunc(findings, func(a, b Finding) int { return int(b.Bytes - a.Bytes) }))
	for _, f := range findings {
		assert.GreaterOrEqual(t, f.SharePercent, 1)
	}
}

func TestLogs_NeverReturnsProtected(t *testing.T) {
	logs := readFixture(t, "logs-protected.json")
	rules := defaultRules(t)

	findings := Logs(logs, rules)

	// The unprotected 10% still make a finding, whose share counts the protected records.
	require.NotEmpty(t, findings)
	assert.Equal(t, 10, findings[0].Records)
	assert.Less(t, findings[0].SharePercent, 20)

	errors := 0
	forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
		if lr.SeverityText() != "ERROR" {
			return
		}
		errors++
		for _, f := range findings {
			assert.False(t, matches(t, f.Match, res, lr), "%s matches %q", f.Title, lr.Body().AsString())
			withExclusions := append(slices.Clone(f.Match), rules.Exclusions(f.HasSeverity)...)
			assert.False(t, matches(t, withExclusions, res, lr))
			assert.NotContains(t, f.Samples, lr.Body().AsString())
		}
	})
	assert.Equal(t, 90, errors)
}

func TestLogs_SkipsProtectedRecords(t *testing.T) {
	// The same template at INFO and at ERROR: only the INFO records are counted.
	var records []rec
	for i := range 40 {
		records = append(records,
			rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("order %d processed", i)},
			rec{namespace: "shop", container: "api", sevText: "ERROR", sevNum: plog.SeverityNumberError, body: fmt.Sprintf("order %d processed", i)},
			// No severity, and the body is protected by a pattern.
			rec{namespace: "shop", container: "api", body: fmt.Sprintf("order %d failed", i)},
		)
	}

	findings := Logs(buildLogs(records...), defaultRules(t))

	require.Len(t, findings, 1)
	assert.Equal(t, 40, findings[0].Records)
	assert.True(t, findings[0].HasSeverity)
	for _, sample := range findings[0].Samples {
		assert.Contains(t, sample, "processed")
	}
}

func TestLogs_Kinds(t *testing.T) {
	var records []rec
	records = append(records, repeat(50, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "DEBUG", sevNum: plog.SeverityNumberDebug, body: fmt.Sprintf("cache miss for key user-%d", i)}
	})...)
	// 70 of the 130 INFO records: more than half of the group.
	records = append(records, repeat(70, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("processed order %d in %dms", i, i%7)}
	})...)
	records = append(records, repeat(30, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("sent confirmation to customer %d", i)}
	})...)
	records = append(records, repeat(30, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("GET /readyz 200 0.00%ds", i%10)}
	})...)

	findings := Logs(buildLogs(records...), defaultRules(t))

	kinds := map[string]string{}
	for _, f := range findings {
		kinds[f.Samples[0]] = f.Kind
	}
	assert.Equal(t, map[string]string{
		"cache miss for key user-0":       KindDebug,
		"processed order 0 in 0ms":        KindRepeated,
		"sent confirmation to customer 0": KindPattern,
		"GET /readyz 200 0.000s":          KindProbe,
	}, kinds)
}

func TestLogs_SharesAndBytes(t *testing.T) {
	records := repeat(300, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("processed order %d", i)}
	})
	// A pattern under 1% of the bytes is not a finding.
	records = append(records, rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "started"})
	// Protected records count in the total.
	records = append(records, repeat(100, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "WARN", sevNum: plog.SeverityNumberWarn, body: fmt.Sprintf("slow order %d", i)}
	})...)
	logs := buildLogs(records...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	f := findings[0]
	var total, own int64
	forEachRecord(logs, func(_ pcommon.Resource, lr plog.LogRecord) {
		size := oneRecordSize(t, lr)
		total += size
		if strings.HasPrefix(lr.Body().AsString(), "processed order ") {
			own += size
		}
	})
	assert.Equal(t, own, f.Bytes)
	assert.Equal(t, 300, f.Records)
	assert.Equal(t, int(own*100/total), f.SharePercent)
	assert.Less(t, f.SharePercent, 100)
}

// oneRecordSize is the OTLP size of a log record on its own, without resource or scope attributes.
func oneRecordSize(t *testing.T, lr plog.LogRecord) int64 {
	t.Helper()
	logs := plog.NewLogs()
	lr.CopyTo(logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty())
	return int64((&plog.ProtoMarshaler{}).LogsSize(logs))
}

func TestLogs_RecordSizeIgnoresResource(t *testing.T) {
	plain := buildLogs(repeat(10, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("processed order %d", i)}
	})...)
	heavy := buildLogs(repeat(10, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("processed order %d", i)}
	})...)
	for _, rl := range heavy.ResourceLogs().All() {
		rl.Resource().Attributes().PutStr("k8s.pod.uid", strings.Repeat("u", 200))
		rl.ScopeLogs().At(0).Scope().SetName(strings.Repeat("s", 200))
	}

	assert.Equal(t, Logs(plain, defaultRules(t))[0].Bytes, Logs(heavy, defaultRules(t))[0].Bytes)
}

func TestLogs_Samples(t *testing.T) {
	long := strings.Repeat("é", 400)
	logs := buildLogs(repeat(5, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("événement %d %s", i, long)}
	})...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	samples := findings[0].Samples
	require.Len(t, samples, 3)
	for i, sample := range samples {
		assert.True(t, utf8.ValidString(sample))
		assert.Equal(t, 300, utf8.RuneCountInString(sample))
		// The first three in arrival order.
		assert.True(t, strings.HasPrefix(sample, fmt.Sprintf("événement %d é", i)), sample)
	}
}

func TestLogs_DropsClusterWhoseRegexMissesItsRecords(t *testing.T) {
	// Drain trims the body before it tokenizes, so a template of indented lines does not match
	// them from the start.
	indented := buildLogs(repeat(20, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("    at com.example.Handler.handle(Handler.java:%d)", i)}
	})...)
	assert.Empty(t, Logs(indented, defaultRules(t)))

	// A wildcard does not span a line break.
	multiline := buildLogs(repeat(20, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("request done id=%d\nstatus=%d ok", i, i)}
	})...)
	assert.Empty(t, Logs(multiline, defaultRules(t)))

	// The same lines without the indent are a finding.
	flush := buildLogs(repeat(20, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("at com.example.Handler.handle(Handler.java:%d)", i)}
	})...)
	assert.Len(t, Logs(flush, defaultRules(t)), 1)
}

func TestLogs_DropsTemplateWithoutLiteral(t *testing.T) {
	// Empty and blank bodies have the template "", whose regex "^" would match every body.
	logs := buildLogs(repeat(20, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: strings.Repeat(" ", i%3)}
	})...)

	assert.Empty(t, Logs(logs, defaultRules(t)))
}

func TestLogs_MatchWithoutNamespaceOrContainer(t *testing.T) {
	// A severity number without text falls in the group with no severity text.
	logs := buildLogs(repeat(20, func(i int) rec {
		return rec{sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("tick %d", i)}
	})...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	f := findings[0]
	assert.False(t, f.HasSeverity)
	require.Len(t, f.Match, 1)
	assert.Equal(t, "body", f.Match[0].LogField)
	assert.Equal(t, `^tick .*?`, *f.Match[0].Regex)
	assert.Equal(t, fingerprint(SignalLogs, "", "", "tick <*>"), f.Fingerprint)

	// A namespace without a container.
	logs = buildLogs(repeat(20, func(i int) rec {
		return rec{namespace: "shop", sevText: "INFO", body: fmt.Sprintf("tick %d", i)}
	})...)
	findings = Logs(logs, defaultRules(t))
	require.Len(t, findings, 1)
	require.Len(t, findings[0].Match, 2)
	assert.Equal(t, "k8s.namespace.name", findings[0].Match[0].ResourceAttribute)
	assert.Equal(t, "body", findings[0].Match[1].LogField)
}

func TestLogs_GroupsByNamespaceContainerAndSeverity(t *testing.T) {
	var records []rec
	for i := range 20 {
		for _, r := range []rec{
			{namespace: "shop", container: "api", sevText: "INFO"},
			{namespace: "shop", container: "worker", sevText: "INFO"},
			{namespace: "billing", container: "api", sevText: "INFO"},
			{namespace: "shop", container: "api", sevText: "info"},
		} {
			r.body = fmt.Sprintf("tick %d", i)
			records = append(records, r)
		}
	}

	findings := Logs(buildLogs(records...), defaultRules(t))

	require.Len(t, findings, 4)
	fingerprints := map[string]bool{}
	for _, f := range findings {
		assert.Equal(t, 20, f.Records)
		assert.Equal(t, 25, f.SharePercent)
		fingerprints[f.Fingerprint] = true
	}
	// The severity text is not part of the fingerprint.
	assert.Len(t, fingerprints, 3)
}

func TestLogs_Deterministic(t *testing.T) {
	logs := readFixture(t, "logs-probe.json")
	rules := defaultRules(t)

	first := Logs(logs, rules)
	for range 5 {
		assert.Equal(t, first, Logs(logs, rules))
	}
}

func TestLogs_Empty(t *testing.T) {
	assert.Empty(t, Logs(plog.NewLogs(), defaultRules(t)))
}

func TestClusterTemplate(t *testing.T) {
	d := drain.New(drainConfig())
	c := d.Train("GET /healthz 200 0.001s kube-probe/1.31")
	d.Train("GET /healthz 200 0.002s kube-probe/1.31")

	assert.Equal(t, "GET /healthz 200 <*> kube-probe/1.31", clusterTemplate(c))
}

func TestDrainConfig_KeepsNearMissesApart(t *testing.T) {
	// A request line shares two of five tokens with a probe line: the method and the status.
	d := drain.New(drainConfig())
	probe := d.Train("GET /healthz 200 0.001s kube-probe/1.31")
	d.Train("GET /healthz 200 0.002s kube-probe/1.31")
	request := d.Train("GET /api/v1/orders/7 200 0.013s Mozilla/5.0")

	assert.NotSame(t, probe, request)
	assert.Equal(t, "GET /healthz 200 <*> kube-probe/1.31", clusterTemplate(probe))
}
