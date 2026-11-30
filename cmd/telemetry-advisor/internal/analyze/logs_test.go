// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/faceair/drain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/replay"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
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

// matches evaluates matchers against a log record as the rendered TelemetryPolicy does
// (internal/telemetrypolicy/render.go): all of them must match; an absent attribute is nil, so
// exact and regex do not match it and exists does not; severity_text is always set, "" when
// empty. It supports the fields and match keys that the advisor uses.
func matches(t *testing.T, matchers []v1alpha1.Matcher, res pcommon.Resource, lr plog.LogRecord) bool {
	t.Helper()
	for _, m := range matchers {
		var value string
		var present bool
		switch {
		case m.ResourceAttribute != "":
			if v, ok := res.Attributes().Get(m.ResourceAttribute); ok {
				value, present = v.AsString(), true
			}
		case m.LogAttribute != "":
			if v, ok := lr.Attributes().Get(m.LogAttribute); ok {
				value, present = v.AsString(), true
			}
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
		case m.Exists != nil && *m.Exists:
			ok = present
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

	// Namespace and container exact, a severity text present, then the body.
	require.Len(t, first.Match, 4)
	assert.Equal(t, "k8s.namespace.name", first.Match[0].ResourceAttribute)
	assert.Equal(t, "ingress-nginx", *first.Match[0].Exact)
	assert.Equal(t, "k8s.container.name", first.Match[1].ResourceAttribute)
	assert.Equal(t, "controller", *first.Match[1].Exact)
	assert.Equal(t, v1alpha1.Matcher{LogField: "severity_text", Regex: new("^(INFO)$"), CaseInsensitive: true}, first.Match[2])
	assert.Equal(t, "body", first.Match[3].LogField)
	require.NotNil(t, first.Match[3].Regex)
	assert.True(t, strings.HasPrefix(*first.Match[3].Regex, "^"))
	for _, m := range first.Match {
		assert.False(t, m.Negate)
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
			rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("order %d processed", 1000+i)},
			rec{namespace: "shop", container: "api", sevText: "ERROR", sevNum: plog.SeverityNumberError, body: fmt.Sprintf("order %d processed", 1000+i)},
			// No severity, and the body is protected by a pattern.
			rec{namespace: "shop", container: "api", body: fmt.Sprintf("order %d failed", 1000+i)},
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
	// One group: the records of shop/api that have a severity text, 230 of them.
	var records []rec
	records = append(records, repeat(50, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "DEBUG", sevNum: plog.SeverityNumberDebug, body: fmt.Sprintf("cache miss for key user-%d", i)}
	})...)
	// 120 of the 230: more than half of the group.
	records = append(records, repeat(120, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("processed order %d in %dms", 1000+i, i%7)}
	})...)
	records = append(records, repeat(30, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("sent confirmation to customer %d", 1000+i)}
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
		"cache miss for key user-0":          KindDebug,
		"processed order 1000 in 0ms":        KindRepeated,
		"sent confirmation to customer 1000": KindPattern,
		"GET /readyz 200 0.000s":             KindProbe,
	}, kinds)
}

func TestLogs_SharesAndBytes(t *testing.T) {
	records := repeat(300, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("processed order %d", 1000+i)}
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
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("processed order %d", 1000+i)}
	})...)
	heavy := buildLogs(repeat(10, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("processed order %d", 1000+i)}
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
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("événement %d %s", 1000+i, long)}
	})...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	samples := findings[0].Samples
	require.Len(t, samples, 3)
	for i, sample := range samples {
		assert.True(t, utf8.ValidString(sample))
		assert.Equal(t, 300, utf8.RuneCountInString(sample))
		// The first three in arrival order.
		assert.True(t, strings.HasPrefix(sample, fmt.Sprintf("événement %d é", 1000+i)), sample)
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

func TestLogs_MatchPinsTheGroup(t *testing.T) {
	// A severity number without text falls in the group with no severity text.
	logs := buildLogs(repeat(20, func(i int) rec {
		return rec{sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("tick %d", 1000+i)}
	})...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	f := findings[0]
	assert.False(t, f.HasSeverity)
	// No namespace, no container, no severity text, then the body.
	assert.Equal(t, []v1alpha1.Matcher{
		{ResourceAttribute: "k8s.namespace.name", Exists: new(true), Negate: true},
		{ResourceAttribute: "k8s.container.name", Exists: new(true), Negate: true},
		{LogField: "severity_text", Exact: new("")},
		{LogField: "body", Regex: new(`^tick \S*\s*$`)},
	}, f.Match)
	assert.Equal(t, fingerprint(SignalLogs, "", "", false, "tick <*>"), f.Fingerprint)

	// A namespace without a container, with a severity text: the texts the cluster has.
	logs = buildLogs(repeat(20, func(i int) rec {
		return rec{namespace: "shop", sevText: "INFO", body: fmt.Sprintf("tick %d", 1000+i)}
	})...)
	findings = Logs(logs, defaultRules(t))
	require.Len(t, findings, 1)
	assert.Equal(t, []v1alpha1.Matcher{
		{ResourceAttribute: "k8s.namespace.name", Exact: new("shop")},
		{ResourceAttribute: "k8s.container.name", Exists: new(true), Negate: true},
		{LogField: "severity_text", Regex: new("^(INFO)$"), CaseInsensitive: true},
		{LogField: "body", Regex: new(`^tick \S*\s*$`)},
	}, findings[0].Match)
}

func TestLogs_SeverityAllowlist(t *testing.T) {
	// One group, two clusters: the allowlist of each holds exactly its own texts, once each
	// ignoring case (the first spelling seen), sorted, and quoted.
	var records []rec
	for i, text := range []string{"INFO", "info", "Debug", "notice", "(info)", "INFO", "notice", "debug"} {
		records = append(records, rec{namespace: "shop", container: "api", sevText: text, body: fmt.Sprintf("processed order %d", 1000+i)})
	}
	for i, text := range []string{"I", "Information", "I"} {
		records = append(records, rec{namespace: "shop", container: "api", sevText: text, body: fmt.Sprintf("sent confirmation to customer %d", 1000+i)})
	}

	findings := Logs(buildLogs(records...), defaultRules(t))

	allowlists := map[string]v1alpha1.Matcher{}
	for _, f := range findings {
		require.Len(t, f.Match, 4)
		allowlists[*f.Match[3].Regex] = f.Match[2]
	}
	assert.Equal(t, map[string]v1alpha1.Matcher{
		`^processed order \S*\s*$`:               {LogField: "severity_text", Regex: new(`^(\(info\)|Debug|INFO|notice)$`), CaseInsensitive: true},
		`^sent confirmation to customer \S*\s*$`: {LogField: "severity_text", Regex: new(`^(I|Information)$`), CaseInsensitive: true},
	}, allowlists)
}

func TestLogs_SeverityAllowlistFoldsCase(t *testing.T) {
	// "ſtatus" (with U+017F, a long s) equals "Status" ignoring case, as strings.EqualFold and a
	// case-insensitive regex see it, but not by its lowercase form: it is one text.
	var records []rec
	for i, text := range []string{"Status", "ſtatus", "STATUS"} {
		records = append(records, rec{namespace: "shop", container: "api", sevText: text, body: fmt.Sprintf("processed order %d", 1000+i)})
	}

	findings := Logs(buildLogs(records...), defaultRules(t))

	require.Len(t, findings, 1)
	assert.Equal(t, v1alpha1.Matcher{LogField: "severity_text", Regex: new(`^(Status)$`), CaseInsensitive: true}, findings[0].Match[2])
}

func TestLogs_SeverityAllowlistIsCapped(t *testing.T) {
	// records returns n records of one pattern, each with its own severity text.
	records := func(n int) []rec {
		return repeat(n, func(i int) rec {
			return rec{namespace: "shop", container: "api", sevText: fmt.Sprintf("L%02d", i), body: fmt.Sprintf("processed order %d", 1000+i)}
		})
	}

	t.Run("at the cap", func(t *testing.T) {
		findings := Logs(buildLogs(records(maxSeverityTexts)...), defaultRules(t))

		require.Len(t, findings, 1)
		allowlist := *findings[0].Match[2].Regex
		assert.Equal(t, maxSeverityTexts, strings.Count(allowlist, "|")+1)
		assert.True(t, strings.HasPrefix(allowlist, "^(L00|L01|"), allowlist)
	})

	t.Run("above the cap", func(t *testing.T) {
		// So many texts name no set of levels: the pattern makes no finding (fail closed).
		assert.Empty(t, Logs(buildLogs(records(maxSeverityTexts+1)...), defaultRules(t)))
	})

	t.Run("above the cap only once layouts merge", func(t *testing.T) {
		// "user 12 logged in" and "user bob logged in" are two clusters of one template. Each has
		// fewer texts than the cap; the finding of their template would have more.
		merged := func(n int) []rec {
			var out []rec
			for i := range n {
				out = append(out,
					rec{namespace: "shop", container: "api", sevText: fmt.Sprintf("N%02d", i), body: fmt.Sprintf("user %d logged in", 1000+i)},
					rec{namespace: "shop", container: "api", sevText: fmt.Sprintf("W%02d", i), body: fmt.Sprintf("user %s logged in", []string{"bob", "alice", "carol", "dave"}[i%4])},
				)
			}
			return out
		}

		assert.Empty(t, Logs(buildLogs(merged(20)...), defaultRules(t)))

		// The control: with 16 texts in each layout, the merged finding holds the cap exactly.
		findings := Logs(buildLogs(merged(16)...), defaultRules(t))
		require.Len(t, findings, 1)
		assert.Equal(t, `^user \S* logged in\s*$`, bodyRegexOf(findings[0]))
		assert.Equal(t, maxSeverityTexts, strings.Count(*findings[0].Match[2].Regex, "|")+1)
	})
}

func TestLogs_SeverityAllowlistMustCompile(t *testing.T) {
	// A severity text that is not valid UTF-8 makes an allowlist that does not compile, which
	// the operator would reject: the pattern makes no finding, as when its body regex fails.
	records := func(sevText string) []rec {
		return repeat(20, func(i int) rec {
			return rec{namespace: "shop", container: "api", sevText: sevText, body: fmt.Sprintf("processed order %d", 1000+i)}
		})
	}

	assert.Empty(t, Logs(buildLogs(records("INFO\xff")...), defaultRules(t)))

	// The control: the same records with a valid severity text make a finding.
	findings := Logs(buildLogs(records("INFO")...), defaultRules(t))
	require.Len(t, findings, 1)
	assert.Equal(t, "^(INFO)$", *findings[0].Match[2].Regex)
}

// TestLogs_MatchAndExclusionsNeverSelectProtected checks the safety property of a finding: its
// Match with the rules' exclusions selects no protected record of the input, in its own group or
// in another one.
func TestLogs_MatchAndExclusionsNeverSelectProtected(t *testing.T) {
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{
		MinSeverity:  "WARN",
		BodyPatterns: []string{"(?i)(error|fail|panic|exception|fatal|warn)"},
		Namespaces:   []string{"payments"},
		LogTypes:     []string{"audit"},
	})
	require.NoError(t, err)

	var records []rec
	for i := range 30 {
		records = append(records,
			// shop/api without severity text: a finding "connection to <*> closed".
			rec{namespace: "shop", container: "api", body: fmt.Sprintf("connection to db-%d closed", i)},
			// shop/api with severity text: a finding "processing request <*>".
			rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("processing request %d", 1000+i)},
			// No namespace or container: a finding "tick <*>".
			rec{sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("tick %d", 1000+i)},
			// A protected namespace with lines that share the prefix.
			rec{namespace: "payments", container: "ledger", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("tick %d", 1000+i)},
		)
	}
	victims := []rec{
		// H1: the no-text finding's template at ERROR.
		{namespace: "shop", container: "api", sevText: "ERROR", sevNum: plog.SeverityNumberError, body: "connection to db-7 closed unexpectedly"},
		// H2: the text finding's template without severity, protected by a body pattern.
		{namespace: "shop", container: "api", body: "processing request 99 failed: timeout"},
		// H3: the no-namespace finding's template in a protected namespace.
		{namespace: "payments", container: "ledger", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "tick 5"},
		// H4: java.util.logging's SEVERE, and zap's DPANIC with no severity number.
		{namespace: "shop", container: "api", sevText: "SEVERE", sevNum: plog.SeverityNumberError, body: "processing request 42 handled with exception"},
		{namespace: "shop", container: "api", sevText: "DPANIC", body: "processing request 43"},
		// A Warning text. (A record protected only by its severity number, without text, is the
		// accepted exception: no matcher selects on the number, so it is left out here.)
		{namespace: "shop", container: "api", sevText: "Warning", body: "processing request 44"},
		// H5: severity texts that name no known level, with a high number (klog's E and W).
		{namespace: "shop", container: "api", sevText: "E", sevNum: plog.SeverityNumberError, body: "processing request 45"},
		{namespace: "shop", container: "api", sevText: "W", sevNum: plog.SeverityNumberWarn, body: "processing request 46"},
		// A protected log type, on the resource and on the record.
		{sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "tick 6"},
		{namespace: "shop", container: "api", body: "connection to db-9 closed"},
	}
	logs := buildLogs(append(records, victims...)...)
	// The last two victims carry openshift.log.type=audit.
	n := logs.ResourceLogs().Len()
	logs.ResourceLogs().At(n-2).Resource().Attributes().PutStr("openshift.log.type", "audit")
	logs.ResourceLogs().At(n-1).ScopeLogs().At(0).LogRecords().At(0).Attributes().PutStr("openshift.log.type", "audit")

	findings := Logs(logs, rules)

	// The property is not vacuous: each group makes its finding.
	regexes := map[string]bool{}
	for _, f := range findings {
		regexes[*f.Match[len(f.Match)-1].Regex] = true
	}
	for _, want := range []string{`^connection to \S* closed\s*$`, `^processing request \S*\s*$`, `^tick \S*\s*$`} {
		assert.True(t, regexes[want], "no finding %s in %v", want, regexes)
	}
	protected := 0
	forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
		if !rules.Log(res, lr) {
			return
		}
		protected++
		for _, f := range findings {
			policy := append(slices.Clone(f.Match), rules.Exclusions(f.HasSeverity)...)
			assert.False(t, matches(t, policy, res, lr), "%q selects the protected record %q (severity %q)", f.Title, lr.Body().AsString(), lr.SeverityText())
		}
	})
	// The 30 payments lines and every victim.
	assert.Equal(t, 30+len(victims), protected)

	// The policies render: the renderer accepts the group matchers.
	for _, f := range findings {
		policy := v1alpha1.TelemetryPolicy{}
		policy.Name = "finding-" + f.Fingerprint
		policy.Spec.Policy = v1alpha1.PolicySpec{
			ID:   f.Fingerprint,
			Name: f.Title,
			Log:  &v1alpha1.LogTarget{Match: append(slices.Clone(f.Match), rules.Exclusions(f.HasSeverity)...), Keep: "none"},
		}
		rendered, err := telemetrypolicy.Render(policy)
		require.NoError(t, err, f.Title)
		t.Logf("%s: %v", f.Title, rendered.Config["log_conditions"])

		// And through the real filter processor: it drops records and no protected one.
		result := replay.Run(t.Context(), policy, intake.Sample{Logs: logs}, rules)
		assert.Empty(t, result.Message, f.Title)
		assert.Positive(t, result.Dropped, f.Title)
		assert.Zero(t, result.ProtectedDropped, f.Title)
		assert.True(t, result.Accepted, "%s: %s", f.Title, result.Reason)
	}
}

// ovnACLAuditLogs returns n OVN ACL audit lines as OpenShift Logging forwards them: the resource
// attribute openshift.log.type is audit, and they have no namespace, container or severity.
func ovnACLAuditLogs(n int) plog.Logs {
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("openshift.log.type", "audit")
	records := rl.ScopeLogs().AppendEmpty().LogRecords()
	for i := range n {
		records.AppendEmpty().Body().SetStr(fmt.Sprintf(
			`2026-11-30T10:%02d:%02d.%03dZ|%05d|acl_log(ovn_pinctrl0)|INFO|name="NP:shop:Ingress", verdict=allow, severity=alert, direction=to-lport: tcp,dl_src=0a:58:0a:80:02:01,nw_src=10.128.%d.%d,nw_dst=10.129.2.26,tp_src=%d,tp_dst=8080`,
			i/60%60, i%60, i, 1000+i, i%4, i%250+1, 40000+i))
	}
	return logs
}

func TestLogs_AuditRecordsAreProtectedByDefault(t *testing.T) {
	logs := ovnACLAuditLogs(300)

	// An advisor that leaves spec.protect unset protects audit records: they make no finding.
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{})
	require.NoError(t, err)
	assert.Empty(t, Logs(logs, rules))

	// The control: with no protected log type, the same records make a finding.
	none, err := protect.FromSpec(v1alpha1.AdvisorProtect{LogTypes: []string{}})
	require.NoError(t, err)
	findings := Logs(logs, none)
	require.Len(t, findings, 1)
	assert.Equal(t, `^\S* verdict=allow, severity=alert, direction=to-lport: \S*\s*$`, bodyRegexOf(findings[0]))
	assert.Equal(t, 300, findings[0].Records)
}

// compactJSONLines returns n INFO request lines in compact JSON, as logrus writes them: no
// blank separates a field from the next, so the status and the latency are one token. With
// codes, every 20th line has status 500 and the others 200; without, the lines have no status.
func compactJSONLines(n int, codes bool) []rec {
	return repeat(n, func(i int) rec {
		status := ""
		if codes {
			status = `"status":200,`
			if i%20 == 0 {
				status = `"status":500,`
			}
		}
		return rec{
			namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo,
			body: fmt.Sprintf(`{"level":"info","msg":"request done",%s"latency":"%dms"}`, status, 5+i%40),
		}
	})
}

func TestLogs_EmbeddedCodesMakeNoFinding(t *testing.T) {
	// A wildcard over a token that holds "status":200 or "status":500 would merge the 500 lines
	// into the finding of the 200 lines, and select any other status: no finding.
	logs := buildLogs(compactJSONLines(200, true)...)
	assert.Empty(t, Logs(logs, defaultRules(t)))

	// The control: the same layout without a status makes a finding.
	findings := Logs(buildLogs(compactJSONLines(200, false)...), defaultRules(t))
	require.Len(t, findings, 1)
	assert.Equal(t, `^\{"level":"info","msg":"request \S*\s*$`, bodyRegexOf(findings[0]))
	assert.Equal(t, 200, findings[0].Records)
}

func TestHasEmbeddedCode(t *testing.T) {
	for _, tt := range []struct {
		body string
		want bool
	}{
		{body: `{"level":"info","msg":"request done","status":500,"latency":"12ms"}`, want: true},
		{body: `GET /search?q=shoes&size=50 took 12ms`, want: true},
		{body: `conn closed;code=1;reason=eof`, want: true},
		{body: `{"level":"info","msg":"request done","latency":"12ms"}`},
		// A bare small integer, or a key and a code alone in a token, is fixed: it stays literal.
		{body: `GET /healthz 200 0.002s kube-probe/1.31`},
		{body: `request done {"status":200}`},
		// No delimiter before the key.
		{body: `at Handler.java:12)`},
		{body: `status=200 path=/x`},
		// A value of four digits or more is no code.
		{body: `{"msg":"done","port":8080}`},
	} {
		assert.Equal(t, tt.want, hasEmbeddedCode([]string{tt.body}), tt.body)
	}
}

func TestLogs_ClampsShareAndBytes(t *testing.T) {
	// The subsample reads every other record, and every other record is a long line of one
	// template: scaled, it would hold more than all the bytes of the input.
	var records []rec
	for i := range MaxAnalyzedRecords {
		records = append(records,
			rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("processed order %d with a long payload %s", 10000+i, strings.Repeat("x", 200))},
			rec{namespace: "shop", container: "api", sevText: "INFO", body: "x"},
		)
	}
	logs := buildLogs(records...)
	var total int64
	forEachRecord(logs, func(_ pcommon.Resource, lr plog.LogRecord) { total += oneRecordSize(t, lr) })

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	assert.Equal(t, 100, findings[0].SharePercent)
	assert.Equal(t, total, findings[0].Bytes)
}

func TestLogs_GroupsByNamespaceContainerAndSeverityPresence(t *testing.T) {
	var records []rec
	for i := range 20 {
		for _, r := range []rec{
			{namespace: "shop", container: "api", sevText: "INFO"},
			{namespace: "shop", container: "api", sevText: "info"},
			{namespace: "shop", container: "worker", sevText: "INFO"},
			{namespace: "billing", container: "api", sevText: "INFO"},
			// A severity number without text: the group without severity text.
			{namespace: "shop", container: "api", sevNum: plog.SeverityNumberInfo},
		} {
			r.body = fmt.Sprintf("tick %d", 1000+i)
			records = append(records, r)
		}
	}

	findings := Logs(buildLogs(records...), defaultRules(t))

	type key struct {
		namespace, container string
		hasSeverity          bool
	}
	got := map[key]int{}
	fingerprints := map[string]bool{}
	for _, f := range findings {
		var namespace, container string
		for _, m := range f.Match {
			switch m.ResourceAttribute {
			case "k8s.namespace.name":
				namespace = *m.Exact
			case "k8s.container.name":
				container = *m.Exact
			}
		}
		got[key{namespace, container, f.HasSeverity}] = f.Records
		assert.Equal(t, fingerprint(SignalLogs, namespace, container, f.HasSeverity, "tick <*>"), f.Fingerprint)
		fingerprints[f.Fingerprint] = true
	}
	// INFO and info are one group; no text is another.
	assert.Equal(t, map[key]int{
		{"shop", "api", true}:    40,
		{"shop", "api", false}:   20,
		{"shop", "worker", true}: 20,
		{"billing", "api", true}: 20,
	}, got)
	assert.Len(t, fingerprints, 4)
}

func TestLogs_SameTemplateAtInfoAndDebugIsOneFinding(t *testing.T) {
	var records []rec
	for i := range 30 {
		records = append(records,
			rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("cache miss for key user-%d", i)},
			rec{namespace: "shop", container: "api", sevText: "DEBUG", sevNum: plog.SeverityNumberDebug, body: fmt.Sprintf("cache miss for key user-%d", 100+i)},
		)
	}

	findings := Logs(buildLogs(records...), defaultRules(t))

	require.Len(t, findings, 1)
	f := findings[0]
	assert.Equal(t, 60, f.Records)
	assert.Equal(t, 100, f.SharePercent)
	assert.True(t, f.HasSeverity)
	assert.Equal(t, fingerprint(SignalLogs, "shop", "api", true, "cache miss for key <*>"), f.Fingerprint)
	// Half DEBUG is not a debug finding.
	assert.Equal(t, KindRepeated, f.Kind)
}

func TestLogs_DebugKindNeedsNinetyPercent(t *testing.T) {
	logsWith := func(debug, info int) plog.Logs {
		records := repeat(debug, func(i int) rec {
			return rec{namespace: "shop", container: "api", sevText: "debug", sevNum: plog.SeverityNumberDebug, body: fmt.Sprintf("cache miss for key user-%d", i)}
		})
		records = append(records, repeat(info, func(i int) rec {
			return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: fmt.Sprintf("cache miss for key user-%d", 1000+i)}
		})...)
		return buildLogs(records...)
	}

	ninety := Logs(logsWith(18, 2), defaultRules(t))
	require.Len(t, ninety, 1)
	assert.Equal(t, KindDebug, ninety[0].Kind)
	assert.Equal(t, `Debug logs in shop/api: "cache miss for key <*>"`, ninety[0].Title)

	under := Logs(logsWith(17, 3), defaultRules(t))
	require.Len(t, under, 1)
	assert.Equal(t, KindRepeated, under[0].Kind)
}

func TestLogs_SubsampleScalesRecordsAndBytes(t *testing.T) {
	require.Equal(t, 10_000, MaxAnalyzedRecords)
	logs := buildLogs(repeat(2*MaxAnalyzedRecords, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("tick %05d", i)}
	})...)
	var size int64
	forEachRecord(logs, func(_ pcommon.Resource, lr plog.LogRecord) { size += oneRecordSize(t, lr) })

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	f := findings[0]
	// Every other record is analyzed; counts and bytes are scaled back to the whole input.
	assert.Equal(t, 2*MaxAnalyzedRecords, f.Records)
	assert.Equal(t, size, f.Bytes)
	assert.Equal(t, 100, f.SharePercent)
	// Samples come from the analyzed records.
	assert.Equal(t, []string{"tick 00000", "tick 00002", "tick 00004"}, f.Samples)
}

func TestLogs_ScaledShareAccuracy(t *testing.T) {
	// 50 000 records, 60% of them one template, in a random order; the analysis reads 10 000.
	rnd := rand.New(rand.NewPCG(1, 2))
	records := make([]rec, 50_000)
	for i := range records {
		if rnd.IntN(100) < 60 {
			records[i] = rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("processed order %d in %dms", rnd.IntN(1_000_000), rnd.IntN(1000))}
		} else {
			records[i] = rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("sent confirmation %d to customer %d of region %d", rnd.IntN(1_000_000), rnd.IntN(1_000_000), rnd.IntN(10))}
		}
	}
	logs := buildLogs(records...)
	var total, own int64
	ownRecords := 0
	forEachRecord(logs, func(_ pcommon.Resource, lr plog.LogRecord) {
		size := oneRecordSize(t, lr)
		total += size
		if strings.HasPrefix(lr.Body().AsString(), "processed order ") {
			own += size
			ownRecords++
		}
	})
	trueShare := float64(own) * 100 / float64(total)

	findings := Logs(logs, defaultRules(t))

	var f *Finding
	for i := range findings {
		if strings.HasPrefix(findings[i].Samples[0], "processed order ") {
			f = &findings[i]
		}
	}
	require.NotNil(t, f)
	t.Logf("true share %.2f%%, %d records; scaled share %d%%, %d records", trueShare, ownRecords, f.SharePercent, f.Records)
	assert.InDelta(t, trueShare, float64(f.SharePercent), 2)
	assert.InDelta(t, ownRecords, f.Records, 0.02*float64(ownRecords))
}

func TestLogs_BoundedOnDistinctLines(t *testing.T) {
	if testing.Short() {
		t.Skip("analyzes 100 000 records")
	}
	// Drain compares a line with every cluster of the same length and first word: distinct
	// lines make that quadratic, so the analysis reads a bounded subsample.
	rnd := rand.New(rand.NewPCG(3, 4))
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("k8s.namespace.name", "shop")
	rl.Resource().Attributes().PutStr("k8s.container.name", "api")
	lrs := rl.ScopeLogs().AppendEmpty().LogRecords()
	// Words of letters outside a-f, so that no token is masked as hex.
	word := func() string {
		b := make([]byte, 10)
		for i := range b {
			b[i] = byte('g' + rnd.IntN(20))
		}
		return string(b)
	}
	for range 100_000 {
		lr := lrs.AppendEmpty()
		lr.SetSeverityText("INFO")
		lr.Body().SetStr(fmt.Sprintf("event %s %s %s %s %s", word(), word(), word(), word(), word()))
	}

	start := time.Now()
	findings := Logs(logs, defaultRules(t))
	elapsed := time.Since(start)

	t.Logf("100 000 distinct lines: %d findings in %s (race detector: %v)", len(findings), elapsed, raceDetector)
	assert.Empty(t, findings)
	// The race detector slows Drain about sixfold.
	limit := 10 * time.Second
	if raceDetector {
		limit = 60 * time.Second
	}
	assert.Less(t, elapsed, limit)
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

func TestLogs_StatusCodesStayApart(t *testing.T) {
	// The same request line with status 200 and with status 500: a status code is a 3-digit
	// integer, which stays literal and is never made a wildcard, so the two are two findings, and
	// the policy of the 200 lines keeps the 500 lines. The durations and the large request
	// IDs are still masked.
	var records []rec
	for i := range 50 {
		status := 200
		if i%5 == 4 {
			status = 500
		}
		body := fmt.Sprintf("GET /x %d 0.%03ds request %d", status, i, 100000+i)
		records = append(records, rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: body})
	}
	logs := buildLogs(records...)
	rules := defaultRules(t)

	findings := Logs(logs, rules)

	byRegex := map[string]Finding{}
	for _, f := range findings {
		byRegex[*f.Match[len(f.Match)-1].Regex] = f
	}
	require.Contains(t, byRegex, `^GET /x 200 \S* request \S*\s*$`)
	require.Contains(t, byRegex, `^GET /x 500 \S* request \S*\s*$`)
	ok, failed := byRegex[`^GET /x 200 \S* request \S*\s*$`], byRegex[`^GET /x 500 \S* request \S*\s*$`]
	assert.Equal(t, 40, ok.Records)
	assert.Equal(t, 10, failed.Records)
	assert.NotEqual(t, ok.Fingerprint, failed.Fingerprint)

	policy := v1alpha1.TelemetryPolicy{}
	policy.Name = "status-200"
	policy.Spec.Policy = v1alpha1.PolicySpec{
		ID:   ok.Fingerprint,
		Name: ok.Title,
		Log:  &v1alpha1.LogTarget{Match: append(slices.Clone(ok.Match), rules.Exclusions(ok.HasSeverity)...), Keep: "none"},
	}
	result := replay.Run(t.Context(), policy, intake.Sample{Logs: logs}, rules)
	assert.Empty(t, result.Message)
	assert.Equal(t, int64(40), result.Dropped, "the 200 lines")
	assert.Equal(t, int64(10), result.Kept, "the 500 lines")
	forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
		assert.Equal(t, strings.HasPrefix(lr.Body().AsString(), "GET /x 200 "), matches(t, ok.Match, res, lr), lr.Body().AsString())
	})
}

// replayDrops replays the policy of a finding, with the rules' exclusions and Keep none, on logs,
// and returns what the processor dropped and kept.
func replayDrops(t *testing.T, f Finding, logs plog.Logs, rules protect.Rules) (dropped, kept int64) {
	t.Helper()
	policy := v1alpha1.TelemetryPolicy{}
	policy.Name = "finding-" + f.Fingerprint
	policy.Spec.Policy = v1alpha1.PolicySpec{
		ID:   f.Fingerprint,
		Name: f.Title,
		Log:  &v1alpha1.LogTarget{Match: append(slices.Clone(f.Match), rules.Exclusions(f.HasSeverity)...), Keep: "none"},
	}
	result := replay.Run(t.Context(), policy, intake.Sample{Logs: logs}, rules)
	require.Empty(t, result.Message)
	return result.Dropped, result.Kept
}

// bodyRegexOf returns the body regex of a finding.
func bodyRegexOf(f Finding) string { return *f.Match[len(f.Match)-1].Regex }

// linesOf returns logs of n records with the body line(i), in shop/api at INFO.
func linesOf(n int, line func(i int) string) []rec {
	return repeat(n, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: line(i)}
	})
}

func TestLogs_TrailingCodesStayApart(t *testing.T) {
	// A code at the end of the line: the regex is anchored at the end too, so "code 1" does not
	// select "code 137".
	for _, tt := range []struct{ name, ok, other string }{
		{name: "exit code", ok: "container exited with code 1", other: "container exited with code 137"},
		{name: "gRPC code", ok: "finished call %d with code 1", other: "finished call %d with code 14"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			line := func(format string) func(int) string {
				return func(i int) string {
					if strings.Contains(format, "%d") {
						return fmt.Sprintf(format, 100000+i)
					}
					return format
				}
			}
			records := append(linesOf(80, line(tt.ok)), linesOf(20, line(tt.other))...)
			logs := buildLogs(records...)
			rules := defaultRules(t)

			findings := Logs(logs, rules)

			require.Len(t, findings, 2)
			ok := findings[0]
			assert.Equal(t, 80, ok.Records)
			assert.True(t, strings.HasSuffix(bodyRegexOf(ok), ` 1\s*$`), bodyRegexOf(ok))
			dropped, kept := replayDrops(t, ok, logs, rules)
			assert.Equal(t, int64(80), dropped)
			assert.Equal(t, int64(20), kept)
		})
	}
}

func TestLogs_ConstantCodesAreRestored(t *testing.T) {
	// A number or hex value that is the same in every record of a cluster is put back in the
	// template, so the policy does not select the other values. Times, UUIDs and addresses
	// stay wildcards.
	for _, tt := range []struct {
		name, line, regex, other string
	}{
		{name: "sqlstate", line: "query %d done sqlstate 00000", regex: `^query \S* done sqlstate 00000\s*$`, other: "query 100001 done sqlstate 23505"},
		{name: "hresult", line: "call %d failed hr 0x00000000 ok", regex: `^call \S* failed hr 0x00000000 ok\s*$`, other: "call 100001 failed hr 0x80004005 ok"},
		{name: "duration", line: "upstream %d answered in 500s", regex: `^upstream \S* answered in 500s\s*$`, other: "upstream 100001 answered in 12ms"},
		{name: "constant date stays a wildcard", line: "job %d finished on 2026-11-29", regex: `^job \S* finished on \S*\s*$`},
		{name: "constant UUID stays a wildcard", line: "job %d of 3f9a2c1b-7d4e-4f6a-9b8c-0d1e2f3a4b5c finished", regex: `^job \S* of \S* finished\s*$`},
		{name: "constant address stays a wildcard", line: "job %d from 10.0.0.1:8080 finished", regex: `^job \S* from \S* finished\s*$`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := buildLogs(linesOf(40, func(i int) string { return fmt.Sprintf(tt.line, 100000+i) })...)

			findings := Logs(logs, defaultRules(t))

			require.Len(t, findings, 1)
			assert.Equal(t, tt.regex, bodyRegexOf(findings[0]))
			forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
				assert.True(t, matches(t, findings[0].Match, res, lr), lr.Body().AsString())
			})
			if tt.other != "" {
				assert.NotRegexp(t, tt.regex, tt.other)
			}
		})
	}

	// A value that differs within the cluster stays a wildcard.
	logs := buildLogs(linesOf(40, func(i int) string { return fmt.Sprintf("query %d done sqlstate %05d", 100000+i, i%2*23505) })...)
	findings := Logs(logs, defaultRules(t))
	require.Len(t, findings, 1)
	assert.Equal(t, `^query \S* done sqlstate \S*\s*$`, bodyRegexOf(findings[0]))
}

func TestLogs_KeyValueStatusStaysApart(t *testing.T) {
	// logfmt: a small-integer value stays literal and apart, a variable value is masked after its
	// key.
	records := append(
		linesOf(80, func(i int) string { return fmt.Sprintf("method=GET path=/x status=200 took=%dus", 1000+i) }),
		linesOf(20, func(i int) string { return fmt.Sprintf("method=GET path=/x status=500 took=%dus", 1000+i) })...)
	logs := buildLogs(records...)
	rules := defaultRules(t)

	findings := Logs(logs, rules)

	require.Len(t, findings, 2)
	ok, failed := findings[0], findings[1]
	assert.Equal(t, `^method=GET path=/x status=200 took=\S*\s*$`, bodyRegexOf(ok))
	assert.Equal(t, `^method=GET path=/x status=500 took=\S*\s*$`, bodyRegexOf(failed))
	assert.Equal(t, 80, ok.Records)
	assert.Equal(t, 20, failed.Records)
	assert.Equal(t, fingerprint(SignalLogs, "shop", "api", true, "method=GET path=/x status=200 took=<*>"), ok.Fingerprint)
	dropped, kept := replayDrops(t, ok, logs, rules)
	assert.Equal(t, int64(80), dropped)
	assert.Equal(t, int64(20), kept, "every status=500 line is kept")
}

func TestLogs_PunctuatedKeyValueStaysApart(t *testing.T) {
	// A key=value or key:value token behind leading punctuation is still classified by its
	// value: a small-integer value keeps the 200 and 500 lines apart.
	for _, tt := range []struct{ name, ok, other string }{
		{name: "parentheses", ok: "request %d done (status=200)", other: "request %d done (status=500)"},
		{name: "brackets", ok: "sync %d finished [code=1]", other: "sync %d finished [code=137]"},
		{name: "quotes", ok: `request %d done "status=200"`, other: `request %d done "status=500"`},
		{name: "brace", ok: "{status=200, id=%d}", other: "{status=500, id=%d}"},
		{name: "JSON key", ok: `{"method":"GET", "status":200, "id":%d}`, other: `{"method":"GET", "status":500, "id":%d}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			records := append(linesOf(80, func(i int) string { return fmt.Sprintf(tt.ok, 100000+i) }),
				linesOf(20, func(i int) string { return fmt.Sprintf(tt.other, 100080+i) })...)
			logs := buildLogs(records...)
			rules := defaultRules(t)

			findings := Logs(logs, rules)

			require.Len(t, findings, 2)
			ok := findings[0]
			assert.Equal(t, 80, ok.Records)
			dropped, kept := replayDrops(t, ok, logs, rules)
			assert.Equal(t, int64(80), dropped)
			assert.Equal(t, int64(20), kept, "every other-status line is kept")
		})
	}
}

func TestLogs_TimeLikeNumbersStableAcrossDays(t *testing.T) {
	// A compact date and epoch times, constant within each pass: they stay wildcards, so the
	// fingerprint does not change from one day to the next.
	pass := func(day string, epoch int64) Finding {
		logs := buildLogs(linesOf(40, func(i int) string {
			return fmt.Sprintf("job %d finished on %s at %d (%d ms)", 100000+i, day, epoch, epoch*1000)
		})...)
		findings := Logs(logs, defaultRules(t))
		require.Len(t, findings, 1)
		return findings[0]
	}

	first, second := pass("20261129", 1764412800), pass("20261130", 1764499200)

	assert.Equal(t, first.Fingerprint, second.Fingerprint)
	// A masked token is a wildcard whole, its parenthesis too.
	assert.Equal(t, `^job \S* finished on \S* at \S* \S* ms\)\s*$`, bodyRegexOf(first))
	assert.Equal(t, bodyRegexOf(first), bodyRegexOf(second))
}

// assertEachDropsItsOwn replays the policy of every finding of logs and asserts that it drops
// exactly the finding's own records, and that the findings cover all wantRecords records.
func assertEachDropsItsOwn(t *testing.T, logs plog.Logs, wantRecords int) {
	t.Helper()
	rules := defaultRules(t)
	findings := Logs(logs, rules)
	total := 0
	for _, f := range findings {
		dropped, _ := replayDrops(t, f, logs, rules)
		assert.Equal(t, int64(f.Records), dropped, "the policy of %s drops other records", bodyRegexOf(f))
		total += f.Records
	}
	assert.Equal(t, wantRecords, total, "findings: %d", len(findings))
}

func TestLogs_WildcardStaysInItsToken(t *testing.T) {
	// A wildcard is one token (\S*): a pattern of a shorter line does not select a longer one
	// with a token inserted, here status=500. The keyed-only lines, which cluster by their
	// layout, are among the cases.
	ts := func(i int) string { return fmt.Sprintf("2026-11-29T10:%02d:%02dZ", i/60, i%60) }
	for _, tt := range []struct {
		name         string
		short, other func(i int) string
	}{
		{
			name:  "keyed only",
			short: func(i int) string { return fmt.Sprintf("ts=%s took=%dus", ts(i), 1000+i) },
			other: func(i int) string { return fmt.Sprintf("ts=%s status=500 took=%dus", ts(i), 2000+i) },
		},
		{
			name:  "leading masked tokens",
			short: func(i int) string { return fmt.Sprintf("%s 10.0.0.%d took=%dus", ts(i), i%250, 1000+i) },
			other: func(i int) string { return fmt.Sprintf("%s 10.0.0.%d status=500 took=%dus", ts(i), i%250, 2000+i) },
		},
		{
			name:  "one key",
			short: func(i int) string { return fmt.Sprintf("took=%dus", 1000+i) },
			other: func(i int) string { return fmt.Sprintf("took=%dus status=500", 2000+i) },
		},
		{
			name:  "spaced JSON",
			short: func(i int) string { return fmt.Sprintf(`{"ts":%d, "took":%d}`, 1764412800+i, 1000+i) },
			other: func(i int) string { return fmt.Sprintf(`{"ts":%d, "status":500, "took":%d}`, 1764412800+i, 2000+i) },
		},
		{
			name:  "Drain tokens",
			short: func(i int) string { return fmt.Sprintf("ts=%s took=%dus done", ts(i), 1000+i) },
			other: func(i int) string { return fmt.Sprintf("ts=%s status=500 took=%dus done", ts(i), 2000+i) },
		},
		{
			name:  "leading timestamp",
			short: func(i int) string { return fmt.Sprintf("%s request done took=%dus", ts(i), 1000+i) },
			other: func(i int) string { return fmt.Sprintf("%s status=500 request done took=%dus", ts(i), 2000+i) },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := buildLogs(append(linesOf(80, tt.short), linesOf(20, tt.other)...)...)

			assertEachDropsItsOwn(t, logs, 100)
		})
	}
}

func TestLogs_KeyedOnlyLines(t *testing.T) {
	// Lines whose tokens are all key=value, fixed or masked, cluster by their layout.
	for _, tt := range []struct {
		name, regex string
		line        func(i int) string
	}{
		{name: "brace", line: func(i int) string { return fmt.Sprintf("{status=200, id=%d}", 100000+i) }, regex: `^\{status=200, id=\S*\s*$`},
		{name: "fixed", line: func(int) string { return "status=200 code=1" }, regex: `^status=200 code=1\s*$`},
		{name: "masked and fixed", line: func(i int) string { return fmt.Sprintf("2026-11-29T10:00:%02dZ status=200", i%60) }, regex: `^\S* status=200\s*$`},
		{name: "one masked value", line: func(i int) string { return fmt.Sprintf("took=%dus", 1000+i) }, regex: `^took=\S*\s*$`},
		{name: "constant values", line: func(int) string { return "rc=12345 hr=0x80004005" }, regex: `^rc=12345 hr=0x80004005\s*$`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := buildLogs(linesOf(40, tt.line)...)

			findings := Logs(logs, defaultRules(t))

			require.Len(t, findings, 1)
			assert.Equal(t, tt.regex, bodyRegexOf(findings[0]))
			assertEachDropsItsOwn(t, logs, 40)
		})
	}

	// A line of only masked tokens and bare small integers still makes no finding.
	assert.Empty(t, Logs(buildLogs(linesOf(40, func(i int) string { return fmt.Sprintf("2026-11-29T10:00:%02dZ 200", i%60) })...), defaultRules(t)))
}

func TestLogs_KeyValueBehindAnyPunctuation(t *testing.T) {
	// Any leading run of ASCII punctuation but "_", "-" and "." is trimmed to find the key.
	for _, tt := range []struct{ name, ok, other string }{
		{name: "pipes", ok: "req %d done |status=200|", other: "req %d done |status=500|"},
		{name: "comma-led JSON", ok: `req %d done ,"status":200`, other: `req %d done ,"status":500`},
		{name: "single quotes", ok: "req %d done 'status=200'", other: "req %d done 'status=500'"},
		{name: "angle brackets", ok: "req %d done <status=200>", other: "req %d done <status=500>"},
		{name: "nested", ok: "req %d done ([status=200])", other: "req %d done ([status=500])"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			records := append(linesOf(80, func(i int) string { return fmt.Sprintf(tt.ok, 100000+i) }),
				linesOf(20, func(i int) string { return fmt.Sprintf(tt.other, 100080+i) })...)
			logs := buildLogs(records...)

			findings := Logs(logs, defaultRules(t))

			require.Len(t, findings, 2)
			assert.Equal(t, 80, findings[0].Records)
			assertEachDropsItsOwn(t, logs, 100)
		})
	}
}

func TestLogs_WhitespaceTokenIsNotMasked(t *testing.T) {
	// Only an empty token is masked: a token of blanks, here a line break, stays literal.
	logs := buildLogs(linesOf(50, func(i int) string { return fmt.Sprintf("multi line %d \n continued here", 100000+i) })...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	assert.Equal(t, "^multi line \\S* \n continued here\\s*$", bodyRegexOf(findings[0]))
	forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
		assert.True(t, matches(t, findings[0].Match, res, lr), lr.Body().AsString())
	})
}

func TestLogs_TrailingBlanksStillVerify(t *testing.T) {
	// The end anchor allows the trailing blanks that Drain trims, such as a final line break.
	logs := buildLogs(linesOf(30, func(i int) string { return fmt.Sprintf("tick %d\n", 100000+i) })...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
		assert.True(t, matches(t, findings[0].Match, res, lr))
	})
}

func TestLogs_StableFingerprintAcrossPasses(t *testing.T) {
	// Two passes whose lines differ only in timestamps, dates, times, IDs, addresses and numbers,
	// and in which every record of a pass has the same date, the same address: unmasked, those
	// tokens would stay literal in each pass's template.
	pass := func(day int, address string) []Finding {
		var records []rec
		for i := range 40 {
			records = append(records,
				rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf(
					"2026-11-%02dT10:%02d:00Z reconciled object 3f9a2c1b-7d4e-4f6a-9b8c-0d1e2f3a%04d from %s in %dms (gen 0x%08x)",
					day, i%60, i, address, 10+i, 1000+i)},
				rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf(
					"%02d:%02d:%02d request done {\"id\": \"%08x\", \"took\": \"%dms\", \"at\": \"2026-11-%02d\"}",
					day%24, i%60, i%60, 0xa0000000+i, i, day)},
			)
		}
		return Logs(buildLogs(records...), defaultRules(t))
	}

	first, second := pass(29, "10.0.0.1:8080"), pass(30, "[fd00::7]:443")

	require.Len(t, first, 2)
	require.Len(t, second, 2)
	for i := range first {
		assert.Equal(t, first[i].Fingerprint, second[i].Fingerprint)
		assert.Equal(t, first[i].Match, second[i].Match)
		assert.Equal(t, first[i].Title, second[i].Title)
		assert.Equal(t, 40, first[i].Records)
	}
	var regexes []string
	for _, f := range first {
		regexes = append(regexes, *f.Match[len(f.Match)-1].Regex)
	}
	assert.ElementsMatch(t, []string{
		`^\S* reconciled object \S* from \S* in \S* \(gen \S*\s*$`,
		`^\S* request done \{"id": \S* "took": \S* "at": \S*\s*$`,
	}, regexes)
}

func TestLogs_QuotedJSONFragmentVerifies(t *testing.T) {
	logs := buildLogs(repeat(30, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf(
			`request done {"id": "%08x", "took": "%dms", "at": "2026-11-29T10:00:%02dZ", "path": "/api/v1/orders"}`, 0xb0000000+i, i, i)}
	})...)

	findings := Logs(logs, defaultRules(t))

	require.Len(t, findings, 1)
	f := findings[0]
	assert.Equal(t, 30, f.Records)
	assert.Equal(t, `^request done \{"id": \S* "took": \S* "at": \S* "path": "/api/v1/orders"\}\s*$`, *f.Match[len(f.Match)-1].Regex)
	forEachRecord(logs, func(res pcommon.Resource, lr plog.LogRecord) {
		assert.True(t, matches(t, f.Match, res, lr), lr.Body().AsString())
	})
}

func TestLogs_LayoutsWithTheSameTemplateAreOneFinding(t *testing.T) {
	// "user 12 logged in" masks the number; "user bob logged in" leaves the name to Drain. Both
	// make the template "user <*> logged in", which must be one finding.
	var records []rec
	for i := range 20 {
		records = append(records,
			rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("user %d logged in", 1000+i)},
			rec{namespace: "shop", container: "api", sevText: "info", body: fmt.Sprintf("user %s logged in", []string{"bob", "alice", "carol", "dave"}[i%4])},
		)
	}

	findings := Logs(buildLogs(records...), defaultRules(t))

	require.Len(t, findings, 1)
	f := findings[0]
	assert.Equal(t, 40, f.Records)
	assert.Equal(t, fingerprint(SignalLogs, "shop", "api", true, "user <*> logged in"), f.Fingerprint)
	// INFO and info are one text ignoring case: the first spelling stays.
	assert.Equal(t, `^(INFO)$`, *f.Match[2].Regex)
	// The first three samples by arrival, across both layouts.
	assert.Equal(t, []string{"user 1000 logged in", "user bob logged in", "user 1001 logged in"}, f.Samples)
}

func TestLogs_AllMaskedLinesCountButMakeNoFinding(t *testing.T) {
	records := repeat(30, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("2026-11-29T10:00:%02dZ %d %dms", i, 1000+i, i)}
	})
	records = append(records, repeat(30, func(i int) rec {
		return rec{namespace: "shop", container: "api", sevText: "INFO", body: fmt.Sprintf("tick %d", 1000+i)}
	})...)

	findings := Logs(buildLogs(records...), defaultRules(t))

	require.Len(t, findings, 1)
	assert.Equal(t, `^tick \S*\s*$`, *findings[0].Match[len(findings[0].Match)-1].Regex)
	// 30 of the group's 60 records: not more than half.
	assert.Equal(t, KindPattern, findings[0].Kind)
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
