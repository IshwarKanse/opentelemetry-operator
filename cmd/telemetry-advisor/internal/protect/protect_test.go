// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package protect

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// defaultSpec is the protection of an advisor that leaves spec.protect to its CRD defaults.
var defaultSpec = v1alpha1.AdvisorProtect{
	MinSeverity:  "WARN",
	BodyPatterns: []string{"(?i)(error|fail|panic|exception|fatal|warn)"},
}

// record is a log record and its resource, for tests.
type record struct {
	resource map[string]string
	attrs    map[string]string
	sevText  string
	sevNum   plog.SeverityNumber
	body     string
}

func (r record) build() (pcommon.Resource, plog.LogRecord) {
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	for k, v := range r.resource {
		rl.Resource().Attributes().PutStr(k, v)
	}
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	for k, v := range r.attrs {
		lr.Attributes().PutStr(k, v)
	}
	lr.SetSeverityText(r.sevText)
	lr.SetSeverityNumber(r.sevNum)
	lr.Body().SetStr(r.body)
	return rl.Resource(), lr
}

func TestRules_Log(t *testing.T) {
	spec := defaultSpec
	spec.LogTypes = []string{"audit"}
	spec.Namespaces = []string{"openshift-etcd"}
	rules, err := FromSpec(spec)
	require.NoError(t, err)

	tests := []struct {
		name      string
		record    record
		protected bool
	}{
		{name: "ERROR", record: record{sevText: "ERROR", sevNum: plog.SeverityNumberError, body: "GET /healthz 200"}, protected: true},
		{name: "INFO", record: record{sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "GET /healthz 200"}, protected: false},
		{name: "no severity, body matches a pattern", record: record{body: "connection failed"}, protected: true},
		{name: "no severity, body matches no pattern", record: record{body: "GET /healthz 200 0.001s kube-probe/1.31"}, protected: false},
		{name: "openshift.log.type audit on the resource", record: record{resource: map[string]string{"openshift.log.type": "audit"}, sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "ok"}, protected: true},
		{name: "openshift.log.type audit on the record", record: record{attrs: map[string]string{"openshift.log.type": "audit"}, sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "ok"}, protected: true},
		{name: "openshift.log.type application", record: record{resource: map[string]string{"openshift.log.type": "application"}, sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "ok"}, protected: false},
		{name: "protected namespace", record: record{resource: map[string]string{"k8s.namespace.name": "openshift-etcd"}, sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "ok"}, protected: true},
		{name: "other namespace", record: record{resource: map[string]string{"k8s.namespace.name": "shop"}, sevText: "INFO", sevNum: plog.SeverityNumberInfo, body: "ok"}, protected: false},
		{name: "severity number only, at WARN", record: record{sevNum: plog.SeverityNumberWarn, body: "ok"}, protected: true},
		{name: "severity number only, below WARN", record: record{sevNum: plog.SeverityNumberInfo, body: "connection failed"}, protected: false},
		{name: "severity text only, Warning", record: record{sevText: "Warning", body: "ok"}, protected: true},
		{name: "severity text only, error:", record: record{sevText: "error:", body: "ok"}, protected: true},
		{name: "severity text only, info", record: record{sevText: "info", body: "connection failed"}, protected: false},
		{name: "severity text only, crit", record: record{sevText: "CRIT", body: "ok"}, protected: true},
		// java.util.logging and zap names.
		{name: "severity text only, SEVERE", record: record{sevText: "SEVERE", body: "ok"}, protected: true},
		{name: "severity text only, dpanic", record: record{sevText: "dpanic", body: "ok"}, protected: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, lr := tt.record.build()
			assert.Equal(t, tt.protected, rules.Log(res, lr))
		})
	}
}

func TestRules_Exclusions(t *testing.T) {
	rules, err := FromSpec(defaultSpec)
	require.NoError(t, err)

	withSeverity := rules.Exclusions(true)
	require.NotEmpty(t, withSeverity)
	assert.Contains(t, fields(withSeverity), "severity_text")
	for _, m := range withSeverity {
		if m.LogField == "severity_text" {
			assert.True(t, m.Negate)
		}
	}

	withoutSeverity := rules.Exclusions(false)
	require.NotEmpty(t, withoutSeverity)
	assert.Contains(t, fields(withoutSeverity), "body")
	for _, m := range withoutSeverity {
		if m.LogField == "body" {
			assert.True(t, m.Negate)
		}
	}
}

func TestRules_ExclusionsSeverityRegex(t *testing.T) {
	tests := []struct {
		minSeverity string
		regex       string
	}{
		{minSeverity: "WARN", regex: "^(warn|warning|error|err|severe|dpanic|fatal|critical|crit|alert|emerg|emergency|panic)"},
		{minSeverity: "ERROR", regex: "^(error|err|severe|dpanic|fatal|critical|crit|alert|emerg|emergency|panic)"},
		{minSeverity: "FATAL", regex: "^(fatal|critical|crit|alert|emerg|emergency|panic)"},
		{minSeverity: "INFO", regex: "^(info|notice|warn|warning|error|err|severe|dpanic|fatal|critical|crit|alert|emerg|emergency|panic)"},
		{minSeverity: "DEBUG", regex: "^(debug|info|notice|warn|warning|error|err|severe|dpanic|fatal|critical|crit|alert|emerg|emergency|panic)"},
		{minSeverity: "TRACE", regex: "^(trace|debug|info|notice|warn|warning|error|err|severe|dpanic|fatal|critical|crit|alert|emerg|emergency|panic)"},
	}
	for _, tt := range tests {
		t.Run(tt.minSeverity, func(t *testing.T) {
			// No log type, so that the severity exclusion is the only one.
			rules, err := FromSpec(v1alpha1.AdvisorProtect{MinSeverity: tt.minSeverity, LogTypes: []string{}})
			require.NoError(t, err)

			exclusions := rules.Exclusions(true)

			require.Len(t, exclusions, 1)
			m := exclusions[0]
			assert.Equal(t, "severity_text", m.LogField)
			require.NotNil(t, m.Regex)
			assert.Equal(t, tt.regex, *m.Regex)
			assert.True(t, m.CaseInsensitive)
			assert.True(t, m.Negate)
			assert.Nil(t, m.Exact)
		})
	}
}

func TestRules_ExclusionsBodyPatterns(t *testing.T) {
	rules, err := FromSpec(v1alpha1.AdvisorProtect{
		MinSeverity:  "WARN",
		BodyPatterns: []string{"(?i)(error|fail)", "timeout"},
		LogTypes:     []string{},
	})
	require.NoError(t, err)

	exclusions := rules.Exclusions(false)

	require.Len(t, exclusions, 2)
	for i, pattern := range []string{"(?i)(error|fail)", "timeout"} {
		assert.Equal(t, "body", exclusions[i].LogField)
		require.NotNil(t, exclusions[i].Regex)
		assert.Equal(t, pattern, *exclusions[i].Regex)
		assert.True(t, exclusions[i].Negate)
		assert.False(t, exclusions[i].CaseInsensitive)
	}
}

func TestRules_ExclusionsLogTypes(t *testing.T) {
	rules, err := FromSpec(v1alpha1.AdvisorProtect{
		MinSeverity:  "WARN",
		BodyPatterns: []string{"fail"},
		LogTypes:     []string{"audit", "infrastructure"},
	})
	require.NoError(t, err)

	for _, hasSeverity := range []bool{true, false} {
		exclusions := rules.Exclusions(hasSeverity)

		var logTypes []v1alpha1.Matcher
		for _, m := range exclusions {
			if m.ResourceAttribute == "openshift.log.type" || m.LogAttribute == "openshift.log.type" {
				logTypes = append(logTypes, m)
			}
		}
		require.Len(t, logTypes, 4, "hasSeverity=%v", hasSeverity)
		for i, logType := range []string{"audit", "infrastructure"} {
			resource, record := logTypes[2*i], logTypes[2*i+1]
			assert.Equal(t, "openshift.log.type", resource.ResourceAttribute)
			assert.Empty(t, resource.LogAttribute)
			assert.Equal(t, "openshift.log.type", record.LogAttribute)
			assert.Empty(t, record.ResourceAttribute)
			for _, m := range []v1alpha1.Matcher{resource, record} {
				require.NotNil(t, m.Exact)
				assert.Equal(t, logType, *m.Exact)
				assert.True(t, m.Negate)
				assert.Nil(t, m.Regex)
			}
		}
		// The matchers do not share their values.
		*logTypes[0].Exact = "changed"
		assert.Equal(t, "audit", *logTypes[1].Exact)
	}
}

func TestRules_ExclusionsNamespaces(t *testing.T) {
	rules, err := FromSpec(v1alpha1.AdvisorProtect{
		MinSeverity:  "WARN",
		BodyPatterns: []string{"fail"},
		Namespaces:   []string{"openshift-etcd", "payments"},
	})
	require.NoError(t, err)

	for _, hasSeverity := range []bool{true, false} {
		var namespaces []string
		for _, m := range rules.Exclusions(hasSeverity) {
			if m.ResourceAttribute != "k8s.namespace.name" {
				continue
			}
			require.NotNil(t, m.Exact)
			assert.True(t, m.Negate)
			assert.Nil(t, m.Regex)
			assert.Nil(t, m.Exists)
			namespaces = append(namespaces, *m.Exact)
		}
		assert.Equal(t, []string{"openshift-etcd", "payments"}, namespaces, "hasSeverity=%v", hasSeverity)
	}
}

func TestFromSpec(t *testing.T) {
	rules, err := FromSpec(v1alpha1.AdvisorProtect{
		MinSeverity:  "ERROR",
		LogTypes:     []string{"audit"},
		Namespaces:   []string{"openshift-etcd"},
		BodyPatterns: []string{"fail"},
	})
	require.NoError(t, err)

	assert.Equal(t, plog.SeverityNumberError, rules.MinSeverity)
	assert.Equal(t, []string{"audit"}, rules.LogTypes)
	assert.Equal(t, []string{"openshift-etcd"}, rules.Namespaces)
	require.Len(t, rules.BodyPatterns, 1)
	assert.Equal(t, "fail", rules.BodyPatterns[0].String())
	// Unset means true.
	assert.True(t, rules.TracesWithErrors)

	disabled := false
	rules, err = FromSpec(v1alpha1.AdvisorProtect{MinSeverity: "WARN", TracesWithErrors: &disabled})
	require.NoError(t, err)
	assert.False(t, rules.TracesWithErrors)
}

func TestFromSpec_MinSeverity(t *testing.T) {
	for name, want := range map[string]plog.SeverityNumber{
		"TRACE": plog.SeverityNumberTrace,
		"DEBUG": plog.SeverityNumberDebug,
		"INFO":  plog.SeverityNumberInfo,
		"WARN":  plog.SeverityNumberWarn,
		"ERROR": plog.SeverityNumberError,
		"FATAL": plog.SeverityNumberFatal,
		// The CRD default, which a typed client may not send.
		"": plog.SeverityNumberWarn,
	} {
		rules, err := FromSpec(v1alpha1.AdvisorProtect{MinSeverity: name})
		require.NoError(t, err, name)
		assert.Equal(t, want, rules.MinSeverity, name)
	}
}

func TestFromSpec_DefaultBodyPatterns(t *testing.T) {
	// A spec that leaves bodyPatterns unset gets the CRD default.
	rules, err := FromSpec(v1alpha1.AdvisorProtect{MinSeverity: "WARN"})
	require.NoError(t, err)
	require.Len(t, rules.BodyPatterns, 1)
	assert.Equal(t, "(?i)(error|fail|panic|exception|fatal|warn)", rules.BodyPatterns[0].String())

	// An explicitly empty list protects nothing by body.
	rules, err = FromSpec(v1alpha1.AdvisorProtect{MinSeverity: "WARN", BodyPatterns: []string{}})
	require.NoError(t, err)
	assert.Empty(t, rules.BodyPatterns)
}

func TestFromSpec_DefaultLogTypes(t *testing.T) {
	audit := func() (pcommon.Resource, plog.LogRecord) {
		logs := plog.NewLogs()
		rl := logs.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr(LogTypeAttribute, "audit")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.Body().SetStr("verdict=allow, severity=alert, direction=to-lport: tcp")
		return rl.Resource(), lr
	}

	// A spec that leaves logTypes unset gets the CRD default: audit records are protected.
	rules, err := FromSpec(v1alpha1.AdvisorProtect{})
	require.NoError(t, err)
	assert.Equal(t, []string{"audit"}, rules.LogTypes)
	assert.True(t, rules.Log(audit()), "an audit record is protected by default")

	// An explicitly empty list protects no log type.
	rules, err = FromSpec(v1alpha1.AdvisorProtect{LogTypes: []string{}})
	require.NoError(t, err)
	assert.Empty(t, rules.LogTypes)
	assert.False(t, rules.Log(audit()), "an explicitly empty list protects no log type")

	// A list replaces the default.
	rules, err = FromSpec(v1alpha1.AdvisorProtect{LogTypes: []string{"infrastructure"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"infrastructure"}, rules.LogTypes)
	assert.False(t, rules.Log(audit()))
}

func TestFromSpec_Errors(t *testing.T) {
	_, err := FromSpec(v1alpha1.AdvisorProtect{MinSeverity: "VERBOSE"})
	require.ErrorContains(t, err, "VERBOSE")

	_, err = FromSpec(v1alpha1.AdvisorProtect{MinSeverity: "warn"})
	require.Error(t, err)

	_, err = FromSpec(v1alpha1.AdvisorProtect{MinSeverity: "WARN", BodyPatterns: []string{"ok", "(unclosed"}})
	require.ErrorContains(t, err, "(unclosed")
}

func TestRules_LogAgreesWithExclusions(t *testing.T) {
	// A severity text that the analysis protects is one that the exclusion keeps, and the other
	// way round.
	rules, err := FromSpec(defaultSpec)
	require.NoError(t, err)
	exclusion := rules.Exclusions(true)[0]
	excluded := regexp.MustCompile("(?i)" + *exclusion.Regex)

	for _, text := range []string{"WARN", "Warning", "warning:", "ERROR", "Err", "error:", "FATAL", "critical", "CRIT", "alert", "EMERG", "panic", "SEVERE", "DPanic", "INFO", "info", "Information", "DEBUG", "notice", "trace", "W", "E"} {
		res, lr := record{sevText: text, body: "ok"}.build()
		assert.Equal(t, excluded.MatchString(text), rules.Log(res, lr), text)
	}
}

func fields(matchers []v1alpha1.Matcher) []string {
	var out []string
	for _, m := range matchers {
		if m.LogField != "" {
			out = append(out, m.LogField)
		}
	}
	return out
}
