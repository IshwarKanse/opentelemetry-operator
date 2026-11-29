// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("logs\x00shop\x00api\x00true\x00GET <*> 200"))

	got := fingerprint(SignalLogs, "shop", "api", true, "GET <*> 200")

	assert.Equal(t, hex.EncodeToString(sum[:])[:12], got)
	assert.Regexp(t, `^[0-9a-f]{12}$`, got)
	// Every part counts, and the separators keep the parts apart.
	assert.NotEqual(t, got, fingerprint(SignalTraces, "shop", "api", true, "GET <*> 200"))
	assert.NotEqual(t, got, fingerprint(SignalLogs, "sho", "papi", true, "GET <*> 200"))
	assert.NotEqual(t, got, fingerprint(SignalLogs, "shop", "", true, "api GET <*> 200"))
	assert.NotEqual(t, got, fingerprint(SignalLogs, "shop", "api", false, "GET <*> 200"))
}

func TestJoinParts(t *testing.T) {
	drainParts := func(template string) []templatePart {
		var parts []templatePart
		for token := range strings.SplitSeq(template, " ") {
			parts = append(parts, drainPart(token))
		}
		return parts
	}
	tests := []struct {
		name     string
		parts    []templatePart
		template string
		regex    string
		matches  []string
		misses   []string
	}{
		{
			name:     "probe",
			parts:    drainParts("GET /healthz 200 <*> kube-probe/1.31"),
			template: "GET /healthz 200 <*> kube-probe/1.31",
			regex:    `^GET /healthz 200 \S* kube-probe/1\.31\s*$`,
			matches:  []string{"GET /healthz 200 0.001s kube-probe/1.31", "GET /healthz 200 0.001s kube-probe/1.31\n"},
			misses:   []string{"GET /healthz 200 0.001s kube-probe/1.31 extra", "GET /healthz 200 0.001s kube-probe/1x31", " GET /healthz 200 0.001s kube-probe/1.31", "GET /readyz 200 0.001s kube-probe/1.31"},
		},
		{
			// A wildcard is a whole token; "<*>" inside a Drain token is literal. A key masked
			// after its key keeps the key.
			name:     "escapes and keys",
			parts:    append(drainParts("<*> failed: (code=7) [retry] $1 * ? <*>x"), prefixedPart("took="), fixedPart("status=500")),
			template: "<*> failed: (code=7) [retry] $1 * ? <*>x took=<*> status=500",
			regex:    `^\S* failed: \(code=7\) \[retry\] \$1 \* \? <\*>x took=\S* status=500\s*$`,
			matches:  []string{"sync failed: (code=7) [retry] $1 * ? <*>x took=12ms status=500"},
			misses:   []string{"sync failed: code=7 [retry] $1 * ? <*>x took=12ms status=500", "sync failed: (code=7) [retry] $1 * ? <*>x took=12ms status=5000"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			template, regex, ok := joinParts(tt.parts)
			require.True(t, ok)
			assert.Equal(t, tt.template, template)
			assert.Equal(t, tt.regex, regex)
			re := regexp.MustCompile(regex)
			for _, body := range tt.matches {
				assert.True(t, re.MatchString(body), body)
			}
			for _, body := range tt.misses {
				assert.False(t, re.MatchString(body), body)
			}
		})
	}
}

func TestJoinParts_NoLiteral(t *testing.T) {
	// A template of wildcards alone would select nearly every record of its container.
	for _, parts := range [][]templatePart{
		{drainPart("")},
		{wildcardPart()},
		{wildcardPart(), drainPart("<*>")},
		{drainPart(""), drainPart("")},
	} {
		_, _, ok := joinParts(parts)
		assert.False(t, ok, "%v", parts)
	}
	// A key is literal.
	_, _, ok := joinParts([]templatePart{wildcardPart(), prefixedPart("ts=")})
	assert.True(t, ok)
}

func TestSampleText(t *testing.T) {
	assert.Equal(t, "short", sampleText("short"))

	long := strings.Repeat("é", 299) + "日本語"
	got := sampleText(long)
	assert.True(t, utf8.ValidString(got))
	assert.Equal(t, 300, utf8.RuneCountInString(got))
	assert.Equal(t, strings.Repeat("é", 299)+"日", got)

	exact := strings.Repeat("a", 300)
	assert.Equal(t, exact, sampleText(exact))
}

func TestKindOf(t *testing.T) {
	tests := []struct {
		name       string
		template   string
		debugShare float64 // of the cluster's records that are DEBUG or TRACE
		groupShare float64 // of the group's records that the cluster holds
		kind       string
	}{
		{name: "healthz", template: "GET /healthz 200 <*>", kind: KindProbe},
		{name: "readyz", template: "GET /readyz 200 <*>", kind: KindProbe},
		{name: "livez", template: "GET /livez 200 <*>", debugShare: 1, groupShare: 0.9, kind: KindProbe},
		{name: "kube-probe", template: "GET / 200 <*> kube-probe/1.31", kind: KindProbe},
		{name: "debug", template: "cache miss <*>", debugShare: 1, groupShare: 0.9, kind: KindDebug},
		{name: "90% debug", template: "cache miss <*>", debugShare: 0.9, kind: KindDebug},
		{name: "under 90% debug", template: "cache miss <*>", debugShare: 0.89, groupShare: 0.9, kind: KindRepeated},
		{name: "repeated", template: "processed order <*>", groupShare: 0.51, kind: KindRepeated},
		{name: "half is not repeated", template: "processed order <*>", groupShare: 0.5, kind: KindPattern},
		{name: "pattern", template: "sent email to <*>", groupShare: 0.2, kind: KindPattern},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.kind, kindOf(tt.template, tt.debugShare, tt.groupShare))
		})
	}
}

func TestIsDebugSeverity(t *testing.T) {
	for _, text := range []string{"DEBUG", "debug", "Debug", "TRACE", "trace"} {
		assert.True(t, isDebugSeverity(text), text)
	}
	for _, text := range []string{"", "INFO", "debug2", "TRACING", "D"} {
		assert.False(t, isDebugSeverity(text), text)
	}
}

func TestTitle(t *testing.T) {
	assert.Equal(t, "Health probe logs in ingress-nginx/controller", title(KindProbe, "ingress-nginx", "controller", "GET /healthz 200 <*> kube-probe/1.31"))
	assert.Equal(t, `Debug logs in shop: "cache miss <*>"`, title(KindDebug, "shop", "", "cache miss <*>"))
	assert.Equal(t, `Repeated log in shop/api: "processed order <*>"`, title(KindRepeated, "shop", "api", "processed order <*>"))
	assert.Equal(t, `Log pattern in a workload with no namespace: "sent email to <*>"`, title(KindPattern, "", "", "sent email to <*>"))

	// A title is one line of at most 120 characters.
	long := title(KindPattern, strings.Repeat("n", 63), strings.Repeat("c", 63), "line one\nline two\r"+strings.Repeat("ü", 200))
	assert.LessOrEqual(t, utf8.RuneCountInString(long), 120)
	assert.True(t, utf8.ValidString(long))
	assert.NotContains(t, long, "\n")
	assert.NotContains(t, long, "\r")
}
