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
	sum := sha256.Sum256([]byte("logs\x00shop\x00api\x00GET <*> 200"))

	got := fingerprint(SignalLogs, "shop", "api", "GET <*> 200")

	assert.Equal(t, hex.EncodeToString(sum[:])[:12], got)
	assert.Regexp(t, `^[0-9a-f]{12}$`, got)
	// Every part counts, and the separators keep the parts apart.
	assert.NotEqual(t, got, fingerprint(SignalTraces, "shop", "api", "GET <*> 200"))
	assert.NotEqual(t, got, fingerprint(SignalLogs, "sho", "papi", "GET <*> 200"))
	assert.NotEqual(t, got, fingerprint(SignalLogs, "shop", "", "api GET <*> 200"))
}

func TestBodyRegex(t *testing.T) {
	tests := []struct {
		template string
		regex    string
		matches  []string
		misses   []string
	}{
		{
			template: "GET /healthz 200 <*> kube-probe/1.31",
			regex:    `^GET /healthz 200 .*? kube-probe/1\.31`,
			matches:  []string{"GET /healthz 200 0.001s kube-probe/1.31", "GET /healthz 200 0.001s kube-probe/1.31 extra"},
			misses:   []string{"GET /healthz 200 0.001s kube-probe/1x31", " GET /healthz 200 0.001s kube-probe/1.31", "GET /readyz 200 0.001s kube-probe/1.31"},
		},
		{
			// A wildcard is a whole token; "<*>" inside a token is literal.
			template: "<*> failed: (code=7) [retry] $1 * ? <*>x <*>",
			regex:    `^.*? failed: \(code=7\) \[retry\] \$1 \* \? <\*>x .*?`,
			matches:  []string{"sync failed: (code=7) [retry] $1 * ? <*>x now"},
			misses:   []string{"sync failed: code=7 [retry] $1 * ? <*>x now", "sync failed: (code=7) [retry] $1 * ? yx now"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.template, func(t *testing.T) {
			got, ok := bodyRegex(tt.template)
			require.True(t, ok)
			assert.Equal(t, tt.regex, got)
			re := regexp.MustCompile(got)
			for _, body := range tt.matches {
				assert.True(t, re.MatchString(body), body)
			}
			for _, body := range tt.misses {
				assert.False(t, re.MatchString(body), body)
			}
		})
	}
}

func TestBodyRegex_NoLiteral(t *testing.T) {
	// A template of wildcards alone would select nearly every record of its container.
	for _, template := range []string{"", "<*>", "<*> <*>", " "} {
		_, ok := bodyRegex(template)
		assert.False(t, ok, "%q", template)
	}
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
		name     string
		template string
		severity string
		share    float64 // of the template's group
		kind     string
	}{
		{name: "healthz", template: "GET /healthz 200 <*>", severity: "INFO", kind: KindProbe},
		{name: "readyz", template: "GET /readyz 200 <*>", severity: "INFO", kind: KindProbe},
		{name: "livez", template: "GET /livez 200 <*>", severity: "DEBUG", share: 0.9, kind: KindProbe},
		{name: "kube-probe", template: "GET / 200 <*> kube-probe/1.31", severity: "", kind: KindProbe},
		{name: "debug", template: "cache miss <*>", severity: "DEBUG", share: 0.9, kind: KindDebug},
		{name: "trace", template: "entering <*>", severity: "trace", kind: KindDebug},
		{name: "repeated", template: "processed order <*>", severity: "INFO", share: 0.51, kind: KindRepeated},
		{name: "half is not repeated", template: "processed order <*>", severity: "INFO", share: 0.5, kind: KindPattern},
		{name: "pattern", template: "sent email to <*>", severity: "INFO", share: 0.2, kind: KindPattern},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.kind, kindOf(tt.template, tt.severity, tt.share))
		})
	}
}

func TestTitle(t *testing.T) {
	assert.Equal(t, "Health probe logs in ingress-nginx/controller", title(KindProbe, "INFO", "ingress-nginx", "controller", "GET /healthz 200 <*> kube-probe/1.31"))
	assert.Equal(t, `DEBUG logs in shop: "cache miss <*>"`, title(KindDebug, "DEBUG", "shop", "", "cache miss <*>"))
	assert.Equal(t, `Repeated INFO log in shop/api: "processed order <*>"`, title(KindRepeated, "INFO", "shop", "api", "processed order <*>"))
	assert.Equal(t, `Log pattern in a workload with no namespace: "sent email to <*>"`, title(KindPattern, "", "", "", "sent email to <*>"))

	// A title is one line of at most 120 characters.
	long := title(KindPattern, "INFO", strings.Repeat("n", 63), strings.Repeat("c", 63), "line one\nline two\r"+strings.Repeat("ü", 200))
	assert.LessOrEqual(t, utf8.RuneCountInString(long), 120)
	assert.True(t, utf8.ValidString(long))
	assert.NotContains(t, long, "\n")
	assert.NotContains(t, long, "\r")
}
