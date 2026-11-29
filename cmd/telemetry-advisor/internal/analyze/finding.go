// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package analyze finds what the telemetry advisor could recommend dropping in a collector's
// sampled telemetry.
package analyze

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// Signals of a finding.
const (
	SignalLogs   = "logs"
	SignalTraces = "traces"
)

// Kinds of a finding.
const (
	// KindProbe is a pattern of health probe requests, such as kubelet probes of /healthz.
	KindProbe = "probe"
	// KindDebug is a pattern of which at least 90% of the records are DEBUG or TRACE.
	KindDebug = "debug"
	// KindRepeated is a pattern that holds more than half of the records of its group: its
	// workload's records with a severity text, or those without.
	KindRepeated = "repeated"
	// KindScrape is a pattern of metrics scrapes.
	KindScrape = "scrape"
	// KindPattern is any other pattern.
	KindPattern = "pattern"
)

const (
	// minSharePercent is the smallest share of the sampled bytes that makes a finding.
	minSharePercent = 1
	// maxSamples is the most samples a finding carries.
	maxSamples = 3
	// maxSampleRunes is the most characters of a sample (RecEvidence.Samples).
	maxSampleRunes = 300
	// maxTitleRunes is the most characters of a title (TelemetryRecommendationSpec.Title).
	maxTitleRunes = 120
	// wildcard is the token that stands for a variable part of a Drain template.
	wildcard = "<*>"
)

// probeMarkers are the template fragments of health probe requests.
var probeMarkers = []string{"/healthz", "/readyz", "/livez", "kube-probe"}

// Finding is a pattern of telemetry that the advisor could recommend dropping.
type Finding struct {
	// Signal is "logs" or "traces".
	Signal string
	// Kind is "probe", "debug", "repeated", "scrape" or "pattern".
	Kind string
	// Fingerprint identifies the finding across analyses: 12 hex characters.
	Fingerprint string
	// Title is a rule-based, single-line title of at most 120 characters.
	Title string
	// Match selects the finding's records: its group (the namespace and container, or their
	// absence, and whether a severity text is present) and the body regex last. It does not
	// exclude protected records: append the protection rules' Exclusions(HasSeverity) to it.
	Match []v1alpha1.Matcher
	// HasSeverity is true when the finding's records have a severity text, of any level, so that
	// the exclusions can select on it.
	HasSeverity bool
	// Records is the number of sampled records of the finding, estimated from a subsample when
	// the analysis read one.
	Records int
	// Bytes is the OTLP size of the finding's sampled records, estimated from a subsample when the
	// analysis read one.
	Bytes int64
	// SharePercent is Bytes as a percentage of the OTLP size of all the sampled records of the
	// signal, protected ones included, rounded down.
	SharePercent int
	// Samples are up to three of the finding's records, the first ones analyzed, each cut to 300
	// characters.
	Samples []string
}

// fingerprint returns the first 12 hex characters of the SHA-256 of the signal, namespace,
// container, presence of a severity text and template of a finding, NUL-separated.
func fingerprint(signal, namespace, container string, hasSeverityText bool, template string) string {
	sum := sha256.Sum256([]byte(signal + "\x00" + namespace + "\x00" + container + "\x00" + strconv.FormatBool(hasSeverityText) + "\x00" + template))
	return hex.EncodeToString(sum[:])[:12]
}

// templatePart is a token of a template: its text, in the template and the fingerprint, and its
// regex.
type templatePart struct {
	text, regex string
	// literal is true when the part has literal text, which the regex requires.
	literal bool
}

// wildcardPart is a token that varies. Its regex, \S*, is one token: Drain splits on spaces, so a
// position of a template is one token without blanks, and a wildcard that could span blanks would
// let a pattern select longer lines with tokens inserted around it (R81).
func wildcardPart() templatePart {
	return templatePart{text: wildcard, regex: `\S*`}
}

// fixedPart is a token that is the same in every record.
func fixedPart(token string) templatePart {
	return templatePart{text: token, regex: regexp.QuoteMeta(token), literal: token != ""}
}

// prefixedPart is a key=value or key:value token whose value varies: the key, then \S*.
func prefixedPart(key string) templatePart {
	return templatePart{text: key + wildcard, regex: regexp.QuoteMeta(key) + `\S*`, literal: true}
}

// drainPart is a token of a Drain template: a wildcard when Drain made it one, else literal.
func drainPart(token string) templatePart {
	if token == wildcard {
		return wildcardPart()
	}
	return fixedPart(token)
}

// joinParts returns the template of parts, joined by single spaces as Drain splits a body, and
// its regex: anchored at the start, and at the end (R73), where it allows the blanks that Drain
// trims, such as a final line break; so a trailing "code 1" does not select "code 137". It
// returns false when no part has literal text: such a regex would match nearly any body.
func joinParts(parts []templatePart) (template, regex string, ok bool) {
	texts := make([]string, len(parts))
	regexes := make([]string, len(parts))
	for i, part := range parts {
		texts[i], regexes[i] = part.text, part.regex
		ok = ok || part.literal
	}
	return strings.Join(texts, " "), "^" + strings.Join(regexes, " ") + `\s*$`, ok
}

// sampleText returns body cut to maxSampleRunes characters.
func sampleText(body string) string {
	return truncate(body, maxSampleRunes, "")
}

// kindOf returns the kind of a finding with template, of which debugShare (from 0 to 1) of the
// records are DEBUG or TRACE, and that holds groupShare (from 0 to 1) of its group's records.
func kindOf(template string, debugShare, groupShare float64) string {
	for _, marker := range probeMarkers {
		if strings.Contains(template, marker) {
			return KindProbe
		}
	}
	if debugShare >= 0.9 {
		return KindDebug
	}
	if groupShare > 0.5 {
		return KindRepeated
	}
	return KindPattern
}

// isDebugSeverity reports whether a severity text is DEBUG or TRACE, ignoring case.
func isDebugSeverity(text string) bool {
	return strings.EqualFold(text, "DEBUG") || strings.EqualFold(text, "TRACE")
}

// title returns the rule-based title of a finding: one line of at most maxTitleRunes characters.
func title(kind, namespace, container, template string) string {
	where := workload(namespace, container)
	var t string
	switch kind {
	case KindProbe:
		t = "Health probe logs in " + where
	case KindDebug:
		t = "Debug logs in " + where + `: "` + template + `"`
	case KindRepeated:
		t = "Repeated log in " + where + `: "` + template + `"`
	default:
		t = "Log pattern in " + where + `: "` + template + `"`
	}
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, t)
	return truncate(t, maxTitleRunes, "…")
}

// workload names the workload of a namespace and container for a title.
func workload(namespace, container string) string {
	switch {
	case namespace != "" && container != "":
		return namespace + "/" + container
	case namespace != "":
		return namespace
	case container != "":
		return "container " + container
	default:
		return "a workload with no namespace"
	}
}

// truncate returns s cut to at most n characters, ending with ellipsis when it is cut.
func truncate(s string, n int, ellipsis string) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	keep := n - utf8.RuneCountInString(ellipsis)
	runes := 0
	for i := range s {
		if runes == keep {
			return s[:i] + ellipsis
		}
		runes++
	}
	return s
}
