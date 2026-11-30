// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package protect decides which telemetry the telemetry advisor must never recommend dropping,
// from a TelemetryAdvisor's spec.protect. The analysis skips protected records, and every
// policy the advisor proposes carries exclusions that keep them.
package protect

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

const (
	// LogTypeAttribute is the resource or log attribute that holds the OpenShift log type,
	// such as "application", "infrastructure" or "audit".
	LogTypeAttribute = "openshift.log.type"
	// NamespaceAttribute is the resource attribute that holds the Kubernetes namespace.
	NamespaceAttribute = "k8s.namespace.name"

	// defaultMinSeverity is the CRD default of spec.protect.minSeverity, which a typed client
	// may not send.
	defaultMinSeverity = "WARN"
)

// defaultBodyPatterns is the CRD default of spec.protect.bodyPatterns, used when the field is
// unset. An explicitly empty list protects nothing by body.
var defaultBodyPatterns = []string{"(?i)(error|fail|panic|exception|fatal|warn)"}

// defaultLogTypes is the CRD default of spec.protect.logTypes, used when the field is unset. An
// explicitly empty list protects no log type.
var defaultLogTypes = []string{"audit"}

// minSeverities maps the values of spec.protect.minSeverity to severity numbers.
var minSeverities = map[string]plog.SeverityNumber{
	"TRACE": plog.SeverityNumberTrace,
	"DEBUG": plog.SeverityNumberDebug,
	"INFO":  plog.SeverityNumberInfo,
	"WARN":  plog.SeverityNumberWarn,
	"ERROR": plog.SeverityNumberError,
	"FATAL": plog.SeverityNumberFatal,
}

// severityName is a lowercase severity text and the severity number it stands for.
type severityName struct {
	name   string
	number plog.SeverityNumber
}

// severityNames are the severity texts the advisor recognizes, from the lowest severity to the
// highest. A severity text is taken to name a severity when it starts with the name, ignoring
// case, so "Warning" and "error:" count as WARN and ERROR.
var severityNames = []severityName{
	{"trace", plog.SeverityNumberTrace},
	{"debug", plog.SeverityNumberDebug},
	{"info", plog.SeverityNumberInfo},
	// The OpenTelemetry log data model maps syslog's notice to INFO2.
	{"notice", plog.SeverityNumberInfo2},
	{"warn", plog.SeverityNumberWarn},
	{"warning", plog.SeverityNumberWarn},
	{"error", plog.SeverityNumberError},
	{"err", plog.SeverityNumberError},
	// java.util.logging's SEVERE and zap's DPANIC.
	{"severe", plog.SeverityNumberError},
	{"dpanic", plog.SeverityNumberError},
	{"fatal", plog.SeverityNumberFatal},
	{"critical", plog.SeverityNumberFatal},
	{"crit", plog.SeverityNumberFatal},
	{"alert", plog.SeverityNumberFatal},
	{"emerg", plog.SeverityNumberFatal},
	{"emergency", plog.SeverityNumberFatal},
	{"panic", plog.SeverityNumberFatal},
}

// Rules say which telemetry is protected. The zero Rules protect every log record; build them
// with FromSpec.
type Rules struct {
	// MinSeverity protects log records at this severity and above.
	MinSeverity plog.SeverityNumber
	// LogTypes protects log records whose openshift.log.type is one of these.
	LogTypes []string
	// Namespaces protects the telemetry of workloads in these namespaces.
	Namespaces []string
	// BodyPatterns protects log records without a severity whose body matches one of these.
	BodyPatterns []*regexp.Regexp
	// TracesWithErrors protects every span of a trace that has a span with an error status.
	TracesWithErrors bool
}

// FromSpec returns the rules of a TelemetryAdvisor's spec.protect. An empty minSeverity is
// WARN, and an unset bodyPatterns or logTypes is the CRD default, as the API server would default
// them; an explicitly empty list stays empty. It returns an error for an unknown minSeverity or a
// body pattern that does not compile.
func FromSpec(p v1alpha1.AdvisorProtect) (Rules, error) {
	minSeverity := p.MinSeverity
	if minSeverity == "" {
		minSeverity = defaultMinSeverity
	}
	number, ok := minSeverities[minSeverity]
	if !ok {
		return Rules{}, fmt.Errorf("unknown minSeverity %q: must be one of TRACE, DEBUG, INFO, WARN, ERROR or FATAL", p.MinSeverity)
	}

	patterns := p.BodyPatterns
	if patterns == nil {
		patterns = defaultBodyPatterns
	}
	bodyPatterns := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return Rules{}, fmt.Errorf("body pattern %q: %w", pattern, err)
		}
		bodyPatterns = append(bodyPatterns, re)
	}

	logTypes := p.LogTypes
	if logTypes == nil {
		logTypes = defaultLogTypes
	}

	return Rules{
		MinSeverity:      number,
		LogTypes:         slices.Clone(logTypes),
		Namespaces:       slices.Clone(p.Namespaces),
		BodyPatterns:     bodyPatterns,
		TracesWithErrors: p.TracesWithErrors == nil || *p.TracesWithErrors,
	}, nil
}

// Log reports whether a log record is protected: its severity number is at or above
// MinSeverity, or its severity text starts with the name of such a severity (ignoring case);
// its resource or log attribute openshift.log.type is one of LogTypes; its resource attribute
// k8s.namespace.name is one of Namespaces; or it has no severity (number 0 and no text) and its
// body matches one of BodyPatterns.
func (r Rules) Log(res pcommon.Resource, lr plog.LogRecord) bool {
	if lr.SeverityNumber() >= r.MinSeverity {
		return true
	}
	if text := lr.SeverityText(); text != "" && r.protectsSeverityText(text) {
		return true
	}
	if attributeIn(res.Attributes(), LogTypeAttribute, r.LogTypes) || attributeIn(lr.Attributes(), LogTypeAttribute, r.LogTypes) {
		return true
	}
	if attributeIn(res.Attributes(), NamespaceAttribute, r.Namespaces) {
		return true
	}
	if lr.SeverityNumber() == plog.SeverityNumberUnspecified && lr.SeverityText() == "" && len(r.BodyPatterns) > 0 {
		body := lr.Body().AsString()
		for _, re := range r.BodyPatterns {
			if re.MatchString(body) {
				return true
			}
		}
	}
	return false
}

// Exclusions returns the matchers to append to a log policy so that it keeps protected records.
// For a policy whose records have a severity text (hasSeverity), that is one negated,
// case-insensitive severity_text regex for the severities at or above MinSeverity; otherwise one
// negated body regex per body pattern. Both add a negated exact matcher on the resource attribute
// k8s.namespace.name per protected namespace and, per protected log type, a negated exact matcher
// on the resource attribute and one on the log attribute openshift.log.type.
//
// A record that has only a severity number cannot be excluded by severity, because a matcher
// cannot select on the severity number.
func (r Rules) Exclusions(hasSeverity bool) []v1alpha1.Matcher {
	var matchers []v1alpha1.Matcher
	if hasSeverity {
		matchers = append(matchers, v1alpha1.Matcher{
			LogField:        "severity_text",
			Regex:           new(severityRegex(r.MinSeverity)),
			CaseInsensitive: true,
			Negate:          true,
		})
	} else {
		for _, re := range r.BodyPatterns {
			matchers = append(matchers, v1alpha1.Matcher{
				LogField: "body",
				Regex:    new(re.String()),
				Negate:   true,
			})
		}
	}
	for _, namespace := range r.Namespaces {
		matchers = append(matchers, v1alpha1.Matcher{ResourceAttribute: NamespaceAttribute, Exact: new(namespace), Negate: true})
	}
	for _, logType := range r.LogTypes {
		matchers = append(matchers,
			v1alpha1.Matcher{ResourceAttribute: LogTypeAttribute, Exact: new(logType), Negate: true},
			v1alpha1.Matcher{LogAttribute: LogTypeAttribute, Exact: new(logType), Negate: true},
		)
	}
	return matchers
}

// protectsSeverityText reports whether text starts with the name of a severity at or above
// MinSeverity, ignoring case. It agrees with the regex of severityRegex.
func (r Rules) protectsSeverityText(text string) bool {
	text = strings.ToLower(text)
	for _, name := range protectedNames(r.MinSeverity) {
		if strings.HasPrefix(text, name) {
			return true
		}
	}
	return false
}

// severityRegex returns the regex, to match ignoring case, of the severity texts that start
// with the name of a severity at or above minSeverity. It is anchored at the start only, so
// variants such as "Warning" or "error:" match too.
func severityRegex(minSeverity plog.SeverityNumber) string {
	return "^(" + strings.Join(protectedNames(minSeverity), "|") + ")"
}

// protectedNames returns the lowercase names of the severities at or above minSeverity, from the
// lowest severity to the highest.
func protectedNames(minSeverity plog.SeverityNumber) []string {
	var names []string
	for _, s := range severityNames {
		if s.number >= minSeverity {
			names = append(names, s.name)
		}
	}
	return names
}

// attributeIn reports whether attrs has the attribute key with one of values.
func attributeIn(attrs pcommon.Map, key string, values []string) bool {
	if len(values) == 0 {
		return false
	}
	v, ok := attrs.Get(key)
	return ok && slices.Contains(values, v.AsString())
}
