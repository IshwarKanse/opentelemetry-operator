// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package telemetrypolicy turns TelemetryPolicy resources into OpenTelemetry collector
// configuration. Rendering to the filter and transform processors is the week-one backend;
// a later backend may target the upstream policy processor instead.
package telemetrypolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// Signal is the telemetry signal a rendered processor handles.
type Signal string

const (
	SignalLogs   Signal = "logs"
	SignalTraces Signal = "traces"
)

// Rendered is one TelemetryPolicy rendered as one collector processor.
type Rendered struct {
	// ProcessorID is the processor's component ID, such as "filter/policy-<suffix>".
	ProcessorID string
	// Signal is the signal whose pipelines the processor belongs in.
	Signal Signal
	// Config is the processor's own configuration. It holds only JSON-compatible values.
	Config map[string]any
}

var (
	// ErrUnsupported is returned for a valid policy that cannot be rendered yet.
	ErrUnsupported = errors.New("unsupported policy")
	// ErrInvalid is returned for a malformed policy.
	ErrInvalid = errors.New("invalid policy")
)

// logFields and traceFields map the supported logField and traceField values to OTTL paths.
var (
	logFields   = map[string]string{"body": "log.body", "severity_text": "log.severity_text"}
	traceFields = map[string]string{"name": "span.name"}
)

// alwaysSet holds the field paths that always have a string value, so exists would match
// every record.
var alwaysSet = map[string]bool{"log.severity_text": true, "span.name": true}

var ottlEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// Render renders a policy into the configuration of one filter or transform processor.
// It does not look at whether the policy is enabled.
func Render(p v1alpha1.TelemetryPolicy) (Rendered, error) {
	policy := p.Spec.Policy
	switch {
	case policy.Log != nil && policy.Trace != nil:
		return Rendered{}, fmt.Errorf("%w: both log and trace are set", ErrInvalid)
	case policy.Log != nil:
		return renderLog(p.Name, policy.Log)
	case policy.Trace != nil:
		return renderTrace(p.Name, policy.Trace)
	default:
		return Rendered{}, fmt.Errorf("%w: neither log nor trace is set", ErrInvalid)
	}
}

// ProcessorSuffix returns a component ID suffix for a policy name. It lower-cases the name,
// replaces every character outside [a-z0-9-] with "-" and appends "-" and the first 8 hex
// characters of the SHA-256 of the original name, so names that sanitize alike stay unique.
func ProcessorSuffix(policyName string) string {
	sanitized := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(policyName))
	sum := sha256.Sum256([]byte(policyName))
	return sanitized + "-" + hex.EncodeToString(sum[:4])
}

func renderLog(name string, target *v1alpha1.LogTarget) (Rendered, error) {
	condition, err := matchCondition(target.Match, SignalLogs)
	if err != nil {
		return Rendered{}, err
	}
	statements, err := removeStatements(target.Transform)
	if err != nil {
		return Rendered{}, err
	}
	switch target.Keep {
	case "none":
		// Dropped records need no transform, so the transform is not rendered.
		return Rendered{
			ProcessorID: "filter/policy-" + ProcessorSuffix(name),
			Signal:      SignalLogs,
			Config:      map[string]any{"error_mode": "ignore", "log_conditions": []any{condition}},
		}, nil
	case "", "all":
		if len(statements) == 0 {
			return Rendered{}, fmt.Errorf("%w: a log policy that keeps all records must remove attributes", ErrUnsupported)
		}
		return Rendered{
			ProcessorID: "transform/policy-" + ProcessorSuffix(name),
			Signal:      SignalLogs,
			Config: map[string]any{
				"error_mode": "ignore",
				"log_statements": []any{map[string]any{
					"context":    "log",
					"conditions": []any{condition},
					"statements": statements,
				}},
			},
		}, nil
	default:
		return Rendered{}, fmt.Errorf("%w: log keep %q", ErrUnsupported, target.Keep)
	}
}

func renderTrace(name string, target *v1alpha1.TraceTarget) (Rendered, error) {
	condition, err := matchCondition(target.Match, SignalTraces)
	if err != nil {
		return Rendered{}, err
	}
	if target.Keep == nil {
		return Rendered{}, fmt.Errorf("%w: a trace policy without keep has nothing to render", ErrUnsupported)
	}
	if target.Keep.Percentage != 0 {
		return Rendered{}, fmt.Errorf("%w: trace keep percentage %d", ErrUnsupported, target.Keep.Percentage)
	}
	return Rendered{
		ProcessorID: "filter/policy-" + ProcessorSuffix(name),
		Signal:      SignalTraces,
		Config:      map[string]any{"error_mode": "ignore", "trace_conditions": []any{condition}},
	}, nil
}

// removeStatements renders the attribute removals of a log transform as OTTL statements.
func removeStatements(transform *v1alpha1.LogTransform) ([]any, error) {
	if transform == nil {
		return nil, nil
	}
	statements := make([]any, 0, len(transform.Remove))
	for i, ref := range transform.Remove {
		switch {
		case ref.LogAttribute != "" && ref.ResourceAttribute != "":
			return nil, fmt.Errorf("%w: transform.remove[%d] sets both logAttribute and resourceAttribute", ErrInvalid, i)
		case ref.LogAttribute != "":
			statements = append(statements, "delete_key(log.attributes, "+ottlString(ref.LogAttribute)+")")
		case ref.ResourceAttribute != "":
			statements = append(statements, "delete_key(resource.attributes, "+ottlString(ref.ResourceAttribute)+")")
		default:
			return nil, fmt.Errorf("%w: transform.remove[%d] needs a non-empty logAttribute or resourceAttribute", ErrInvalid, i)
		}
	}
	return statements, nil
}

// matchCondition renders the matchers of a target as one OTTL condition.
func matchCondition(matchers []v1alpha1.Matcher, signal Signal) (string, error) {
	if len(matchers) == 0 {
		return "", fmt.Errorf("%w: match is empty", ErrInvalid)
	}
	conditions := make([]string, 0, len(matchers))
	for i := range matchers {
		condition, err := matcherCondition(&matchers[i], signal)
		if err != nil {
			return "", fmt.Errorf("match[%d]: %w", i, err)
		}
		conditions = append(conditions, condition)
	}
	return strings.Join(conditions, " and "), nil
}

func matcherCondition(m *v1alpha1.Matcher, signal Signal) (string, error) {
	path, err := matcherPath(m, signal)
	if err != nil {
		return "", err
	}
	condition, err := matcherExpression(m, path)
	if err != nil {
		return "", err
	}
	if m.Negate {
		condition = "not (" + condition + ")"
	}
	return condition, nil
}

// fieldKey is one of the field keys of a matcher.
type fieldKey struct {
	name   string
	value  string            // empty when the key is not set
	signal Signal            // the only signal the key applies to; empty for both
	prefix string            // for an attribute key, the OTTL path of the attribute map
	fields map[string]string // for a field key, the OTTL path of each supported value
}

// matcherPath returns the OTTL path of the one field key a matcher sets.
func matcherPath(m *v1alpha1.Matcher, signal Signal) (string, error) {
	keys := []fieldKey{
		{name: "logField", value: m.LogField, signal: SignalLogs, fields: logFields},
		{name: "logAttribute", value: m.LogAttribute, signal: SignalLogs, prefix: "log.attributes"},
		{name: "resourceAttribute", value: m.ResourceAttribute, prefix: "resource.attributes"},
		// The filter processor infers the context from the path and knows "scope", not the
		// legacy "instrumentation_scope".
		{name: "scopeAttribute", value: m.ScopeAttribute, prefix: "scope.attributes"},
		{name: "traceField", value: m.TraceField, signal: SignalTraces, fields: traceFields},
		{name: "spanAttribute", value: m.SpanAttribute, signal: SignalTraces, prefix: "span.attributes"},
	}
	var key *fieldKey
	for i := range keys {
		if keys[i].value == "" {
			continue
		}
		if key != nil {
			return "", fmt.Errorf("%w: a matcher sets both %s and %s", ErrInvalid, key.name, keys[i].name)
		}
		key = &keys[i]
	}
	if key == nil {
		return "", fmt.Errorf("%w: a matcher needs one non-empty field key", ErrInvalid)
	}
	if key.signal != "" && key.signal != signal {
		return "", fmt.Errorf("%w: %s cannot match %s", ErrInvalid, key.name, signal)
	}
	if key.fields == nil {
		return key.prefix + "[" + ottlString(key.value) + "]", nil
	}
	if path, ok := key.fields[key.value]; ok {
		return path, nil
	}
	return "", fmt.Errorf("%w: %s %q", ErrUnsupported, key.name, key.value)
}

// matcherExpression renders the one match key a matcher sets as an OTTL condition on path.
func matcherExpression(m *v1alpha1.Matcher, path string) (string, error) {
	set := 0
	for _, isSet := range []bool{m.Exact != nil, m.Regex != nil, m.StartsWith != nil, m.EndsWith != nil, m.Contains != nil, m.Exists != nil} {
		if isSet {
			set++
		}
	}
	if set != 1 {
		return "", fmt.Errorf("%w: a matcher needs exactly one match key, got %d", ErrInvalid, set)
	}

	var pattern string
	switch {
	case m.Exists != nil:
		if !*m.Exists {
			return "", fmt.Errorf("%w: exists: false; use exists: true with negate", ErrUnsupported)
		}
		if alwaysSet[path] {
			return "", fmt.Errorf("%w: exists on %s, which is always set", ErrUnsupported, path)
		}
		return path + " != nil", nil
	case m.Exact != nil:
		if !m.CaseInsensitive {
			return path + " == " + ottlString(*m.Exact), nil
		}
		pattern = "^" + regexp.QuoteMeta(*m.Exact) + "$"
	case m.Regex != nil:
		pattern = *m.Regex
	case m.StartsWith != nil:
		pattern = "^" + regexp.QuoteMeta(*m.StartsWith)
	case m.EndsWith != nil:
		pattern = regexp.QuoteMeta(*m.EndsWith) + "$"
	default:
		pattern = regexp.QuoteMeta(*m.Contains)
	}
	if m.CaseInsensitive {
		pattern = "(?i)" + pattern
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return "", fmt.Errorf("%w: pattern %q: %w", ErrInvalid, pattern, err)
	}
	return "IsMatch(" + path + ", " + ottlString(pattern) + ")", nil
}

// ottlString returns s as an OTTL string literal.
func ottlString(s string) string {
	return `"` + ottlEscaper.Replace(s) + `"`
}
