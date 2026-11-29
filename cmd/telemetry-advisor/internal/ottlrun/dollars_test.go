// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"strings"
	"testing"
)

// TestRun_CollectorDollarEscaping pins the collector's own rule: the resolver
// turns "$$" into "$" before a processor sees the config, so a config written
// for a real collector ("$$1" for a capture group) behaves the same here.
func TestRun_CollectorDollarEscaping(t *testing.T) {
	const cfg = `
error_mode: propagate
trace_statements:
  - context: span
    statements:
      - set(attributes["swapped"], name)
      - replace_pattern(attributes["swapped"], "^(\\w+) (.*)$$", "$$2")
`
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if strings.Contains(res.Output, `"stringValue":"$2"`) {
		t.Errorf("output has the literal $2, want the capture group: %s", res.Output)
	}
	if !strings.Contains(res.Output, `"stringValue":"/healthz"`) {
		t.Errorf("output missing the capture group result: %s", res.Output)
	}
}

func TestRun_EnvExpansionIsConfigError(t *testing.T) {
	const cfg = `
error_mode: propagate
trace_statements:
  - context: span
    statements:
      - set(attributes["home"], "${env:HOME}")
`
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) == 0 {
		t.Fatal("expected at least one error")
	}
	if res.Errors[0].Stage != StageConfig {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageConfig)
	}
	if !strings.Contains(res.Errors[0].Message, "${env:NAME}") {
		t.Errorf("Errors[0].Message = %q, missing the expansion hint", res.Errors[0].Message)
	}
}

// TestRun_EscapedExpansionIsNotRejected mirrors the collector: an odd number of
// "$" before "{" escapes the expansion, so "$${env:HOME}" is a literal.
func TestRun_EscapedExpansionIsNotRejected(t *testing.T) {
	const cfg = `
error_mode: propagate
trace_statements:
  - context: span
    statements:
      - set(attributes["literal"], "$${env:HOME}")
`
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if !strings.Contains(res.Output, `"stringValue":"${env:HOME}"`) {
		t.Errorf("output missing the literal ${env:HOME}: %s", res.Output)
	}
}
