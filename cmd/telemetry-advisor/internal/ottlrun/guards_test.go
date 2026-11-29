// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// deepNestedConditionConfig builds a filter config whose single condition nests
// depth parentheses, the shape whose parse time grows quadratically.
func deepNestedConditionConfig(depth int) map[string]any {
	cond := strings.Repeat("(", depth) + "true" + strings.Repeat(")", depth)
	return map[string]any{
		"error_mode": "propagate",
		"traces":     map[string]any{"span": []any{cond}},
	}
}

func spansInput(t *testing.T) []byte {
	t.Helper()
	input, err := os.ReadFile(filepath.Join("testdata", "spans.json"))
	if err != nil {
		t.Fatalf("read testdata/spans.json: %v", err)
	}
	return input
}

func TestRun_NestingDepthOverLimitIsConfigError(t *testing.T) {
	start := time.Now()
	res := Run(context.Background(), Request{
		Component: "filter",
		Config:    deepNestedConditionConfig(65),
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	elapsed := time.Since(start)

	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) == 0 {
		t.Fatal("expected at least one error")
	}
	if res.Errors[0].Stage != StageConfig {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageConfig)
	}
	if !strings.Contains(res.Errors[0].Message, "nests brackets") {
		t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, "nesting")
	}
	if elapsed > time.Second {
		t.Errorf("took %v, want well under a second", elapsed)
	}
}

// TestRun_BracketNestingOverLimitIsConfigError covers the other two brackets
// the depth guard counts. A 64 KiB config of nothing but a nested map literal
// has no parentheses at all and took 8.5 s to parse before they were counted.
func TestRun_BracketNestingOverLimitIsConfigError(t *testing.T) {
	cases := map[string]string{
		"map literal":  strings.Repeat(`{"k": `, 65) + `"v"` + strings.Repeat("}", 65),
		"list literal": strings.Repeat("[", 65) + `"v"` + strings.Repeat("]", 65),
	}
	for name, literal := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			res := Run(context.Background(), Request{
				Component: "transform",
				Config: map[string]any{
					"error_mode": "propagate",
					"trace_statements": []any{
						map[string]any{"context": "span", "statements": []any{
							`set(attributes["x"], ` + literal + `)`,
						}},
					},
				},
				Signal: SignalTraces,
				Input:  spansInput(t),
			})
			if res.OK {
				t.Fatalf("expected !OK, got %+v", res)
			}
			if res.Errors[0].Stage != StageConfig {
				t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageConfig)
			}
			if !strings.Contains(res.Errors[0].Message, "nests brackets") {
				t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, "nests brackets")
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Errorf("took %v, want well under a second", elapsed)
			}
		})
	}
}

// TestRun_RealisticNestingIsAccepted guards the other side: the depth guard
// counts "(", "[" and "{" together, so it must still accept the nesting
// ordinary statements use.
func TestRun_RealisticNestingIsAccepted(t *testing.T) {
	const cfg = `
error_mode: propagate
log_statements:
  - context: log
    statements:
      - 'merge_maps(attributes, {"route": Concat([attributes["a"], attributes["b"]], "/"), "n": Len(attributes["a"])}, "upsert")'
      - 'set(attributes["deep"], Concat([Concat([attributes["a"], attributes["b"]], ""), Concat([attributes["a"], attributes["b"]], "")], ""))'
`
	// The sample has no such attributes, so the statements fail at run time.
	// What matters here is that the config itself was accepted and parsed.
	res := run(t, "transform", SignalLogs, cfg, "logs.json")
	for _, e := range res.Errors {
		if e.Stage == StageConfig {
			t.Errorf("realistic nesting was rejected: %+v", e)
		}
	}
	if res.RecordsIn == 0 {
		t.Errorf("the config never ran: %+v", res.Errors)
	}
}

func TestRun_NestingDepthAtLimitIsAccepted(t *testing.T) {
	res := Run(context.Background(), Request{
		Component: "filter",
		Config:    deepNestedConditionConfig(64),
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	if !res.OK {
		t.Fatalf("expected OK at the limit, got errors: %+v", res.Errors)
	}
}

// statementCountConfig returns a transform config with count trivial statements.
func statementCountConfig(count int) map[string]any {
	statements := make([]any, count)
	for i := range statements {
		statements[i] = fmt.Sprintf(`set(attributes["k%d"], %d)`, i, i)
	}
	return map[string]any{
		"error_mode": "propagate",
		"trace_statements": []any{
			map[string]any{"context": "span", "statements": statements},
		},
	}
}

func TestRun_StatementCountAtLimitIsAccepted(t *testing.T) {
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    statementCountConfig(200),
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	if !res.OK {
		t.Fatalf("expected OK at the limit, got errors: %+v", res.Errors)
	}
}

func TestRun_TooManyStatementsIsConfigError(t *testing.T) {
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    statementCountConfig(201),
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) == 0 {
		t.Fatal("expected at least one error")
	}
	if res.Errors[0].Stage != StageConfig {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageConfig)
	}
	if !strings.Contains(res.Errors[0].Message, "statements") {
		t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, "statements")
	}
}

// TestRun_FilterLegacySpansKeyApplies covers the deprecated top-level "spans"
// include/exclude config: it does filter traces, so it must not be reported as
// a config that does nothing.
func TestRun_FilterLegacySpansKeyApplies(t *testing.T) {
	const cfg = `
error_mode: propagate
spans:
  exclude:
    match_type: strict
    span_names: ["GET /healthz"]
`
	res := run(t, "filter", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsOut != 1 {
		t.Errorf("RecordsOut = %d, want 1", res.RecordsOut)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "nothing in this config applies") {
			t.Errorf("warnings = %q, want no no-op warning", res.Warnings)
		}
	}
}

func TestRun_FilterConditionsKeyApplies(t *testing.T) {
	const cfg = `
error_mode: propagate
trace_conditions:
  - context: span
    conditions:
      - attributes["http.route"] == "/healthz"
`
	res := run(t, "filter", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsOut != 1 {
		t.Errorf("RecordsOut = %d, want 1", res.RecordsOut)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "nothing in this config applies") {
			t.Errorf("warnings = %q, want no no-op warning", res.Warnings)
		}
	}
}

// TestRun_InputDecodeErrorNamesTopLevelKey checks the hint that tells a caller
// which top-level key the signal's OTLP JSON needs.
func TestRun_InputDecodeErrorNamesTopLevelKey(t *testing.T) {
	for _, tc := range []struct {
		signal Signal
		key    string
	}{
		{SignalTraces, "resourceSpans"},
		{SignalLogs, "resourceLogs"},
		{SignalMetrics, "resourceMetrics"},
	} {
		t.Run(string(tc.signal), func(t *testing.T) {
			res := Run(context.Background(), Request{
				Component: "transform",
				Config:    map[string]any{},
				Signal:    tc.signal,
				Input:     []byte(`{"nope": [}`),
			})
			if res.OK {
				t.Fatalf("expected !OK, got %+v", res)
			}
			if len(res.Errors) == 0 {
				t.Fatal("expected at least one error")
			}
			if res.Errors[0].Stage != StageInput {
				t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageInput)
			}
			if !strings.Contains(res.Errors[0].Message, tc.key) {
				t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, tc.key)
			}
		})
	}
}
