// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// maskAndLenConfig masks the card number and records the route length on every span.
const maskAndLenConfig = `
error_mode: propagate
trace_statements:
  - context: span
    statements:
      - set(attributes["card.number"], "****") where attributes["card.number"] != nil
      - set(attributes["route.len"], Len(attributes["http.route"]))
`

// failingStatements sets a non-numeric attribute through Int(), which fails for
// every span. Tests prepend their own error_mode line.
const failingStatements = `
trace_statements:
  - context: span
    statements:
      - set(attributes["n"], Int(attributes["http.route"]) + 1)
`

// run decodes configYAML with sigs.k8s.io/yaml, reads testdata/<inputFile>, and executes Run.
func run(t *testing.T, component string, signal Signal, configYAML, inputFile string) Result {
	t.Helper()
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(configYAML), &cfg); err != nil {
		t.Fatalf("decode config YAML: %v", err)
	}
	input, err := os.ReadFile(filepath.Join("testdata", inputFile))
	if err != nil {
		t.Fatalf("read testdata/%s: %v", inputFile, err)
	}
	return Run(context.Background(), Request{
		Component: component,
		Config:    cfg,
		Signal:    signal,
		Input:     input,
	})
}

func TestRun_TransformTraces(t *testing.T) {
	res := run(t, "transform", SignalTraces, maskAndLenConfig, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsIn != 2 {
		t.Errorf("RecordsIn = %d, want 2", res.RecordsIn)
	}
	if res.RecordsOut != 2 {
		t.Errorf("RecordsOut = %d, want 2", res.RecordsOut)
	}
	if !strings.Contains(res.Output, `"stringValue":"****"`) {
		t.Errorf("Output missing masked card number: %s", res.Output)
	}
	if !strings.Contains(res.Output, `"route.len"`) {
		t.Errorf("Output missing route.len: %s", res.Output)
	}
	if res.EngineVersion != EngineVersion {
		t.Errorf("EngineVersion = %q, want %q", res.EngineVersion, EngineVersion)
	}
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %+v, want empty", res.Errors)
	}
}

func TestRun_FilterTraces(t *testing.T) {
	const cfg = `
error_mode: propagate
traces:
  span:
    - attributes["http.route"] == "/healthz"
`
	res := run(t, "filter", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsIn != 2 {
		t.Errorf("RecordsIn = %d, want 2", res.RecordsIn)
	}
	if res.RecordsOut != 1 {
		t.Errorf("RecordsOut = %d, want 1", res.RecordsOut)
	}
	if strings.Contains(res.Output, "GET /healthz") {
		t.Errorf("Output still contains the dropped span: %s", res.Output)
	}
}

func TestRun_FilterDropsEverything(t *testing.T) {
	const cfg = `
error_mode: propagate
traces:
  span:
    - "true"
`
	res := run(t, "filter", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsOut != 0 {
		t.Errorf("RecordsOut = %d, want 0", res.RecordsOut)
	}
	if res.Output != "" {
		t.Errorf("Output = %q, want empty", res.Output)
	}
}

func TestRun_Logs(t *testing.T) {
	const cfg = `
log_statements:
  - context: log
    statements:
      - set(severity_text, "ERROR") where attributes["level"] == "error"
`
	res := run(t, "transform", SignalLogs, cfg, "logs.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsIn != 3 {
		t.Errorf("RecordsIn = %d, want 3", res.RecordsIn)
	}
	if res.RecordsOut != 3 {
		t.Errorf("RecordsOut = %d, want 3", res.RecordsOut)
	}
	if !strings.Contains(res.Output, `"severityText":"ERROR"`) {
		t.Errorf("Output missing severityText ERROR: %s", res.Output)
	}
}

func TestRun_MetricsCountsDataPoints(t *testing.T) {
	const cfg = `
metrics:
  datapoint:
    - attributes["env"] == "dev"
`
	res := run(t, "filter", SignalMetrics, cfg, "metrics.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsIn != 3 {
		t.Errorf("RecordsIn = %d, want 3", res.RecordsIn)
	}
	if res.RecordsOut != 1 {
		t.Errorf("RecordsOut = %d, want 1", res.RecordsOut)
	}
}

func TestRun_ConfigError(t *testing.T) {
	const cfg = `
trace_statements:
  - context: span
    statements:
      - set(attributes["x"], NoSuchFunc())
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
	if !strings.Contains(res.Errors[0].Message, `undefined function "NoSuchFunc"`) {
		t.Errorf("Errors[0].Message = %q, missing undefined function", res.Errors[0].Message)
	}
	if res.RecordsOut != 0 {
		t.Errorf("RecordsOut = %d, want 0", res.RecordsOut)
	}
}

func TestRun_InputError(t *testing.T) {
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    map[string]any{},
		Signal:    SignalTraces,
		Input:     []byte(`{"resourceSpans": 5`),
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
}

func TestRun_RuntimeErrorPropagate(t *testing.T) {
	cfg := "error_mode: propagate\n" + failingStatements
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("Errors = %+v, want exactly one", res.Errors)
	}
	if res.Errors[0].Stage != StageRuntime {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageRuntime)
	}
	if res.Errors[0].Suppressed {
		t.Error("Errors[0].Suppressed = true, want false")
	}
	if !strings.Contains(res.Errors[0].Message, "strconv.ParseInt") {
		t.Errorf("Errors[0].Message = %q, missing strconv.ParseInt", res.Errors[0].Message)
	}
	if res.RecordsOut != 0 {
		t.Errorf("RecordsOut = %d, want 0", res.RecordsOut)
	}
	if res.Output != "" {
		t.Errorf("Output = %q, want empty", res.Output)
	}
}

func TestRun_RuntimeErrorIgnore(t *testing.T) {
	cfg := "error_mode: ignore\n" + failingStatements
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	var found bool
	for _, e := range res.Errors {
		if e.Stage == StageRuntime {
			found = true
			if !e.Suppressed {
				t.Error("runtime error Suppressed = false, want true")
			}
		}
	}
	if !found {
		t.Fatalf("expected a runtime error, got %+v", res.Errors)
	}
	if res.RecordsOut != 2 {
		t.Errorf("RecordsOut = %d, want 2", res.RecordsOut)
	}
	var warned bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "failed to execute statement") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("expected a warning containing %q, got %+v", "failed to execute statement", res.Warnings)
	}
}

func TestRun_RuntimeErrorSilent(t *testing.T) {
	cfg := "error_mode: silent\n" + failingStatements
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	var found bool
	for _, e := range res.Errors {
		if e.Stage == StageRuntime {
			found = true
			if !e.Suppressed {
				t.Error("runtime error Suppressed = false, want true")
			}
		}
	}
	if !found {
		t.Fatalf("expected a runtime error, got %+v", res.Errors)
	}
	if res.RecordsOut != 2 {
		t.Errorf("RecordsOut = %d, want 2", res.RecordsOut)
	}
}

func TestRun_DefaultErrorModeHidesFailure(t *testing.T) {
	res := run(t, "transform", SignalTraces, failingStatements, "spans.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	var found bool
	for _, e := range res.Errors {
		if e.Stage == StageRuntime {
			found = true
			if !e.Suppressed {
				t.Error("runtime error Suppressed = false, want true")
			}
		}
	}
	if !found {
		t.Fatalf("expected a runtime error, got %+v", res.Errors)
	}
	if res.RecordsOut != 2 {
		t.Errorf("RecordsOut = %d, want 2", res.RecordsOut)
	}
	var warned bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "failed to execute statement") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("expected a warning containing %q, got %+v", "failed to execute statement", res.Warnings)
	}
}

// decodeConfigYAML decodes configYAML the same way run does, but returns the
// map so a test can hold a reference to it (e.g. to check it wasn't mutated).
func decodeConfigYAML(t *testing.T, configYAML string) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(configYAML), &cfg); err != nil {
		t.Fatalf("decode config YAML: %v", err)
	}
	return cfg
}

// groupErrorModeConfig sets a group-level error_mode that overrides the
// top-level "propagate", hiding the group's failures from the primary pass.
const groupErrorModeConfig = `
error_mode: propagate
trace_statements:
  - context: span
    error_mode: silent
    statements:
      - set(attributes["n"], Int(attributes["http.route"]) + 1)
`

func TestRun_GroupErrorModeHidesFailure(t *testing.T) {
	cfg := decodeConfigYAML(t, groupErrorModeConfig)
	input, err := os.ReadFile(filepath.Join("testdata", "spans.json"))
	if err != nil {
		t.Fatalf("read testdata/spans.json: %v", err)
	}
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    cfg,
		Signal:    SignalTraces,
		Input:     input,
	})
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("Errors = %+v, want exactly one", res.Errors)
	}
	if res.Errors[0].Stage != StageRuntime {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageRuntime)
	}
	if !res.Errors[0].Suppressed {
		t.Error("Errors[0].Suppressed = false, want true")
	}
	if res.RecordsOut != 2 {
		t.Errorf("RecordsOut = %d, want 2", res.RecordsOut)
	}
}

func TestRun_StrictPassDoesNotMutateConfig(t *testing.T) {
	cfg := decodeConfigYAML(t, groupErrorModeConfig)
	input, err := os.ReadFile(filepath.Join("testdata", "spans.json"))
	if err != nil {
		t.Fatalf("read testdata/spans.json: %v", err)
	}
	_ = Run(context.Background(), Request{
		Component: "transform",
		Config:    cfg,
		Signal:    SignalTraces,
		Input:     input,
	})

	if got, _ := cfg["error_mode"].(string); got != "propagate" {
		t.Errorf("top-level error_mode mutated: got %q, want %q", got, "propagate")
	}
	groups, ok := cfg["trace_statements"].([]any)
	if !ok || len(groups) != 1 {
		t.Fatalf("trace_statements = %#v, want a single-element list", cfg["trace_statements"])
	}
	group, ok := groups[0].(map[string]any)
	if !ok {
		t.Fatalf("trace_statements[0] = %#v, want a map", groups[0])
	}
	if got, _ := group["error_mode"].(string); got != "silent" {
		t.Errorf("group error_mode mutated: got %q, want %q", got, "silent")
	}
}

// filterGroupErrorModeConfig sets a group-level error_mode on a
// trace_conditions entry that overrides the top-level "propagate".
const filterGroupErrorModeConfig = `
error_mode: propagate
trace_conditions:
  - context: span
    error_mode: silent
    conditions:
      - Int(attributes["http.route"]) == 1
`

func TestRun_FilterGroupErrorModeHidesFailure(t *testing.T) {
	res := run(t, "filter", SignalTraces, filterGroupErrorModeConfig, "spans.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) != 1 {
		t.Fatalf("Errors = %+v, want exactly one", res.Errors)
	}
	if res.Errors[0].Stage != StageRuntime {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageRuntime)
	}
	if !res.Errors[0].Suppressed {
		t.Error("Errors[0].Suppressed = false, want true")
	}
	if res.RecordsOut != 2 {
		t.Errorf("RecordsOut = %d, want 2", res.RecordsOut)
	}
}

func TestRun_WrongSignal(t *testing.T) {
	res := run(t, "transform", SignalTraces, maskAndLenConfig, "logs.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) == 0 {
		t.Fatal("expected at least one error")
	}
	if res.Errors[0].Stage != StageInput {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageInput)
	}
	if !strings.Contains(res.Errors[0].Message, "no traces found in input") {
		t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, "no traces found in input")
	}
}

func TestRun_FullCollectorConfigRejected(t *testing.T) {
	cases := map[string]string{
		"processors key": `
processors:
  transform:
    trace_statements: []
`,
		"component-named key": `
transform:
  trace_statements: []
`,
	}
	for name, cfgYAML := range cases {
		t.Run(name, func(t *testing.T) {
			res := run(t, "transform", SignalTraces, cfgYAML, "spans.json")
			if res.OK {
				t.Fatalf("expected !OK, got %+v", res)
			}
			if len(res.Errors) == 0 {
				t.Fatal("expected at least one error")
			}
			if res.Errors[0].Stage != StageConfig {
				t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageConfig)
			}
			if !strings.Contains(res.Errors[0].Message, "only the processor's own configuration") {
				t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, "only the processor's own configuration")
			}
		})
	}
}

func TestRun_NoStatementsForSignal(t *testing.T) {
	const cfg = `
log_statements:
  - context: log
    statements:
      - set(severity_text, "ERROR")
`
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsIn != 2 {
		t.Errorf("RecordsIn = %d, want 2", res.RecordsIn)
	}
	if res.RecordsOut != 2 {
		t.Errorf("RecordsOut = %d, want 2", res.RecordsOut)
	}
	var warned bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "nothing in this config applies to traces") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("expected a warning containing %q, got %+v", "nothing in this config applies to traces", res.Warnings)
	}
}

// TestRun_NoopConfigSkipsStrictPass covers M2: when nothing in the config runs
// against this signal there is no hidden failure to look for, so the strict
// error_mode re-run is not worth the second pass.
func TestRun_NoopConfigSkipsStrictPass(t *testing.T) {
	var strictRan bool
	beforeStrictPass = func(*passGuard) { strictRan = true }
	t.Cleanup(func() { beforeStrictPass = nil })

	const cfg = `
log_statements:
  - context: log
    statements:
      - set(severity_text, "ERROR")
`
	res := run(t, "transform", SignalTraces, cfg, "spans.json")
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if strictRan {
		t.Error("the strict error_mode re-run ran for a config that does nothing here")
	}

	// A config that does apply still gets its strict re-run.
	strictRan = false
	if res := run(t, "transform", SignalTraces, failingStatements, "spans.json"); res.OK {
		t.Fatalf("expected !OK for the failing config, got %+v", res)
	}
	if !strictRan {
		t.Error("the strict error_mode re-run did not run for a config that applies")
	}
}

func TestRun_InputTooLarge(t *testing.T) {
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    map[string]any{},
		Signal:    SignalTraces,
		Input:     make([]byte, MaxInputBytes+1),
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
	if !strings.Contains(res.Errors[0].Message, "exceeds") {
		t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, "exceeds")
	}
}

func TestRun_UnknownComponent(t *testing.T) {
	res := Run(context.Background(), Request{
		Component: "batch",
		Config:    map[string]any{},
		Signal:    SignalTraces,
		Input:     []byte(`{}`),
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
	if !strings.Contains(res.Errors[0].Message, "transform or filter") {
		t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, "transform or filter")
	}
}

// TestRun_NilConfig is a regression test: a nil Config map (e.g. decoded from
// an empty YAML document) must not panic the strict error_mode re-run pass.
func TestRun_NilConfig(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("testdata", "spans.json"))
	if err != nil {
		t.Fatalf("read testdata/spans.json: %v", err)
	}
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    nil,
		Signal:    SignalTraces,
		Input:     input,
	})
	if !res.OK {
		t.Fatalf("expected OK, got errors: %+v", res.Errors)
	}
	if res.RecordsIn != 2 || res.RecordsOut != 2 {
		t.Errorf("RecordsIn/RecordsOut = %d/%d, want 2/2", res.RecordsIn, res.RecordsOut)
	}
}

func TestEngineVersionMatchesGoMod(t *testing.T) {
	data, err := os.ReadFile("../../../../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	content := string(data)
	want := "v" + EngineVersion
	for _, mod := range []string{
		"github.com/open-telemetry/opentelemetry-collector-contrib/processor/transformprocessor",
		"github.com/open-telemetry/opentelemetry-collector-contrib/processor/filterprocessor",
	} {
		var found string
		for line := range strings.SplitSeq(content, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, mod+" ") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					found = fields[1]
				}
			}
		}
		if found != want {
			t.Errorf("go.mod require for %s = %q, want %q", mod, found, want)
		}
	}
}
