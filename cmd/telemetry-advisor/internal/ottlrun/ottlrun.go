// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package ottlrun runs a single OpenTelemetry Collector transform or filter
// processor config, in-process, against one sample OTLP document. It makes
// no Kubernetes API calls and has no side effects: no files, network, or
// environment access at run time.
//
// The config comes from a model and may be pathological, so every pass runs
// under a time and heap budget it cannot ignore (see cancel.go), one pass runs
// at a time, and the config and the output are both bounded (see guards.go).
package ottlrun

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/otel/metric/noop"
	nooptrace "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"
)

// EngineVersion is the processor version this engine is built against (no
// "v" prefix); kept in sync with go.mod by TestEngineVersionMatchesGoMod.
const EngineVersion = "0.166.0"

// MaxInputBytes is the largest OTLP JSON document Run accepts.
const MaxInputBytes = 1 << 20

// Signal identifies which OTLP signal a document and processor config target.
type Signal string

const (
	SignalTraces  Signal = "traces"
	SignalLogs    Signal = "logs"
	SignalMetrics Signal = "metrics"
)

// Stage identifies which phase of Run produced a StageError.
const (
	StageConfig  = "config"
	StageInput   = "input"
	StageRuntime = "runtime"
)

// Request is one OTTL dry-run request: a processor's own config and one
// sample OTLP document to run it against.
type Request struct {
	Component string         // "transform" or "filter"
	Config    map[string]any // the processor's own config, already decoded
	Signal    Signal
	Input     []byte // one OTLP JSON document
}

// StageError describes a single failure at one stage of Run.
type StageError struct {
	Stage      string `json:"stage" jsonschema:"Stage at which the error occurred: config, input, or runtime"`
	Message    string `json:"message" jsonschema:"Human-readable error message"`
	Suppressed bool   `json:"suppressed" jsonschema:"Whether the processor's own error_mode would have hidden this error from a real pipeline"`
}

// Result is the outcome of running one processor config against one sample
// document. Run never returns a Go error: every failure is a StageError here.
type Result struct {
	OK            bool         `json:"ok" jsonschema:"Whether the run completed with no errors. Treat ok=false as a failed test, including when every error is suppressed: a suppressed error is one error_mode hid, not one that did not happen"`
	Errors        []StageError `json:"errors" jsonschema:"Errors encountered while building or running the config"`
	Warnings      []string     `json:"warnings" jsonschema:"Non-fatal warnings, such as captured processor log lines or config that does nothing"`
	RecordsIn     int          `json:"records_in" jsonschema:"Number of records (spans, log records, or data points) in the input"`
	RecordsOut    int          `json:"records_out" jsonschema:"Number of records (spans, log records, or data points) in the output"`
	Output        string       `json:"output" jsonschema:"The resulting OTLP JSON document, empty when nothing was emitted"`
	EngineVersion string       `json:"engine_version" jsonschema:"The opentelemetry-collector-contrib processor version used to run the config"`
}

// Run builds the named processor from cfg, runs it against one OTLP JSON
// document, and reports what happened. It never returns a Go error.
func Run(ctx context.Context, req Request) Result {
	res := Result{Errors: []StageError{}, Warnings: []string{}, EngineVersion: EngineVersion}

	if !isSupportedComponent(req.Component) {
		res.Errors = append(res.Errors, StageError{
			Stage:   StageConfig,
			Message: fmt.Sprintf("unsupported component %q: engine only runs transform or filter processors", req.Component),
		})
		return res
	}

	if len(req.Input) > MaxInputBytes {
		res.Errors = append(res.Errors, StageError{
			Stage:   StageInput,
			Message: fmt.Sprintf("input of %d bytes exceeds the %d byte limit", len(req.Input), MaxInputBytes),
		})
		return res
	}

	if msg := rejectFullCollectorConfig(req.Config); msg != "" {
		res.Errors = append(res.Errors, StageError{Stage: StageConfig, Message: msg})
		return res
	}

	// Parsing OTTL is not cancellable, so what the config can ask the parser
	// for is bounded before any pass starts.
	if msg := checkConfigGuards(req.Config); msg != "" {
		res.Errors = append(res.Errors, StageError{Stage: StageConfig, Message: msg})
		return res
	}

	cfgMap, msg := resolveConfigStrings(req.Config)
	if msg != "" {
		res.Errors = append(res.Errors, StageError{Stage: StageConfig, Message: msg})
		return res
	}

	primary := runPrimaryPass(ctx, req.Component, req.Signal, cfgMap, req.Input)
	if stage, message, failed := passFailure(primary); failed {
		res.Errors = append(res.Errors, StageError{Stage: stage, Message: message})
		return res
	}

	res.RecordsIn = primary.recordsIn
	res.RecordsOut = primary.recordsOut
	res.Output = primary.output

	noopWarn := noopWarning(req.Component, req.Signal, cfgMap)
	if noopWarn != "" {
		res.Warnings = append(res.Warnings, noopWarn)
	}
	res.Warnings = append(res.Warnings, primary.warnings...)

	switch {
	case primary.consumeErr != nil:
		// A Consume call only returns an error in error_mode "propagate"; treat
		// it as the real, unsuppressed failure regardless of what mode said.
		res.Errors = append(res.Errors, StageError{Stage: StageRuntime, Message: primary.consumeErr.Error(), Suppressed: false})
		res.RecordsOut = 0
		res.Output = ""
	case noopWarn != "":
		// Nothing in this config runs against this signal, so there is no
		// hidden failure for a strict re-run to find.
	case needsStrictCheck(req.Component, req.Signal, cfgMap):
		// The top-level error_mode, or a statement/condition group's own
		// error_mode, hid a failure from the primary pass; re-run strictly
		// (every group forced to "propagate" too) to find out whether there was one.
		strict := runStrictPass(ctx, req.Component, req.Signal, cfgMap, req.Input)
		// passFailure first: under forced "propagate" an aborted pass comes
		// back as a consumeErr too, and that is the engine giving up, not an
		// OTTL failure the config's error_mode was hiding.
		if _, message, failed := passFailure(strict); failed {
			res.Errors = append(res.Errors, StageError{Stage: StageRuntime, Message: "strict error_mode check: " + message})
		} else if strict.consumeErr != nil {
			res.Errors = append(res.Errors, StageError{Stage: StageRuntime, Message: strict.consumeErr.Error(), Suppressed: true})
		}
	}

	res.OK = len(res.Errors) == 0
	return res
}

// passFailure maps the ways a pass can fail before it produced a usable result
// onto a stage and a message. The guard is checked first: once a pass was
// aborted, anything else it reported was a consequence of that.
func passFailure(out passOutput) (stage, message string, failed bool) {
	switch {
	case out.fatal != nil:
		return StageRuntime, out.fatal.Error(), true
	case out.abortErr != nil:
		return StageRuntime, out.abortErr.Error(), true
	case out.buildErr != nil:
		return StageConfig, out.buildErr.Error(), true
	case out.decodeErr != nil:
		return StageInput, out.decodeErr.Error(), true
	case out.outputErr != nil:
		return StageRuntime, out.outputErr.Error(), true
	default:
		return "", "", false
	}
}

// fullCollectorConfigKeys mark a pasted full collector config, or a config
// wrapped under its own component name, rather than the processor's own settings.
var fullCollectorConfigKeys = []string{"processors", "receivers", "exporters", "service", "transform", "filter"}

func rejectFullCollectorConfig(cfg map[string]any) string {
	for _, key := range fullCollectorConfigKeys {
		if _, present := cfg[key]; present {
			return fmt.Sprintf("config must contain only the processor's own configuration; remove the top-level %q key", key)
		}
	}
	return ""
}

// transformSignalKeys maps a signal to the transform processor config key that
// must be present and non-empty for the processor to act on that signal.
var transformSignalKeys = map[Signal]string{
	SignalTraces:  "trace_statements",
	SignalLogs:    "log_statements",
	SignalMetrics: "metric_statements",
}

// filterSignalKeys lists, per signal, every filterprocessor Config key that
// makes it act on that signal at v0.166.0: the context-inferred
// "<signal>_conditions" key, the deprecated per-signal struct ("traces: {span:
// [...]}", "metrics", "logs"), and, for traces only, the older "spans"
// include/exclude match config. Any one of them counts as "applies".
var filterSignalKeys = map[Signal][]string{
	SignalTraces:  {"trace_conditions", "traces", "spans"},
	SignalLogs:    {"log_conditions", "logs"},
	SignalMetrics: {"metric_conditions", "metrics"},
}

var filterConditionsKeys = map[Signal]string{
	SignalTraces:  "trace_conditions",
	SignalLogs:    "log_conditions",
	SignalMetrics: "metric_conditions",
}

// noopWarning returns a warning message when cfg has nothing that applies to
// signal, or "" when it does.
func noopWarning(componentName string, signal Signal, cfg map[string]any) string {
	var applies bool
	switch componentName {
	case "transform":
		val, present := cfg[transformSignalKeys[signal]]
		applies = present && !isEmptyList(val)
	case "filter":
		for _, key := range filterSignalKeys[signal] {
			if _, present := cfg[key]; present {
				applies = true
				break
			}
		}
	}
	if applies {
		return ""
	}
	return fmt.Sprintf("nothing in this config applies to %s", signal)
}

func isEmptyList(val any) bool {
	list, ok := val.([]any)
	return !ok || len(list) == 0
}

// groupsKey returns the config key whose value is a list of statement/condition
// groups for componentName and signal (e.g. "trace_statements", "trace_conditions"),
// or "" if componentName has none. Each group in that list may carry its own
// "error_mode", overriding the top-level one for just that group.
func groupsKey(componentName string, signal Signal) string {
	switch componentName {
	case "transform":
		return transformSignalKeys[signal]
	case "filter":
		return filterConditionsKeys[signal]
	default:
		return ""
	}
}

// needsStrictCheck reports whether a strict, forced-"propagate" re-run is
// needed to find failures the config's error_mode (top-level, or overridden
// in one statement/condition group) would otherwise hide.
func needsStrictCheck(componentName string, signal Signal, cfgMap map[string]any) bool {
	mode, _ := cfgMap["error_mode"].(string)
	if !strings.EqualFold(mode, "propagate") {
		return true
	}
	groups, _ := cfgMap[groupsKey(componentName, signal)].([]any)
	for _, g := range groups {
		group, ok := g.(map[string]any)
		if !ok {
			continue
		}
		groupMode, _ := group["error_mode"].(string)
		if groupMode != "" && !strings.EqualFold(groupMode, "propagate") {
			return true
		}
	}
	return false
}

// buildStrictConfig returns a copy of cfgMap with error_mode forced to
// "propagate" at the top level and inside every group under
// groupsKey(componentName, signal), without mutating cfgMap or its nested
// maps/slices.
func buildStrictConfig(componentName string, signal Signal, cfgMap map[string]any) map[string]any {
	strictCfg := make(map[string]any, len(cfgMap)+1)
	maps.Copy(strictCfg, cfgMap)
	strictCfg["error_mode"] = "propagate"

	key := groupsKey(componentName, signal)
	groups, ok := cfgMap[key].([]any)
	if !ok {
		return strictCfg
	}
	strictGroups := make([]any, len(groups))
	for i, g := range groups {
		group, ok := g.(map[string]any)
		if !ok {
			strictGroups[i] = g
			continue
		}
		strictGroup := make(map[string]any, len(group)+1)
		maps.Copy(strictGroup, group)
		strictGroup["error_mode"] = "propagate"
		strictGroups[i] = strictGroup
	}
	strictCfg[key] = strictGroups
	return strictCfg
}

// decodeConfig decodes and validates cfgMap into the processor's own Config type.
func decodeConfig(factory processor.Factory, cfgMap map[string]any) (component.Config, error) {
	cfg := factory.CreateDefaultConfig()
	if err := confmap.NewFromStringMap(cfgMap).Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if err := confmap.Validate(cfg); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	return cfg, nil
}

// newSettings builds a processor.Settings by hand: no *test package (the
// package must not link testing/testify into the built binary), just the
// collector's own noop telemetry providers plus our own logger.
func newSettings(factory processor.Factory, logger *zap.Logger) processor.Settings {
	return processor.Settings{
		ID: component.NewID(factory.Type()),
		TelemetrySettings: component.TelemetrySettings{
			Logger:         logger,
			TracerProvider: nooptrace.NewTracerProvider(),
			MeterProvider:  noop.NewMeterProvider(),
			Resource:       pcommon.NewResource(),
		},
		BuildInfo: component.NewDefaultBuildInfo(),
	}
}

// nopHost is a minimal component.Host: the processors this package runs
// never look up extensions, so an empty map is enough.
type nopHost struct{}

func (nopHost) GetExtensions() map[component.ID]component.Component {
	return map[component.ID]component.Component{}
}

// tracesSink, logsSink and metricsSink are minimal consumer.{Traces,Logs,Metrics}
// implementations: the processors under test here call Consume at most once
// per pass, so capturing that one call is all that's needed.
type tracesSink struct {
	received ptrace.Traces
	got      bool
}

func (*tracesSink) Capabilities() consumer.Capabilities { return consumer.Capabilities{} }

func (s *tracesSink) ConsumeTraces(_ context.Context, td ptrace.Traces) error {
	s.received, s.got = td, true
	return nil
}

type logsSink struct {
	received plog.Logs
	got      bool
}

func (*logsSink) Capabilities() consumer.Capabilities { return consumer.Capabilities{} }

func (s *logsSink) ConsumeLogs(_ context.Context, ld plog.Logs) error {
	s.received, s.got = ld, true
	return nil
}

type metricsSink struct {
	received pmetric.Metrics
	got      bool
}

func (*metricsSink) Capabilities() consumer.Capabilities { return consumer.Capabilities{} }

func (s *metricsSink) ConsumeMetrics(_ context.Context, md pmetric.Metrics) error {
	s.received, s.got = md, true
	return nil
}

// passOutput is the outcome of building and running one processor instance once.
type passOutput struct {
	fatal      error // panic, deadline, caller cancel, or engine busy; nothing else here is meaningful
	abortErr   error // the pass ran out of time or heap budget while running: stage runtime
	buildErr   error // decode/validate/create/start failure: stage config
	decodeErr  error // input decode failure, including "wrong signal": stage input
	consumeErr error // error returned by Consume{Traces,Logs,Metrics}: stage runtime
	outputErr  error // the result could not be marshaled, or is too large: stage runtime
	recordsIn  int
	recordsOut int
	output     string
	warnings   []string
}

// runPrimaryPass runs cfgMap as given, capturing warn-level processor logs as warnings.
func runPrimaryPass(ctx context.Context, componentName string, signal Signal, cfgMap map[string]any, input []byte) passOutput {
	logger, warnings := newCaptureLogger()
	return runPass(ctx, func(passCtx context.Context, g *passGuard) passOutput {
		out := execute(passCtx, componentName, signal, cfgMap, input, logger, g)
		if out.buildErr == nil && out.decodeErr == nil {
			out.warnings = warnings.warnings()
		}
		return out
	})
}

// beforeStrictPass is a test hook that runs inside the strict pass goroutine,
// with that pass's own guard.
var beforeStrictPass func(g *passGuard)

// runStrictPass re-runs a copy of cfgMap with error_mode forced to "propagate"
// everywhere (top level and every statement/condition group), to detect
// failures the real error_mode would hide. Its logger discards everything.
func runStrictPass(ctx context.Context, componentName string, signal Signal, cfgMap map[string]any, input []byte) passOutput {
	return runPass(ctx, func(passCtx context.Context, g *passGuard) passOutput {
		if beforeStrictPass != nil {
			beforeStrictPass(g)
		}
		// Built inside the recovered closure: a bug in buildStrictConfig (it has
		// already had one: a nil-map write) must become a runtime StageError, not
		// a crash escaping Run.
		strictCfg := buildStrictConfig(componentName, signal, cfgMap)
		return execute(passCtx, componentName, signal, strictCfg, input, zap.NewNop(), g)
	})
}

// runPass runs fn on its own goroutine, under the engine's one-at-a-time slot
// and fn's own time and heap budget. It turns a panic, the budget, or a caller
// cancel into passOutput.fatal instead of crashing or hanging Run. The slot is
// released by the goroutine itself, so a pass that outlives this call keeps it
// until it has really exited.
func runPass(ctx context.Context, fn func(ctx context.Context, g *passGuard) passOutput) passOutput {
	if err := acquireEngineSlot(ctx); err != nil {
		return passOutput{fatal: err}
	}

	passCtx, cancel := context.WithTimeout(ctx, passBudget)
	guard := &passGuard{}
	finished := make(chan struct{})
	go watchPass(passCtx, guard, finished, maxPassHeapBytes, heapSampleInterval)

	ch := make(chan passOutput, 1)
	go func() {
		defer releaseEngineSlot()
		defer cancel()
		defer close(finished)
		defer func() {
			if r := recover(); r != nil {
				ch <- passOutput{fatal: fmt.Errorf("panic while running processor: %v", r)}
			}
		}()
		ch <- fn(passCtx, guard)
	}()

	finishedOutput := func(out passOutput) passOutput {
		// Whatever the pass reported, an aborted pass produced partial work.
		if out.abortErr == nil {
			out.abortErr = guard.abortErr()
		}
		return out
	}
	select {
	case out := <-ch:
		return finishedOutput(out)
	case <-passCtx.Done():
		// The pass goroutine sends its output before it cancels passCtx, so an
		// output that is there now came from a pass that finished.
		select {
		case out := <-ch:
			return finishedOutput(out)
		default:
			return passOutput{fatal: passStopError(ctx, passCtx)}
		}
	}
}

// passStopError says why a pass was given up on: the caller cancelled, or the
// engine's own budget ran out.
func passStopError(callerCtx, passCtx context.Context) error {
	if errors.Is(callerCtx.Err(), context.Canceled) {
		return fmt.Errorf("run cancelled by the caller: %w", callerCtx.Err())
	}
	return fmt.Errorf("execution deadline exceeded: %w", passCtx.Err())
}

// execute decodes cfgMap, builds the processor for signal, and runs it against
// input. Every OTTL function the processor can call is wrapped so that g stops
// the pass when it runs out of time or heap budget.
func execute(ctx context.Context, componentName string, signal Signal, cfgMap map[string]any, input []byte, logger *zap.Logger, g *passGuard) passOutput {
	factory, ok := guardedFactory(componentName, g)
	if !ok {
		return passOutput{buildErr: fmt.Errorf("unsupported component %q", componentName)}
	}

	cfg, err := decodeConfig(factory, cfgMap)
	if err != nil {
		return passOutput{buildErr: err}
	}

	settings := newSettings(factory, logger)

	switch signal {
	case SignalTraces:
		return runTraces(ctx, factory, settings, cfg, input, g)
	case SignalLogs:
		return runLogs(ctx, factory, settings, cfg, input, g)
	case SignalMetrics:
		return runMetrics(ctx, factory, settings, cfg, input, g)
	default:
		return passOutput{buildErr: fmt.Errorf("unsupported signal %q", signal)}
	}
}

// beforeConsume is a test hook that runs with the pass's guard once the
// processor is built and the input is decoded, immediately before the pass
// consumes it: the one point a test can trip the guard mid-execution, where a
// real heap or budget trip lands, rather than during the parse.
var beforeConsume func(g *passGuard)

func runGuardHook(g *passGuard) {
	if beforeConsume != nil {
		beforeConsume(g)
	}
}

// inputTopLevelKeys names the OTLP JSON key a document of each signal starts
// with, so a decode failure can say what was expected.
var inputTopLevelKeys = map[Signal]string{
	SignalTraces:  "resourceSpans",
	SignalLogs:    "resourceLogs",
	SignalMetrics: "resourceMetrics",
}

// inputDecodeError wraps a pdata decode failure with the key the document
// should have started with.
func inputDecodeError(signal Signal, err error) error {
	return fmt.Errorf("decode %s input: expected an OTLP JSON document with a top-level %q key: %w",
		signal, inputTopLevelKeys[signal], err)
}

// noRecordsError says that a document of the right shape held no records of
// this signal, naming the key it should have held them under.
func noRecordsError(signal Signal) error {
	return fmt.Errorf("no %s found in input: expected an OTLP JSON document with a top-level %q key",
		signal, inputTopLevelKeys[signal])
}

// boundedOutput marshals one pass's result, refusing a document larger than
// the output bound. The proto size is a cheap estimate that refuses the worst
// cases before anything is marshaled.
func boundedOutput(protoSize int, marshal func() ([]byte, error)) (string, error) {
	if protoSize > maxOutputBytes {
		return "", outputTooLargeError()
	}
	marshaled, err := marshal()
	if err != nil {
		return "", fmt.Errorf("marshal output: %w", err)
	}
	if len(marshaled) > maxOutputBytes {
		return "", outputTooLargeError()
	}
	return string(marshaled), nil
}

func outputTooLargeError() error {
	return fmt.Errorf("output exceeds %d bytes; use a smaller sample", maxOutputBytes)
}

func runTraces(ctx context.Context, factory processor.Factory, settings processor.Settings, cfg component.Config, input []byte, g *passGuard) passOutput {
	sink := &tracesSink{}
	proc, err := factory.CreateTraces(ctx, settings, cfg, sink)
	if err != nil {
		return passOutput{buildErr: fmt.Errorf("create traces processor: %w", err)}
	}
	if err = proc.Start(ctx, nopHost{}); err != nil {
		return passOutput{buildErr: fmt.Errorf("start traces processor: %w", err)}
	}
	defer func() { _ = proc.Shutdown(ctx) }()

	data, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces(input)
	if err != nil {
		return passOutput{decodeErr: inputDecodeError(SignalTraces, err)}
	}
	recordsIn := data.SpanCount()
	if recordsIn == 0 {
		return passOutput{decodeErr: noRecordsError(SignalTraces)}
	}

	runGuardHook(g)
	out := passOutput{recordsIn: recordsIn, consumeErr: proc.ConsumeTraces(ctx, data)}
	if !sink.got {
		return out
	}
	out.recordsOut = sink.received.SpanCount()
	if out.abortErr = g.abortErr(); out.abortErr != nil {
		return out
	}
	out.output, out.outputErr = boundedOutput(
		(&ptrace.ProtoMarshaler{}).TracesSize(sink.received),
		func() ([]byte, error) { return (&ptrace.JSONMarshaler{}).MarshalTraces(sink.received) })
	return out
}

func runLogs(ctx context.Context, factory processor.Factory, settings processor.Settings, cfg component.Config, input []byte, g *passGuard) passOutput {
	sink := &logsSink{}
	proc, err := factory.CreateLogs(ctx, settings, cfg, sink)
	if err != nil {
		return passOutput{buildErr: fmt.Errorf("create logs processor: %w", err)}
	}
	if err = proc.Start(ctx, nopHost{}); err != nil {
		return passOutput{buildErr: fmt.Errorf("start logs processor: %w", err)}
	}
	defer func() { _ = proc.Shutdown(ctx) }()

	data, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(input)
	if err != nil {
		return passOutput{decodeErr: inputDecodeError(SignalLogs, err)}
	}
	recordsIn := data.LogRecordCount()
	if recordsIn == 0 {
		return passOutput{decodeErr: noRecordsError(SignalLogs)}
	}

	runGuardHook(g)
	out := passOutput{recordsIn: recordsIn, consumeErr: proc.ConsumeLogs(ctx, data)}
	if !sink.got {
		return out
	}
	out.recordsOut = sink.received.LogRecordCount()
	if out.abortErr = g.abortErr(); out.abortErr != nil {
		return out
	}
	out.output, out.outputErr = boundedOutput(
		(&plog.ProtoMarshaler{}).LogsSize(sink.received),
		func() ([]byte, error) { return (&plog.JSONMarshaler{}).MarshalLogs(sink.received) })
	return out
}

func runMetrics(ctx context.Context, factory processor.Factory, settings processor.Settings, cfg component.Config, input []byte, g *passGuard) passOutput {
	sink := &metricsSink{}
	proc, err := factory.CreateMetrics(ctx, settings, cfg, sink)
	if err != nil {
		return passOutput{buildErr: fmt.Errorf("create metrics processor: %w", err)}
	}
	if err = proc.Start(ctx, nopHost{}); err != nil {
		return passOutput{buildErr: fmt.Errorf("start metrics processor: %w", err)}
	}
	defer func() { _ = proc.Shutdown(ctx) }()

	data, err := (&pmetric.JSONUnmarshaler{}).UnmarshalMetrics(input)
	if err != nil {
		return passOutput{decodeErr: inputDecodeError(SignalMetrics, err)}
	}
	recordsIn := data.DataPointCount()
	if recordsIn == 0 {
		return passOutput{decodeErr: noRecordsError(SignalMetrics)}
	}

	runGuardHook(g)
	out := passOutput{recordsIn: recordsIn, consumeErr: proc.ConsumeMetrics(ctx, data)}
	if !sink.got {
		return out
	}
	out.recordsOut = sink.received.DataPointCount()
	if out.abortErr = g.abortErr(); out.abortErr != nil {
		return out
	}
	out.output, out.outputErr = boundedOutput(
		(&pmetric.ProtoMarshaler{}).MetricsSize(sink.received),
		func() ([]byte, error) { return (&pmetric.JSONMarshaler{}).MarshalMetrics(sink.received) })
	return out
}
