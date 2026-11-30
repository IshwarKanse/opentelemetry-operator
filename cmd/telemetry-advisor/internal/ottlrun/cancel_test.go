// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The budget setters below let the containment tests run in milliseconds and
// megabytes instead of seconds and hundreds of megabytes.

func setPassBudget(t *testing.T, d time.Duration) {
	t.Helper()
	old := passBudget
	passBudget = d
	t.Cleanup(func() { passBudget = old })
}

func setSlotWaitBudget(t *testing.T, d time.Duration) {
	t.Helper()
	old := slotWaitBudget
	slotWaitBudget = d
	t.Cleanup(func() { slotWaitBudget = old })
}

func setHeapBudget(t *testing.T, bytes uint64, interval time.Duration) {
	t.Helper()
	oldBytes, oldInterval := maxPassHeapBytes, heapSampleInterval
	maxPassHeapBytes, heapSampleInterval = bytes, interval
	t.Cleanup(func() { maxPassHeapBytes, heapSampleInterval = oldBytes, oldInterval })
}

func setOutputBound(t *testing.T, bytes int) {
	t.Helper()
	old := maxOutputBytes
	maxOutputBytes = bytes
	t.Cleanup(func() { maxOutputBytes = old })
}

// waitEngineIdle fails unless the engine slot is free again within the given
// time: a pass that was given up on must still have exited on its own.
func waitEngineIdle(t *testing.T, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		select {
		case engineSlot <- struct{}{}:
			<-engineSlot
			return
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	t.Fatalf("engine slot still held after %v: a pass goroutine did not exit", within)
}

func onlyRuntimeError(t *testing.T, res Result, contains string) {
	t.Helper()
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	if len(res.Errors) == 0 {
		t.Fatal("expected at least one error")
	}
	if res.Errors[0].Stage != StageRuntime {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageRuntime)
	}
	if !strings.Contains(res.Errors[0].Message, contains) {
		t.Errorf("Errors[0].Message = %q, missing %q", res.Errors[0].Message, contains)
	}
	if res.Output != "" {
		t.Errorf("Output is %d bytes, want empty", len(res.Output))
	}
}

// TestPassFailure_AbortBeatsConsumeError pins the precedence the strict pass
// depends on: under forced "propagate" an aborted pass comes back with both an
// abortErr and a consumeErr carrying the same reason, and that must be reported
// as the engine giving up, not as an OTTL failure error_mode was hiding.
func TestPassFailure_AbortBeatsConsumeError(t *testing.T) {
	abort := errors.New("aborted: out of heap budget")
	out := passOutput{
		abortErr:   abort,
		consumeErr: fmt.Errorf("failed to execute statement: set(...), %w", abort),
		buildErr:   errors.New("should not win"),
		decodeErr:  errors.New("should not win either"),
	}
	stage, message, failed := passFailure(out)
	if !failed {
		t.Fatal("passFailure reported no failure")
	}
	if stage != StageRuntime {
		t.Errorf("stage = %q, want %q", stage, StageRuntime)
	}
	if message != abort.Error() {
		t.Errorf("message = %q, want the abort reason %q", message, abort.Error())
	}
}

// TestRun_StrictPassAbortIsNotSuppressed covers the same thing end to end: the
// strict re-run is aborted, so the error must say so rather than claim a
// suppressed statement failure.
func TestRun_StrictPassAbortIsNotSuppressed(t *testing.T) {
	setPassBudget(t, 2*time.Second)

	// error_mode defaults to ignore here, so the primary pass survives and a
	// strict re-run follows. The hook trips that pass's guard before it starts,
	// which is what a heap or budget trip does mid-pass, without needing the
	// pass to be slow or large.
	beforeStrictPass = func(*passGuard) {
		beforeConsume = func(g *passGuard) { g.trip(errors.New("aborted: pretend the heap budget tripped")) }
	}
	t.Cleanup(func() { beforeStrictPass, beforeConsume = nil, nil })

	cfg := map[string]any{
		"trace_statements": []any{
			map[string]any{"context": "span", "statements": []any{`set(attributes["n"], 1)`}},
		},
	}
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    cfg,
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	for _, e := range res.Errors {
		if e.Suppressed && strings.Contains(e.Message, "aborted") {
			t.Errorf("error %+v claims error_mode hid it, but the engine aborted the pass", e)
		}
	}
	var found bool
	for _, e := range res.Errors {
		if strings.Contains(e.Message, "strict error_mode check: aborted") {
			found = true
		}
	}
	if !found {
		t.Errorf("errors = %+v, want the strict check reported as an aborted run", res.Errors)
	}
	waitEngineIdle(t, 10*time.Second)
}

// TestRunPass_Panic exercises runPass's recover: the fn it is given panics, and
// that must become passOutput.fatal, never a crash.
func TestRunPass_Panic(t *testing.T) {
	out := runPass(context.Background(), func(context.Context, *passGuard) passOutput {
		panic("boom")
	})
	if out.fatal == nil {
		t.Fatalf("expected a fatal error, got %+v", out)
	}
	if !strings.Contains(out.fatal.Error(), "boom") {
		t.Errorf("fatal = %q, missing the panic value", out.fatal.Error())
	}
	waitEngineIdle(t, 2*time.Second)
}

// TestRunPass_BudgetExceeded exercises runPass's budget branch: fn is still
// running when the pass budget has passed, and runPass must return promptly
// with a fatal error instead of waiting for fn.
func TestRunPass_BudgetExceeded(t *testing.T) {
	setPassBudget(t, 50*time.Millisecond)

	block := make(chan struct{})
	defer close(block) // let the pass goroutine finish, and free the slot

	out := runPass(context.Background(), func(_ context.Context, _ *passGuard) passOutput {
		<-block
		return passOutput{}
	})
	if out.fatal == nil {
		t.Fatalf("expected a fatal error, got %+v", out)
	}
	if !strings.Contains(out.fatal.Error(), "deadline exceeded") {
		t.Errorf("fatal = %q, missing the deadline message", out.fatal.Error())
	}
}

// TestRunPass_FinishedPassIsNeverOverBudget: the pass goroutine cancels the pass's context once
// it has finished, so the watchdog and runPass both see a finished pass's context done. Neither
// may take that for the budget running out. The watchdog samples the heap every microsecond, so
// that it is often between two waits when the pass finishes.
func TestRunPass_FinishedPassIsNeverOverBudget(t *testing.T) {
	setPassBudget(t, time.Minute)
	setHeapBudget(t, 1<<40, time.Microsecond)

	aborted, fatal := 0, 0
	const passes = 50_000
	for range passes {
		out := runPass(context.Background(), func(context.Context, *passGuard) passOutput {
			return passOutput{recordsIn: 1}
		})
		if out.abortErr != nil {
			aborted++
		}
		if out.fatal != nil {
			fatal++
		}
	}
	if aborted != 0 || fatal != 0 {
		t.Errorf("of %d passes that finished in time, %d were reported aborted and %d over budget", passes, aborted, fatal)
	}
}

// TestRunPass_CallerCancelIsDistinguished covers C1.6: a cancelled caller must
// not be reported as the engine running out of time.
func TestRunPass_CallerCancelIsDistinguished(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	block := make(chan struct{})
	defer close(block)

	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	out := runPass(ctx, func(context.Context, *passGuard) passOutput {
		<-block
		return passOutput{}
	})
	if out.fatal == nil {
		t.Fatalf("expected a fatal error, got %+v", out)
	}
	if !strings.Contains(out.fatal.Error(), "cancelled by the caller") {
		t.Errorf("fatal = %q, want the caller-cancel message", out.fatal.Error())
	}
}

// TestRun_EngineBusyWhenSlotIsHeld covers C1.4: while one pass is still
// running, another caller is told the engine is busy instead of queueing up.
func TestRun_EngineBusyWhenSlotIsHeld(t *testing.T) {
	setPassBudget(t, 10*time.Second)
	setSlotWaitBudget(t, 50*time.Millisecond)

	block := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_ = runPass(context.Background(), func(context.Context, *passGuard) passOutput {
			close(started)
			<-block
			return passOutput{}
		})
	}()
	<-started

	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    map[string]any{},
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	close(block)
	onlyRuntimeError(t, res, "engine busy")
	waitEngineIdle(t, 2*time.Second)
}

// TestRun_UnconditionalCopyMetricIsContained covers C1.3/C1.7: a statement that
// appends metrics the same statement then visits must end as a runtime error
// within the budget, and its goroutine must exit on its own.
func TestRun_UnconditionalCopyMetricIsContained(t *testing.T) {
	setPassBudget(t, 2*time.Second)
	setHeapBudget(t, 16<<20, 2*time.Millisecond)

	input, err := os.ReadFile(filepath.Join("testdata", "metrics.json"))
	if err != nil {
		t.Fatalf("read testdata/metrics.json: %v", err)
	}
	start := time.Now()
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    copyMetricConfig(),
		Signal:    SignalMetrics,
		Input:     input,
	})
	elapsed := time.Since(start)

	if res.OK {
		t.Fatalf("expected !OK, got records_out=%d warnings=%q", res.RecordsOut, res.Warnings)
	}
	if res.Errors[0].Stage != StageRuntime {
		t.Errorf("Errors[0].Stage = %q, want %q", res.Errors[0].Stage, StageRuntime)
	}
	if !strings.Contains(res.Errors[0].Message, "aborted") {
		t.Errorf("Errors[0].Message = %q, want an aborted-run message", res.Errors[0].Message)
	}
	if res.Output != "" {
		t.Errorf("Output is %d bytes, want empty", len(res.Output))
	}
	if elapsed > 5*time.Second {
		t.Errorf("Run took %v, want it back inside the budget", elapsed)
	}
	waitEngineIdle(t, 10*time.Second)
}

// copyMetricConfig appends a copy of every metric the same statement then
// visits, so the work never runs out.
func copyMetricConfig() map[string]any {
	return map[string]any{
		"metric_statements": []any{
			map[string]any{"context": "metric", "statements": []any{"copy_metric()"}},
		},
	}
}

// TestRun_TimeBudgetReleasesTheSlot covers C1.3/C1.4 from the time side: the
// pass is given up on at its budget, and the goroutine it left behind still
// stops on its own and hands the slot back.
func TestRun_TimeBudgetReleasesTheSlot(t *testing.T) {
	setPassBudget(t, 30*time.Millisecond)
	setHeapBudget(t, 1<<30, 5*time.Millisecond) // out of the way: time must do it

	input, err := os.ReadFile(filepath.Join("testdata", "metrics.json"))
	if err != nil {
		t.Fatalf("read testdata/metrics.json: %v", err)
	}
	start := time.Now()
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    copyMetricConfig(),
		Signal:    SignalMetrics,
		Input:     input,
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Run took %v, want it back at its budget", elapsed)
	}
	// Either wording is correct and which one appears is a race between the
	// pass draining and the budget firing: Run reports "execution deadline
	// exceeded" when it gave up waiting, and the guard's own "exceeded the
	// engine's execution budget" when the drained pass got back first.
	onlyRuntimeError(t, res, "exceeded")
	waitEngineIdle(t, 10*time.Second)
}

// doublingConfig returns a transform config whose statement pairs double one
// attribute pairs times, the shape that turned a 3 KB config into 67 MB of
// output.
func doublingConfig(pairs int) map[string]any {
	statements := make([]any, 0, 2*pairs)
	for range pairs {
		statements = append(statements,
			`set(attributes["a"], Concat([attributes["card.number"], attributes["card.number"]], ""))`,
			`set(attributes["card.number"], attributes["a"])`)
	}
	return map[string]any{
		"error_mode": "propagate",
		"trace_statements": []any{
			map[string]any{"context": "span", "statements": statements},
		},
	}
}

// TestRun_AttributeDoublingIsContained covers C1.7: doubling an attribute must
// trip a bound rather than grow until the process dies. It asserts through the
// pass output, not only through the Result, because Run reports an aborted pass
// from the guard alone: only consumeErr proves the wrapped span functions
// themselves refused to run.
//
// Twenty doublings can finish between two heap samples, and the parse alone can
// trip a small heap budget under -race, so the guard is tripped through
// beforeConsume, where a real trip lands, and the heap budget is out of reach.
// TestRun_UnconditionalCopyMetricIsContained covers a real heap trip.
func TestRun_AttributeDoublingIsContained(t *testing.T) {
	setPassBudget(t, 2*time.Second)
	setHeapBudget(t, 1<<40, 2*time.Millisecond)
	beforeConsume = func(g *passGuard) { g.trip(errors.New("aborted: pretend the heap budget tripped")) }
	t.Cleanup(func() { beforeConsume = nil })

	out := runPrimaryPass(context.Background(), "transform", SignalTraces, doublingConfig(20), spansInput(t))
	if out.abortErr == nil {
		t.Fatalf("expected the pass to be aborted, got %+v", out)
	}
	if out.consumeErr == nil {
		t.Fatal("consumeErr is nil: the wrapped functions never saw the tripped guard")
	}
	if !strings.Contains(out.consumeErr.Error(), "aborted") {
		t.Errorf("consumeErr = %q, want the abort reason from a wrapped function", out.consumeErr)
	}
	waitEngineIdle(t, 10*time.Second)

	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    doublingConfig(20),
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	onlyRuntimeError(t, res, "aborted")
	waitEngineIdle(t, 10*time.Second)
}

// TestRun_ResourceContextIsNotCooperativelyCancellable pins the residual gap
// documented in cancel.go: transformprocessor has no option for the resource
// context, so its functions never see the guard. The watchdog still trips and
// Run still reports a runtime error, but the pass itself runs to the end.
//
// If upstream adds WithResourceFunctions (or an equivalent) and this engine
// wraps it, consumeErr will stop being nil here and this test must be replaced
// with the same assertions as TestRun_AttributeDoublingIsContained.
//
// The doubling can finish before the watchdog's first heap sample, and the parse
// alone can trip a small heap budget under -race, so the guard is tripped through
// beforeConsume, where a real trip lands, and the heap budget is out of reach:
// the resource functions then always run with a tripped guard.
func TestRun_ResourceContextIsNotCooperativelyCancellable(t *testing.T) {
	setPassBudget(t, 2*time.Second)
	setHeapBudget(t, 1<<40, 2*time.Millisecond)
	beforeConsume = func(g *passGuard) { g.trip(errors.New("aborted: pretend the heap budget tripped")) }
	t.Cleanup(func() { beforeConsume = nil })

	statements := make([]any, 0, 40)
	for range 20 {
		statements = append(statements,
			`set(attributes["a"], Concat([attributes["service.name"], attributes["service.name"]], ""))`,
			`set(attributes["service.name"], attributes["a"])`)
	}
	cfg := map[string]any{
		"error_mode": "propagate",
		"trace_statements": []any{
			map[string]any{"context": "resource", "statements": statements},
		},
	}

	out := runPrimaryPass(context.Background(), "transform", SignalTraces, cfg, spansInput(t))
	if out.abortErr == nil {
		t.Errorf("the watchdog did not trip: %+v", out)
	}
	if out.consumeErr != nil {
		t.Errorf("consumeErr = %q: the resource context now honors the guard, so it can be"+
			" wrapped and this test should be replaced", out.consumeErr)
	}
	waitEngineIdle(t, 10*time.Second)

	// Run still refuses the result rather than returning half-doubled output.
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    cfg,
		Signal:    SignalTraces,
		Input:     spansInput(t),
	})
	onlyRuntimeError(t, res, "aborted")
	waitEngineIdle(t, 10*time.Second)
}

// TestRun_OutputTooLarge covers C1.5, from both sides of the bound: the cheap
// proto size estimate and the marshaled document itself.
func TestRun_OutputTooLarge(t *testing.T) {
	full := run(t, "transform", SignalTraces, maskAndLenConfig, "spans.json")
	if !full.OK {
		t.Fatalf("expected OK with the default bound, got %+v", full.Errors)
	}

	t.Run("proto size estimate", func(t *testing.T) {
		setOutputBound(t, 100)
		res := run(t, "transform", SignalTraces, maskAndLenConfig, "spans.json")
		onlyRuntimeError(t, res, "output exceeds 100 bytes; use a smaller sample")
	})

	t.Run("marshaled document", func(t *testing.T) {
		setOutputBound(t, len(full.Output)-1)
		res := run(t, "transform", SignalTraces, maskAndLenConfig, "spans.json")
		onlyRuntimeError(t, res, "use a smaller sample")
	})
}

// TestRun_ConcurrentCallsAreSerialised covers I1: UserAgent() rebuilds
// package-shared uap-go state on every construction, which raced before passes
// were serialized. Run under -race.
func TestRun_ConcurrentCallsAreSerialised(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("testdata", "logs.json"))
	if err != nil {
		t.Fatalf("read testdata/logs.json: %v", err)
	}
	const userAgentConfig = `
error_mode: propagate
log_statements:
  - context: log
    statements:
      - set(attributes["ua"], UserAgent(body))
`
	cfg := decodeConfigYAML(t, userAgentConfig)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res := Run(context.Background(), Request{
				Component: "transform",
				Config:    cfg,
				Signal:    SignalLogs,
				Input:     input,
			})
			if !res.OK {
				t.Errorf("goroutine %d: expected OK, got %+v", i, res.Errors)
			}
		}(i)
	}
	wg.Wait()
	waitEngineIdle(t, 5*time.Second)
}

// TestRun_StrictPassBudgetExceeded covers M10: the strict re-run's own fatal
// branch, reached when that pass runs out of time.
func TestRun_StrictPassBudgetExceeded(t *testing.T) {
	setPassBudget(t, 100*time.Millisecond)
	beforeStrictPass = func(*passGuard) { time.Sleep(400 * time.Millisecond) }
	t.Cleanup(func() { beforeStrictPass = nil })

	// error_mode defaults to ignore, so a strict re-run is needed.
	res := run(t, "transform", SignalTraces, failingStatements, "spans.json")
	if res.OK {
		t.Fatalf("expected !OK, got %+v", res)
	}
	var found bool
	for _, e := range res.Errors {
		if strings.Contains(e.Message, "strict error_mode check: execution deadline exceeded") {
			found = true
			if e.Stage != StageRuntime {
				t.Errorf("stage = %q, want %q", e.Stage, StageRuntime)
			}
		}
	}
	if !found {
		t.Fatalf("errors = %+v, want the strict check's deadline error", res.Errors)
	}
	waitEngineIdle(t, 5*time.Second)
}

// manyFailingSpans builds an OTLP document with count spans whose attribute
// makes the test statement fail on every one of them.
func manyFailingSpans(count int) []byte {
	var b strings.Builder
	b.WriteString(`{"resourceSpans":[{"scopeSpans":[{"spans":[`)
	for i := range count {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"traceId":"5b8aa5a2d2c872e8321cf37308d69df2","spanId":"051581bf3cb55c13","name":"s%d","attributes":[{"key":"http.route","value":{"stringValue":"/r%d"}}]}`, i, i)
	}
	b.WriteString(`]}]}]}`)
	return []byte(b.String())
}

// TestRun_WarningsAreBounded covers I4: thousands of failing records, each
// warning carrying a long statement, must not buffer every line.
func TestRun_WarningsAreBounded(t *testing.T) {
	pad := strings.Repeat("x", 20_000)
	cfg := map[string]any{
		"trace_statements": []any{
			map[string]any{"context": "span", "statements": []any{
				`set(attributes["n"], Int(attributes["http.route"]) + 1) where name != "` + pad + `"`,
			}},
		},
	}
	res := Run(context.Background(), Request{
		Component: "transform",
		Config:    cfg,
		Signal:    SignalTraces,
		Input:     manyFailingSpans(3000),
	})
	if res.OK {
		t.Fatalf("expected !OK: the statement fails on every span, got %+v", res)
	}
	if len(res.Warnings) > maxWarnings+1 {
		t.Errorf("got %d warnings, want at most %d", len(res.Warnings), maxWarnings+1)
	}
	var total int
	for _, w := range res.Warnings {
		total += len(w)
		if len(w) > maxWarningLineBytes+len("...") {
			t.Errorf("warning of %d bytes is longer than the per-line bound", len(w))
		}
	}
	if total > maxWarningBytes+maxWarningLineBytes {
		t.Errorf("warnings total %d bytes, want at most about %d", total, maxWarningBytes)
	}
	last := res.Warnings[len(res.Warnings)-1]
	if !strings.Contains(last, "more warnings omitted") {
		t.Errorf("last warning = %q, want a count of the omitted ones", last)
	}
	if !strings.Contains(res.Warnings[0], "statement: set(") {
		t.Errorf("warnings[0] = %q, want it to name the failing statement", res.Warnings[0])
	}
	if strings.Contains(res.Warnings[0], pad) {
		t.Errorf("warnings[0] keeps the whole %d byte statement", len(pad))
	}
}
