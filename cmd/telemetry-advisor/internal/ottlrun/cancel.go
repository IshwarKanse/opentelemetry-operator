// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"runtime/metrics"
	"sync/atomic"
	"time"

	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/ottl"
	"github.com/open-telemetry/opentelemetry-collector-contrib/processor/filterprocessor"
	"github.com/open-telemetry/opentelemetry-collector-contrib/processor/transformprocessor"
	"go.opentelemetry.io/collector/processor"
)

// Nothing in the upstream processors checks the context while it runs OTTL, so
// a config that keeps finding more work (appending metrics that the same
// statement then visits, or doubling an attribute) would run until the process
// died. The engine therefore wraps every OTTL function factory the two
// processor factories let it override: once a pass is out of time or has grown
// the heap too much, each wrapped function fails instead of calling the real
// one, every statement and condition sequence drains, and the pass goroutine
// returns.
//
// RESIDUAL GAP, and it is not a small one: transformprocessor has no option for
// the resource and scope contexts. Their parsers are built from the hard-coded
// transformprocessor/internal/common.ResourceFunctions and ScopeFunctions
// (internal/common/functions.go:20-26 at v0.166.0, used at
// internal/common/processor.go:222 and :226), which are internal to that module,
// so transform statements that
// run in the resource or scope context - written as "context: resource" /
// "context: scope", or inferred from the paths they use - call the real
// functions with nothing checking the guard.
//
// Those statements are not bounded by the input either: a statement pair that
// doubles one attribute doubles it once per statement, not once per record, so
// MaxStatements pairs ask for 2^100 bytes from a few hundred bytes of input.
// TestRun_ResourceContextIsNotCooperativelyCancellable pins the behavior as it
// is (the watchdog trips, the functions never notice), so that it fails loudly
// if upstream ever adds the option. Until then the only containment for those
// contexts is MaxConfigBytes, MaxStatements and MaxNestingDepth, which bound
// how many such statements a config can carry at all.
//
// Since v0.166.0 transformprocessor no longer exports an option for the profile
// context either. This engine never runs the profiles signal, so no profile
// statement runs here.
//
// filterprocessor exposes WithResourceFunctions and has no scope context, so
// filter is covered in full.

// passBudget bounds how long one pass (building and running the processors
// once over one document of at most MaxInputBytes) may take. Each pass gets its
// own budget; tests shrink it.
//
// The telemetry advisor replays a full log store (64 MiB of OTLP) as about 90
// documents, two passes each. On one CPU, with the heap at 95% of the
// advisor's soft memory limit, the slowest document took 0.11 s for both
// passes. 15 s leaves a slow or CPU-starved node a wide margin, and still
// stops a runaway config within one analysis pass.
var passBudget = 15 * time.Second

// slotWaitBudget bounds how long a caller waits for the engine slot. A caller's
// context may carry no deadline of its own, so the wait is capped here as well
// as by the caller's context.
var slotWaitBudget = 5 * time.Second

// maxPassHeapBytes is the live heap-growth budget for one pass; tests shrink it.
var maxPassHeapBytes uint64 = MaxPassHeapBytes

// heapSampleInterval is how often the watchdog samples the heap.
var heapSampleInterval = 10 * time.Millisecond

// errEngineBusy is returned when a caller cannot get the engine slot in time.
var errEngineBusy = errors.New("engine busy: another OTTL run is still finishing; try again")

// engineSlot is a one-slot semaphore that serializes passes. It is released by
// the pass goroutine itself, so a pass that outlives the Run call that started
// it still holds the slot until it has really exited: a runaway config costs
// one goroutine, never a growing pile of them. It also keeps the upstream OTTL
// function constructors (uap-go's UserAgent recompiles into package-shared
// state) from running concurrently.
var engineSlot = make(chan struct{}, 1)

// acquireEngineSlot takes the engine slot, or reports that the engine is busy.
func acquireEngineSlot(ctx context.Context) error {
	timer := time.NewTimer(slotWaitBudget)
	defer timer.Stop()
	select {
	case engineSlot <- struct{}{}:
		return nil
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.Canceled) {
			return fmt.Errorf("run cancelled by the caller while waiting for the engine: %w", ctx.Err())
		}
		return errEngineBusy
	case <-timer.C:
		return errEngineBusy
	}
}

func releaseEngineSlot() {
	<-engineSlot
}

// passGuard carries the abort condition for one pass. The wrapped OTTL
// functions read it before doing any work.
type passGuard struct {
	abort atomic.Pointer[guardAbort]
}

type guardAbort struct{ err error }

// trip records why the pass must stop, if it has not already been tripped.
func (g *passGuard) trip(err error) {
	g.abort.CompareAndSwap(nil, &guardAbort{err: err})
}

// abortErr returns the reason this pass must stop, or nil.
func (g *passGuard) abortErr() error {
	if a := g.abort.Load(); a != nil {
		return a.err
	}
	return nil
}

// watchPass trips g when the pass runs out of time or grows the heap past
// heapBudget. It returns once it has tripped g or the pass has finished. The
// budget and interval are arguments, not reads of the package variables, so
// that a watchdog outliving the pass that started it shares nothing.
func watchPass(ctx context.Context, g *passGuard, done <-chan struct{}, heapBudget uint64, interval time.Duration) {
	baseline := heapInUseBytes()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			// The pass goroutine closes done before it cancels ctx, so a pass
			// whose own cancel ended ctx has finished: only a pass that is still
			// running has run out of time, or been cancelled by the caller.
			select {
			case <-done:
			default:
				g.trip(errors.New("aborted: the run exceeded the engine's execution budget"))
			}
			return
		case <-ticker.C:
			if heapInUseBytes() > baseline+heapBudget {
				g.trip(fmt.Errorf("aborted: the run grew the heap by more than %d bytes; "+
					"the config keeps producing more telemetry than it consumes", heapBudget))
				return
			}
		}
	}
}

// heapSample is the runtime metric used to follow heap growth; it needs no
// stop-the-world, unlike runtime.ReadMemStats.
const heapSampleMetric = "/memory/classes/heap/objects:bytes"

func heapInUseBytes() uint64 {
	sample := []metrics.Sample{{Name: heapSampleMetric}}
	metrics.Read(sample)
	if sample[0].Value.Kind() == metrics.KindUint64 {
		return sample[0].Value.Uint64()
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// guardedFactory returns the processor factory for componentName with every
// overridable OTTL function set wrapped so that g can stop the pass.
func guardedFactory(componentName string, g *passGuard) (processor.Factory, bool) {
	switch componentName {
	case "transform":
		return transformprocessor.NewFactoryWithOptions(
			transformprocessor.WithSpanFunctions(guardFactories(transformprocessor.DefaultSpanFunctions(), g)),
			transformprocessor.WithSpanEventFunctions(guardFactories(transformprocessor.DefaultSpanEventFunctions(), g)),
			transformprocessor.WithMetricFunctions(guardFactories(transformprocessor.DefaultMetricFunctions(), g)),
			transformprocessor.WithDataPointFunctions(guardFactories(transformprocessor.DefaultDataPointFunctions(), g)),
			transformprocessor.WithExemplarFunctions(guardFactories(transformprocessor.DefaultExemplarFunctions(), g)),
			transformprocessor.WithLogFunctions(guardFactories(transformprocessor.DefaultLogFunctions(), g)),
		), true
	case "filter":
		return filterprocessor.NewFactoryWithOptions(
			filterprocessor.WithResourceFunctions(guardFactories(filterprocessor.DefaultResourceFunctions(), g)),
			filterprocessor.WithSpanFunctions(guardFactories(filterprocessor.DefaultSpanFunctions(), g)),
			filterprocessor.WithSpanEventFunctions(guardFactories(filterprocessor.DefaultSpanEventFunctions(), g)),
			filterprocessor.WithMetricFunctions(guardFactories(filterprocessor.DefaultMetricFunctions(), g)),
			filterprocessor.WithDataPointFunctions(guardFactories(filterprocessor.DefaultDataPointFunctions(), g)),
			filterprocessor.WithLogFunctions(guardFactories(filterprocessor.DefaultLogFunctions(), g)),
			filterprocessor.WithProfileFunctions(guardFactories(filterprocessor.DefaultProfileFunctions(), g)),
		), true
	default:
		return nil, false
	}
}

// isSupportedComponent reports whether this engine runs componentName.
func isSupportedComponent(componentName string) bool {
	_, ok := guardedFactory(componentName, &passGuard{})
	return ok
}

// guardFactories wraps every factory in factories, keeping the set the
// processor sees identical to its default one.
func guardFactories[K any](factories []ottl.Factory[K], g *passGuard) []ottl.Factory[K] {
	wrapped := make([]ottl.Factory[K], 0, len(factories))
	for _, f := range factories {
		wrapped = append(wrapped, guardFactory(f, g))
	}
	return wrapped
}

// guardFactory returns a factory with f's name, arguments and experimental
// flag whose function checks g before calling f's own function. ottl.Factory
// has an unexported method, so the wrapper is built with ottl.NewFactory.
func guardFactory[K any](f ottl.Factory[K], g *passGuard) ottl.Factory[K] {
	var opts []ottl.FactoryOption[K]
	if f.Experimental() {
		opts = append(opts, ottl.WithExperimental[K]())
	}
	create := func(fCtx ottl.FunctionContext, args ottl.Arguments) (ottl.ExprFunc[K], error) {
		if err := g.abortErr(); err != nil {
			return nil, err
		}
		fn, err := f.CreateFunction(fCtx, args)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, tCtx K) (any, error) {
			if err := g.abortErr(); err != nil {
				return nil, err
			}
			return fn(ctx, tCtx)
		}, nil
	}
	return ottl.NewFactory(f.Name(), f.CreateDefaultArguments(), create, opts...)
}
