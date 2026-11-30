// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/ottl"
	"github.com/open-telemetry/opentelemetry-collector-contrib/processor/filterprocessor"
	"github.com/open-telemetry/opentelemetry-collector-contrib/processor/transformprocessor"
)

// factoryIDs lists "<name>" or "<name>(experimental)" for every factory, sorted.
func factoryIDs[K any](factories []ottl.Factory[K]) []string {
	ids := make([]string, 0, len(factories))
	for _, f := range factories {
		id := f.Name()
		if f.Experimental() {
			id += "(experimental)"
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// assertSameFunctionSet checks that wrapping leaves the function set the
// processor sees identical to its default one.
func assertSameFunctionSet[K any](t *testing.T, context string, defaults []ottl.Factory[K]) {
	t.Helper()
	if len(defaults) == 0 {
		t.Fatalf("%s: no default functions to wrap", context)
	}
	want := factoryIDs(defaults)
	got := factoryIDs(guardFactories(defaults, &passGuard{}))
	if !slices.Equal(got, want) {
		t.Errorf("%s: wrapped function set differs from the default one:\ngot  %v\nwant %v", context, got, want)
	}
}

// TestGuardedFactoriesKeepTheDefaultFunctionSets: wrapping the functions keeps
// the standard function set identical, so every context this engine overrides
// must offer exactly the functions, and experimental flags, it offered before.
func TestGuardedFactoriesKeepTheDefaultFunctionSets(t *testing.T) {
	assertSameFunctionSet(t, "transform/span", transformprocessor.DefaultSpanFunctions())
	assertSameFunctionSet(t, "transform/spanevent", transformprocessor.DefaultSpanEventFunctions())
	assertSameFunctionSet(t, "transform/metric", transformprocessor.DefaultMetricFunctions())
	assertSameFunctionSet(t, "transform/datapoint", transformprocessor.DefaultDataPointFunctions())
	assertSameFunctionSet(t, "transform/exemplar", transformprocessor.DefaultExemplarFunctions())
	assertSameFunctionSet(t, "transform/log", transformprocessor.DefaultLogFunctions())

	assertSameFunctionSet(t, "filter/resource", filterprocessor.DefaultResourceFunctions())
	assertSameFunctionSet(t, "filter/span", filterprocessor.DefaultSpanFunctions())
	assertSameFunctionSet(t, "filter/spanevent", filterprocessor.DefaultSpanEventFunctions())
	assertSameFunctionSet(t, "filter/metric", filterprocessor.DefaultMetricFunctions())
	assertSameFunctionSet(t, "filter/datapoint", filterprocessor.DefaultDataPointFunctions())
	assertSameFunctionSet(t, "filter/log", filterprocessor.DefaultLogFunctions())
	assertSameFunctionSet(t, "filter/profile", filterprocessor.DefaultProfileFunctions())
}

// TestGuardFactory_TrippedGuardStopsTheFunction covers the wrapper itself: a
// tripped guard fails before the real function runs, both when the function is
// created (parse time) and when it is called (per record).
func TestGuardFactory_TrippedGuardStopsTheFunction(t *testing.T) {
	defaults := transformprocessor.DefaultSpanFunctions()
	target := defaults[0]
	for _, f := range defaults {
		if f.Name() == "set" {
			target = f
		}
	}
	guard := &passGuard{}
	wrapped := guardFactory(target, guard)

	if wrapped.Name() != target.Name() {
		t.Errorf("wrapped name = %q, want %q", wrapped.Name(), target.Name())
	}

	want := errors.New("stop now")
	guard.trip(want)
	_, err := wrapped.CreateFunction(ottl.FunctionContext{}, target.CreateDefaultArguments())
	if !errors.Is(err, want) {
		t.Errorf("CreateFunction error = %v, want %v", err, want)
	}

	// A function created before the trip must fail when it is next called.
	fresh := &passGuard{}
	freshWrapped := guardFactory(stubFactory(), fresh)
	fn, err := freshWrapped.CreateFunction(ottl.FunctionContext{}, nil)
	if err != nil {
		t.Fatalf("CreateFunction before the trip: %v", err)
	}
	if _, err := fn(context.Background(), nil); err != nil {
		t.Fatalf("call before the trip: %v", err)
	}
	fresh.trip(want)
	if _, err := fn(context.Background(), nil); !errors.Is(err, want) {
		t.Errorf("call after the trip = %v, want %v", err, want)
	}
}

// stubFactory is a minimal OTTL function that reports it ran.
func stubFactory() ottl.Factory[any] {
	return ottl.NewFactory("Stub", nil, func(ottl.FunctionContext, ottl.Arguments) (ottl.ExprFunc[any], error) {
		return func(context.Context, any) (any, error) { return true, nil }, nil
	})
}
