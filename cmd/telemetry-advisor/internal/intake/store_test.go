// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package intake

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

// clock is a settable time source for the store. The store reads it from the gRPC server's
// goroutines.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestStore(window time.Duration) (*Store, *clock) {
	c := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	s := NewStore(window)
	s.now = c.now
	return s, c
}

// logsWithBodies returns logs with one record per body, in one resource and scope.
func logsWithBodies(bodies ...string) plog.Logs {
	logs := plog.NewLogs()
	records := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	for _, body := range bodies {
		records.AppendEmpty().Body().SetStr(body)
	}
	return logs
}

// numberedLogs returns n records with the bodies "<prefix>-0" to "<prefix>-<n-1>".
func numberedLogs(prefix string, n int) plog.Logs {
	bodies := make([]string, n)
	for i := range bodies {
		bodies[i] = fmt.Sprintf("%s-%d", prefix, i)
	}
	return logsWithBodies(bodies...)
}

// tracesWithNames returns traces with one span per name, in one resource and scope.
func tracesWithNames(names ...string) ptrace.Traces {
	traces := ptrace.NewTraces()
	spans := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()
	for _, name := range names {
		spans.AppendEmpty().SetName(name)
	}
	return traces
}

func bodies(logs plog.Logs) []string {
	var out []string
	for _, rl := range logs.ResourceLogs().All() {
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				out = append(out, lr.Body().AsString())
			}
		}
	}
	return out
}

func spanNames(traces ptrace.Traces) []string {
	var out []string
	for _, rs := range traces.ResourceSpans().All() {
		for _, ss := range rs.ScopeSpans().All() {
			for _, span := range ss.Spans().All() {
				out = append(out, span.Name())
			}
		}
	}
	return out
}

func TestStore_WindowAndCopy(t *testing.T) {
	s, clk := newTestStore(3 * time.Hour)
	s.AddLogs("gw", logsWithBodies("old"))
	s.AddTraces("gw", tracesWithNames("old"))
	clk.advance(2 * time.Hour)
	added := logsWithBodies("new")
	s.AddLogs("gw", added)
	s.AddTraces("gw", tracesWithNames("new"))
	clk.advance(time.Hour + time.Minute)

	sample := s.Snapshot("gw")

	// The records received more than 3h ago are gone.
	assert.Equal(t, []string{"new"}, bodies(sample.Logs))
	assert.Equal(t, []string{"new"}, spanNames(sample.Traces))

	// Changing the snapshot, or what was added, does not change the store.
	sample.Logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().SetStr("changed")
	sample.Traces.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).SetName("changed")
	sample.Logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("appended")
	added.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().SetStr("changed")
	again := s.Snapshot("gw")
	assert.Equal(t, []string{"new"}, bodies(again.Logs))
	assert.Equal(t, []string{"new"}, spanNames(again.Traces))
}

func TestStore_StripsRandAttribute(t *testing.T) {
	s, _ := newTestStore(time.Hour)
	logs := logsWithBodies("a", "b")
	for _, lr := range logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().All() {
		lr.Attributes().PutStr("telemetryadvisor.rand", "0.42")
		lr.Attributes().PutStr("keep", "me")
	}

	s.AddLogs("gw", logs)

	sample := s.Snapshot("gw")
	records := sample.Logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	require.Equal(t, 2, records.Len())
	for _, lr := range records.All() {
		_, ok := lr.Attributes().Get("telemetryadvisor.rand")
		assert.False(t, ok)
		keep, ok := lr.Attributes().Get("keep")
		require.True(t, ok)
		assert.Equal(t, "me", keep.Str())
	}
	// The caller's logs keep the attribute: the store strips its own copy.
	_, ok := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("telemetryadvisor.rand")
	assert.True(t, ok)
}

func TestStore_LogRecordCap(t *testing.T) {
	require.Equal(t, 100_000, MaxLogRecords)
	s, clk := newTestStore(time.Hour)
	for batch := range 101 {
		s.AddLogs("gw", numberedLogs(fmt.Sprintf("b%d", batch), 1000))
		clk.advance(time.Second)
	}

	got := bodies(s.Snapshot("gw").Logs)

	require.Len(t, got, MaxLogRecords)
	// The oldest batch went first.
	assert.Equal(t, "b1-0", got[0])
	assert.Equal(t, "b100-999", got[len(got)-1])
}

func TestStore_SpanCap(t *testing.T) {
	require.Equal(t, 100_000, MaxSpans)
	s, clk := newTestStore(time.Hour)
	for batch := range 101 {
		names := make([]string, 1000)
		for i := range names {
			names[i] = fmt.Sprintf("b%d-%d", batch, i)
		}
		s.AddTraces("gw", tracesWithNames(names...))
		clk.advance(time.Second)
	}

	got := spanNames(s.Snapshot("gw").Traces)

	require.Len(t, got, MaxSpans)
	assert.Equal(t, "b1-0", got[0])
	assert.Equal(t, "b100-999", got[len(got)-1])
}

func TestStore_CapEvictsOldestRecordsFirst(t *testing.T) {
	s, _ := newTestStore(time.Hour)
	s.maxLogRecords = 5
	s.maxSpans = 2

	s.AddLogs("gw", logsWithBodies("a0", "a1", "a2"))
	s.AddLogs("gw", logsWithBodies("b0", "b1", "b2", "b3"))
	s.AddTraces("gw", tracesWithNames("s0", "s1", "s2"))

	sample := s.Snapshot("gw")
	assert.Equal(t, []string{"a2", "b0", "b1", "b2", "b3"}, bodies(sample.Logs))
	assert.Equal(t, []string{"s1", "s2"}, spanNames(sample.Traces))
}

func TestStore_Since(t *testing.T) {
	s, clk := newTestStore(3 * time.Hour)
	start := clk.now()

	// Nothing received: an empty sample of no time.
	empty := s.Snapshot("gw")
	assert.Equal(t, 0, empty.Logs.LogRecordCount())
	assert.Equal(t, 0, empty.Traces.SpanCount())
	assert.Equal(t, start, empty.Since)

	// Since the collector was first seen, until the window is full.
	s.AddLogs("gw", logsWithBodies("a"))
	clk.advance(time.Hour)
	assert.Equal(t, start, s.Snapshot("gw").Since)

	// Then the window.
	clk.advance(5 * time.Hour)
	s.AddLogs("gw", logsWithBodies("b"))
	assert.Equal(t, clk.now().Add(-3*time.Hour), s.Snapshot("gw").Since)
}

func TestStore_SinceAfterCapEviction(t *testing.T) {
	s, clk := newTestStore(3 * time.Hour)
	s.maxLogRecords = 2
	s.AddLogs("gw", logsWithBodies("a0"))
	clk.advance(30 * time.Second)
	s.AddTraces("gw", tracesWithNames("t0"))
	clk.advance(30 * time.Second)
	a1At := clk.now()
	s.AddLogs("gw", logsWithBodies("a1"))
	clk.advance(30 * time.Second)
	s.AddTraces("gw", tracesWithNames("t1"))
	clk.advance(30 * time.Second)
	s.AddLogs("gw", logsWithBodies("a2")) // evicts a0
	clk.advance(time.Minute)
	s.AddLogs("gw", logsWithBodies("a3")) // evicts a1
	clk.advance(30 * time.Second)
	s.AddTraces("gw", tracesWithNames("t3"))

	sample := s.Snapshot("gw")

	// The cap evicted a0 and a1: the sample starts when the newest evicted batch arrived, and
	// holds what arrived from then on for both signals, so t0 is left out although the store
	// still holds it.
	assert.Equal(t, a1At, sample.Since)
	assert.Equal(t, []string{"a2", "a3"}, bodies(sample.Logs))
	assert.Equal(t, []string{"t1", "t3"}, spanNames(sample.Traces))
}

func TestStore_Collectors(t *testing.T) {
	s, clk := newTestStore(time.Hour)
	assert.Empty(t, s.Collectors())

	s.AddLogs("gw", logsWithBodies("a"))
	s.AddTraces("agent", tracesWithNames("a"))
	assert.Equal(t, []string{"agent", "gw"}, s.Collectors())

	// A collector whose records have all left the window is no longer listed.
	clk.advance(50 * time.Minute)
	s.AddLogs("gw", logsWithBodies("b"))
	clk.advance(20 * time.Minute)
	assert.Equal(t, []string{"gw"}, s.Collectors())
}

func TestStore_CollectorCap(t *testing.T) {
	s, _ := newTestStore(time.Hour)
	for i := range MaxCollectors + 1 {
		s.AddLogs(fmt.Sprintf("collector-%d", i), logsWithBodies("a"))
	}
	s.AddTraces("another", tracesWithNames("a"))
	// A collector already tracked is still stored.
	s.AddTraces("collector-0", tracesWithNames("b"))

	collectors := s.Collectors()
	assert.Len(t, collectors, MaxCollectors)
	assert.NotContains(t, collectors, fmt.Sprintf("collector-%d", MaxCollectors))
	assert.NotContains(t, collectors, "another")
	assert.Equal(t, []string{"b"}, spanNames(s.Snapshot("collector-0").Traces))
}

func TestNewStore_DefaultWindow(t *testing.T) {
	for _, window := range []time.Duration{0, -time.Minute} {
		assert.Equal(t, 6*time.Hour, NewStore(window).window)
	}
	assert.Equal(t, time.Hour, NewStore(time.Hour).window)
}

func TestStore_EmptyAdds(t *testing.T) {
	s, _ := newTestStore(time.Hour)
	s.AddLogs("gw", plog.NewLogs())
	s.AddTraces("gw", ptrace.NewTraces())

	assert.Empty(t, s.Collectors())
}

func TestStore_SetWindow(t *testing.T) {
	s, clk := newTestStore(6 * time.Hour)
	s.AddLogs("gw", logsWithBodies("old"))
	clk.advance(2 * time.Hour)
	s.AddLogs("gw", logsWithBodies("new"))
	clk.advance(30 * time.Minute)

	// A shorter window drops the older records at the next read.
	s.SetWindow(time.Hour)
	sample := s.Snapshot("gw")
	assert.Equal(t, []string{"new"}, bodies(sample.Logs))
	assert.Equal(t, clk.now().Add(-time.Hour), sample.Since)

	// Zero or negative is the default window.
	for _, window := range []time.Duration{0, -time.Minute} {
		s.SetWindow(window)
		assert.Equal(t, 6*time.Hour, s.window)
	}
}

func TestStore_FirstReceivedStaysUnderCapPressure(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	start := clk.now()
	s := NewStoreWith(StoreOptions{Window: 6 * time.Hour, MaxLogRecords: 2, MaxSpans: 2, Now: clk.now})
	for range 10 {
		s.AddLogs("gw", logsWithBodies("a", "b"))
		clk.advance(time.Minute)
	}

	sample := s.Snapshot("gw")

	assert.Equal(t, start.Add(8*time.Minute), sample.Since, "the cap moves the start of the sample")
	assert.Equal(t, start, sample.FirstReceived, "but not when the store first received")
	assert.Equal(t, clk.now(), s.Snapshot("unknown").FirstReceived, "a collector the store never received from starts now")
}

func TestNewStoreWith_Defaults(t *testing.T) {
	s := NewStoreWith(StoreOptions{})
	assert.Equal(t, 6*time.Hour, s.window)
	assert.Equal(t, MaxLogRecords, s.maxLogRecords)
	assert.Equal(t, MaxSpans, s.maxSpans)
	assert.NotNil(t, s.now)
}
