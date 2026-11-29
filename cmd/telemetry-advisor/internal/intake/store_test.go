// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package intake

import (
	"fmt"
	"strings"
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
	assert.Equal(t, start, empty.LogsSince)
	assert.Equal(t, start, empty.SpansSince)

	// Since the collector was first seen, until the window is full.
	s.AddLogs("gw", logsWithBodies("a"))
	clk.advance(time.Hour)
	assert.Equal(t, start, s.Snapshot("gw").LogsSince)

	// Then the window.
	clk.advance(5 * time.Hour)
	s.AddLogs("gw", logsWithBodies("b"))
	assert.Equal(t, clk.now().Add(-3*time.Hour), s.Snapshot("gw").LogsSince)
	assert.Equal(t, clk.now().Add(-3*time.Hour), s.Snapshot("gw").SpansSince)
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

	// The cap evicted a0 and a1: the log sample starts when the newest evicted batch arrived.
	// The span sample is not shortened by the log cap: it starts when the store first received
	// from the collector, and holds t0 (R72).
	assert.Equal(t, a1At, sample.LogsSince)
	assert.Equal(t, []string{"a2", "a3"}, bodies(sample.Logs))
	assert.Equal(t, a1At.Add(-time.Minute), sample.SpansSince)
	assert.Equal(t, []string{"t0", "t1", "t3"}, spanNames(sample.Traces))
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
	assert.Equal(t, clk.now().Add(-time.Hour), sample.LogsSince)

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

	assert.Equal(t, start.Add(8*time.Minute), sample.LogsSince, "the cap moves the start of the log sample")
	assert.Equal(t, start, sample.SpansSince, "not of the span sample")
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

func TestStore_ByteCapConstants(t *testing.T) {
	assert.Equal(t, 64<<20, MaxLogBytes)
	assert.Equal(t, 32<<20, MaxSpanBytes)
	assert.Equal(t, 160<<20, MaxStoreBytes)
	s := NewStoreWith(StoreOptions{})
	assert.Equal(t, int64(MaxLogBytes), s.maxLogBytes)
	assert.Equal(t, int64(MaxSpanBytes), s.maxSpanBytes)
	assert.Equal(t, int64(MaxStoreBytes), s.maxStoreBytes)
}

// logsSize and tracesSize are the OTLP sizes the store counts.
func logsSize(l plog.Logs) int64 { return int64((&plog.ProtoMarshaler{}).LogsSize(l)) }

func tracesSize(t ptrace.Traces) int64 {
	return int64((&ptrace.ProtoMarshaler{}).TracesSize(t))
}

// checkBytes asserts that the store's byte counters are the sums of the sizes of what it holds.
func checkBytes(t *testing.T, s *Store) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var total int64
	for name, c := range s.collectors {
		var logBytes, spanBytes int64
		for _, b := range c.logs {
			assert.Equal(t, logsSize(b.logs), b.bytes, "%s: a log batch", name)
			logBytes += b.bytes
		}
		for _, b := range c.traces {
			assert.Equal(t, tracesSize(b.traces), b.bytes, "%s: a trace batch", name)
			spanBytes += b.bytes
		}
		assert.Equal(t, logBytes, c.logBytes, "%s: log bytes", name)
		assert.Equal(t, spanBytes, c.spanBytes, "%s: span bytes", name)
		total += logBytes + spanBytes
	}
	assert.Equal(t, total, s.bytes, "store bytes")
}

func TestStore_LogByteCap(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	start := clk.now()
	batch := func(i int) plog.Logs { return logsWithBodies(fmt.Sprintf("b%d %s", i, strings.Repeat("a", 1000))) }
	size := logsSize(batch(0))
	s := NewStoreWith(StoreOptions{Window: time.Hour, MaxLogBytes: 3*size + size/2, Now: clk.now})
	var arrivals []time.Time
	for i := range 5 {
		arrivals = append(arrivals, clk.now())
		s.AddLogs("gw", batch(i))
		clk.advance(time.Minute)
	}

	sample := s.Snapshot("gw")

	// The oldest batches went first, and the sample starts at the newest evicted one.
	require.Len(t, bodies(sample.Logs), 3)
	assert.True(t, strings.HasPrefix(bodies(sample.Logs)[0], "b2 "))
	assert.Equal(t, arrivals[1], sample.LogsSince)
	assert.Equal(t, start, sample.SpansSince)
	assert.Equal(t, start, sample.FirstReceived)
	checkBytes(t, s)
}

func TestStore_SpanByteCap(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	start := clk.now()
	batch := func(i int) ptrace.Traces { return tracesWithNames(fmt.Sprintf("b%d %s", i, strings.Repeat("a", 1000))) }
	size := tracesSize(batch(0))
	s := NewStoreWith(StoreOptions{Window: time.Hour, MaxSpanBytes: 2*size + size/2, Now: clk.now})
	for i := range 4 {
		s.AddTraces("gw", batch(i))
		clk.advance(time.Minute)
	}

	sample := s.Snapshot("gw")

	names := spanNames(sample.Traces)
	require.Len(t, names, 2)
	assert.True(t, strings.HasPrefix(names[0], "b2 "))
	assert.Equal(t, start.Add(time.Minute), sample.SpansSince)
	assert.Equal(t, start, sample.LogsSince)
	assert.Equal(t, start, sample.FirstReceived)
	checkBytes(t, s)
}

func TestStore_BatchOverByteCapIsNotKept(t *testing.T) {
	s := NewStoreWith(StoreOptions{Window: time.Hour, MaxLogBytes: 100, MaxSpanBytes: 100})

	s.AddLogs("gw", logsWithBodies(strings.Repeat("a", 1000)))
	s.AddTraces("gw", tracesWithNames(strings.Repeat("a", 1000)))

	assert.Empty(t, s.Collectors())
	sample := s.Snapshot("gw")
	assert.Zero(t, sample.Logs.LogRecordCount())
	assert.Zero(t, sample.Traces.SpanCount())
	checkBytes(t, s)
}

func TestStore_StoreByteCapEvictsFromTheLargestCollector(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	start := clk.now()
	logBatch := func(i int) plog.Logs { return logsWithBodies(fmt.Sprintf("b%d %s", i, strings.Repeat("a", 1000))) }
	size := logsSize(logBatch(0))
	s := NewStoreWith(StoreOptions{Window: time.Hour, MaxStoreBytes: 5*size + size/2, Now: clk.now})
	for i := range 4 {
		s.AddLogs("big", logBatch(i))
		clk.advance(time.Minute)
	}
	smallStart := clk.now()
	s.AddLogs("small", logBatch(0))
	clk.advance(time.Minute)

	// The sixth batch is over the store's cap: the largest collector gives up its oldest batch,
	// though the batch arrived at the other one.
	s.AddLogs("small", logBatch(1))

	big, small := s.Snapshot("big"), s.Snapshot("small")
	require.Len(t, bodies(big.Logs), 3)
	assert.True(t, strings.HasPrefix(bodies(big.Logs)[0], "b1 "))
	assert.Equal(t, start, big.LogsSince)
	assert.Equal(t, start, big.FirstReceived)
	assert.Len(t, bodies(small.Logs), 2)
	assert.Equal(t, smallStart, small.LogsSince)
	checkBytes(t, s)

	// Spans count too, and the oldest batch of either signal goes first.
	s.AddTraces("small", tracesWithNames(strings.Repeat("s", 3000)))
	checkBytes(t, s)
	s.mu.Lock()
	total := s.bytes
	s.mu.Unlock()
	assert.LessOrEqual(t, total, 5*size+size/2)
	assert.Equal(t, start, s.Snapshot("big").FirstReceived)
	assert.Equal(t, smallStart, s.Snapshot("small").FirstReceived)
}

func TestStore_StoreByteCapTieGoesByName(t *testing.T) {
	batch := logsWithBodies(strings.Repeat("a", 1000))
	size := logsSize(batch)
	s := NewStoreWith(StoreOptions{Window: time.Hour, MaxStoreBytes: 2*size + size/2})
	s.AddLogs("b", batch)
	s.AddLogs("a", batch)

	// "a" and "b" hold the same bytes when the third batch arrives: "a" gives up its batch.
	s.AddLogs("c", batch)

	assert.Equal(t, []string{"b", "c"}, s.Collectors())
	checkBytes(t, s)
}

func TestStore_ByteCountersStayExact(t *testing.T) {
	clk := &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	s := NewStoreWith(StoreOptions{Window: 10 * time.Minute, MaxLogRecords: 7, MaxSpans: 5, MaxLogBytes: 3000, MaxSpanBytes: 2000, MaxStoreBytes: 6000, Now: clk.now})
	for i := range 40 {
		collector := fmt.Sprintf("c%d", i%3)
		s.AddLogs(collector, numberedLogs(fmt.Sprintf("%s-%d-%s", collector, i, strings.Repeat("x", i*10)), 1+i%4))
		if i%2 == 0 {
			s.AddTraces(collector, tracesWithNames(fmt.Sprintf("span-%d-%s", i, strings.Repeat("y", i*7)), "other"))
		}
		clk.advance(time.Minute)
		checkBytes(t, s)
	}
	clk.advance(time.Hour)
	assert.Empty(t, s.Collectors())
	checkBytes(t, s)
}
