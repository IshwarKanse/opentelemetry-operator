// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package intake receives the telemetry that the collectors' tap sends to the telemetry advisor
// and keeps a recent window of it per collector.
package intake

import (
	"maps"
	"slices"
	"sync"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

const (
	// MaxLogRecords is the most log records the store keeps per collector. The advisor's
	// container has a 512Mi memory limit; the oldest records go first.
	MaxLogRecords = 100_000
	// MaxSpans is the most spans the store keeps per collector; the oldest go first. Evicting
	// spans can leave part of a trace behind: the trace analysis must check whole traces.
	MaxSpans = 100_000
	// MaxLogBytes is the most OTLP bytes of log records the store keeps per collector; the oldest
	// batches go first. The record caps alone did not bound memory: cluster log records of a few
	// KiB each exhausted the advisor's 512Mi.
	MaxLogBytes = 64 << 20
	// MaxSpanBytes is the most OTLP bytes of spans the store keeps per collector; the oldest
	// batches go first.
	MaxSpanBytes = 32 << 20
	// MaxStoreBytes is the most OTLP bytes the store keeps across all collectors. Over it, the
	// collector that holds the most bytes gives up its oldest batch. An analysis pass copies one
	// collector at a time (Snapshot), so the store and one copy are what a pass holds. The caps
	// are sized for one collector: its store at MaxLogBytes and MaxSpanBytes, and the pass's copy
	// of it, fit under the container's 512Mi memory limit; several busy collectors may not.
	MaxStoreBytes = 160 << 20
	// MaxCollectors is the most collectors the store and the receiver's counters track. The
	// collector name comes from an unauthenticated header that any pod can set, so it must not
	// grow memory without bound.
	MaxCollectors = 64

	// randAttribute is the log record attribute that the collectors' tap adds to sample logs on
	// (telemetrypolicy.tapRandAttribute, which is unexported). The store removes it, so that
	// sizes, templates and samples are those of what the collector exports.
	randAttribute = "telemetryadvisor.rand"
)

// Sample is the telemetry the store holds for one collector.
type Sample struct {
	Logs   plog.Logs
	Traces ptrace.Traces
	// LogsSince is when the log sample starts, to compute rates from: Logs holds the log records
	// received from the collector from LogsSince until the snapshot was taken (of a batch that a
	// cap cut, what is left). It is the latest of the start of the window, the first time the
	// store received from the collector, and the arrival of the newest log batch that a cap
	// evicted, wholly or in part.
	LogsSince time.Time
	// SpansSince is when the span sample starts, as LogsSince for the spans. The caps of one
	// signal never move the start of the other's sample.
	SpansSince time.Time
	// FirstReceived is when the store first received from the collector, which no cap moves: how
	// long the advisor has been receiving from it. For a collector the store holds nothing of, it
	// is when the snapshot was taken.
	FirstReceived time.Time
}

// Store keeps the log records and spans that each collector sent within a window, by the time
// the store received them. It is safe for concurrent use.
type Store struct {
	window        time.Duration
	maxLogRecords int
	maxSpans      int
	maxLogBytes   int64
	maxSpanBytes  int64
	maxStoreBytes int64
	now           func() time.Time

	mu         sync.Mutex
	collectors map[string]*collectorData
	// bytes is the OTLP size of all the batches the store holds.
	bytes int64
}

// collectorData is what the store holds for one collector, each signal in arrival order.
type collectorData struct {
	// first is when the store first received from the collector.
	first time.Time
	// logsCapped and spansCapped are when the newest batch of each signal that a cap evicted,
	// wholly or in part, arrived.
	logsCapped  time.Time
	spansCapped time.Time
	logs        []logBatch
	logRecords  int
	logBytes    int64
	traces      []traceBatch
	spans       int
	spanBytes   int64
}

// A batch is what one export brought, with its OTLP size: the size of the batch as one
// message, which ProtoMarshaler computes without marshaling.
type logBatch struct {
	at      time.Time
	logs    plog.Logs
	records int
	bytes   int64
}

type traceBatch struct {
	at     time.Time
	traces ptrace.Traces
	spans  int
	bytes  int64
}

// NewStore returns a store that keeps the telemetry of the last window. A window that is zero
// or negative is the advisor's default window, as AdvisorSampling.EffectiveWindow returns.
func NewStore(window time.Duration) *Store {
	return NewStoreWith(StoreOptions{Window: window})
}

// StoreOptions are the window, limits and clock of a store. A zero field takes its default: the
// advisor's default window, MaxLogRecords, MaxSpans, MaxLogBytes, MaxSpanBytes, MaxStoreBytes and
// time.Now.
type StoreOptions struct {
	Window        time.Duration
	MaxLogRecords int
	MaxSpans      int
	MaxLogBytes   int64
	MaxSpanBytes  int64
	MaxStoreBytes int64
	Now           func() time.Time
}

// NewStoreWith returns a store with the options o.
func NewStoreWith(o StoreOptions) *Store {
	if o.Window <= 0 {
		o.Window = v1alpha1.DefaultAdvisorSamplingWindow
	}
	if o.MaxLogRecords <= 0 {
		o.MaxLogRecords = MaxLogRecords
	}
	if o.MaxSpans <= 0 {
		o.MaxSpans = MaxSpans
	}
	if o.MaxLogBytes <= 0 {
		o.MaxLogBytes = MaxLogBytes
	}
	if o.MaxSpanBytes <= 0 {
		o.MaxSpanBytes = MaxSpanBytes
	}
	if o.MaxStoreBytes <= 0 {
		o.MaxStoreBytes = MaxStoreBytes
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Store{
		window:        o.Window,
		maxLogRecords: o.MaxLogRecords,
		maxSpans:      o.MaxSpans,
		maxLogBytes:   o.MaxLogBytes,
		maxSpanBytes:  o.MaxSpanBytes,
		maxStoreBytes: o.MaxStoreBytes,
		now:           o.Now,
		collectors:    map[string]*collectorData{},
	}
}

// SetWindow changes the window of the store, as the advisor's spec.sampling.window changes. A
// window that is zero or negative is the advisor's default window. Records older than the new
// window leave the store at its next use.
func (s *Store) SetWindow(window time.Duration) {
	if window <= 0 {
		window = v1alpha1.DefaultAdvisorSamplingWindow
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.window = window
}

// AddLogs stores a copy of the log records l that collector sent, without the tap's
// telemetryadvisor.rand attribute. It ignores a collector beyond MaxCollectors. Then it evicts,
// oldest first, what is over the collector's caps of MaxLogRecords and MaxLogBytes, and what is
// over the store's MaxStoreBytes.
func (s *Store) AddLogs(collector string, l plog.Logs) {
	records := l.LogRecordCount()
	if records == 0 {
		return
	}
	logs := plog.NewLogs()
	l.CopyTo(logs)
	for _, rl := range logs.ResourceLogs().All() {
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				lr.Attributes().Remove(randAttribute)
			}
		}
	}
	size := logsBytes(logs)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	c := s.collector(collector, now)
	if c == nil {
		return
	}
	s.expire(c, now)
	c.logs = append(c.logs, logBatch{at: now, logs: logs, records: records, bytes: size})
	c.logRecords += records
	c.logBytes += size
	s.bytes += size
	for c.logRecords > s.maxLogRecords {
		oldest := &c.logs[0]
		excess := c.logRecords - s.maxLogRecords
		if oldest.records > excess {
			capAt(&c.logsCapped, oldest.at)
			dropFirstLogRecords(oldest.logs, excess)
			oldest.records -= excess
			c.logRecords -= excess
			trimmed := logsBytes(oldest.logs)
			c.logBytes -= oldest.bytes - trimmed
			s.bytes -= oldest.bytes - trimmed
			oldest.bytes = trimmed
			break
		}
		s.evictOldestLogs(c)
	}
	for c.logBytes > s.maxLogBytes {
		s.evictOldestLogs(c)
	}
	s.enforceStoreBytes(now)
}

// AddTraces stores a copy of the spans t that collector sent. It ignores a collector beyond
// MaxCollectors. Then it evicts, oldest first, what is over the collector's caps of MaxSpans and
// MaxSpanBytes, and what is over the store's MaxStoreBytes.
func (s *Store) AddTraces(collector string, t ptrace.Traces) {
	spans := t.SpanCount()
	if spans == 0 {
		return
	}
	traces := ptrace.NewTraces()
	t.CopyTo(traces)
	size := tracesBytes(traces)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	c := s.collector(collector, now)
	if c == nil {
		return
	}
	s.expire(c, now)
	c.traces = append(c.traces, traceBatch{at: now, traces: traces, spans: spans, bytes: size})
	c.spans += spans
	c.spanBytes += size
	s.bytes += size
	for c.spans > s.maxSpans {
		oldest := &c.traces[0]
		excess := c.spans - s.maxSpans
		if oldest.spans > excess {
			capAt(&c.spansCapped, oldest.at)
			dropFirstSpans(oldest.traces, excess)
			oldest.spans -= excess
			c.spans -= excess
			trimmed := tracesBytes(oldest.traces)
			c.spanBytes -= oldest.bytes - trimmed
			s.bytes -= oldest.bytes - trimmed
			oldest.bytes = trimmed
			break
		}
		s.evictOldestTraces(c)
	}
	for c.spanBytes > s.maxSpanBytes {
		s.evictOldestTraces(c)
	}
	s.enforceStoreBytes(now)
}

// evictOldestLogs evicts the oldest log batch of c for a cap.
func (s *Store) evictOldestLogs(c *collectorData) {
	oldest := c.logs[0]
	capAt(&c.logsCapped, oldest.at)
	c.logRecords -= oldest.records
	c.logBytes -= oldest.bytes
	s.bytes -= oldest.bytes
	c.logs = dropFront(c.logs, 1)
}

// evictOldestTraces evicts the oldest trace batch of c for a cap.
func (s *Store) evictOldestTraces(c *collectorData) {
	oldest := c.traces[0]
	capAt(&c.spansCapped, oldest.at)
	c.spans -= oldest.spans
	c.spanBytes -= oldest.bytes
	s.bytes -= oldest.bytes
	c.traces = dropFront(c.traces, 1)
}

// enforceStoreBytes evicts batches until the store holds at most MaxStoreBytes: each time the
// oldest batch, of either signal, of the collector that holds the most bytes (the first by name
// on a tie). It first expires every collector's batches that left the window.
func (s *Store) enforceStoreBytes(now time.Time) {
	if s.bytes <= s.maxStoreBytes {
		return
	}
	for _, c := range s.collectors {
		s.expire(c, now)
	}
	for s.bytes > s.maxStoreBytes {
		var largest *collectorData
		for _, name := range slices.Sorted(maps.Keys(s.collectors)) {
			c := s.collectors[name]
			if largest == nil || c.logBytes+c.spanBytes > largest.logBytes+largest.spanBytes {
				largest = c
			}
		}
		switch {
		case len(largest.logs) == 0 && len(largest.traces) == 0:
			// The counters would be wrong; never loop on them.
			return
		case len(largest.logs) == 0:
			s.evictOldestTraces(largest)
		case len(largest.traces) == 0 || !largest.traces[0].at.Before(largest.logs[0].at):
			s.evictOldestLogs(largest)
		default:
			s.evictOldestTraces(largest)
		}
	}
}

// capAt records in capped that a cap evicted, wholly or in part, a batch that arrived at t.
func capAt(capped *time.Time, t time.Time) {
	if t.After(*capped) {
		*capped = t
	}
}

// logsBytes and tracesBytes are the OTLP sizes of a batch as one message.
func logsBytes(l plog.Logs) int64 {
	return int64((&plog.ProtoMarshaler{}).LogsSize(l))
}

func tracesBytes(t ptrace.Traces) int64 {
	return int64((&ptrace.ProtoMarshaler{}).TracesSize(t))
}

// Snapshot returns a copy of what the store holds for collector from the start of each signal's
// sample (see Sample.LogsSince and SpansSince); records older than the window are gone. For a
// collector the store holds nothing of, the sample is empty and starts now. It copies only that
// collector.
func (s *Store) Snapshot(collector string) Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	sample := Sample{Logs: plog.NewLogs(), Traces: ptrace.NewTraces(), LogsSince: now, SpansSince: now, FirstReceived: now}
	c, ok := s.collectors[collector]
	if !ok {
		return sample
	}
	s.expire(c, now)
	sample.LogsSince = s.since(c, c.logsCapped, now)
	sample.SpansSince = s.since(c, c.spansCapped, now)
	sample.FirstReceived = c.first
	for _, batch := range c.logs {
		if batch.at.Before(sample.LogsSince) {
			continue
		}
		for _, rl := range batch.logs.ResourceLogs().All() {
			rl.CopyTo(sample.Logs.ResourceLogs().AppendEmpty())
		}
	}
	for _, batch := range c.traces {
		if batch.at.Before(sample.SpansSince) {
			continue
		}
		for _, rs := range batch.traces.ResourceSpans().All() {
			rs.CopyTo(sample.Traces.ResourceSpans().AppendEmpty())
		}
	}
	return sample
}

// Collectors returns, sorted, the collectors that the store holds telemetry of in the window.
func (s *Store) Collectors() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var names []string
	for _, name := range slices.Sorted(maps.Keys(s.collectors)) {
		c := s.collectors[name]
		s.expire(c, now)
		if len(c.logs) > 0 || len(c.traces) > 0 {
			names = append(names, name)
		}
	}
	return names
}

// collector returns the data of collector, adding it if the store has never received from it,
// or nil when that would track more than MaxCollectors. The data of a collector stays when its
// records leave the window, so that it keeps when the store first received from it. The
// receiver admits at most MaxCollectors names, so it never meets the limit here.
func (s *Store) collector(name string, now time.Time) *collectorData {
	c, ok := s.collectors[name]
	if !ok {
		if len(s.collectors) >= MaxCollectors {
			return nil
		}
		c = &collectorData{first: now}
		s.collectors[name] = c
	}
	return c
}

// expire removes the batches of c that arrived before the window.
func (s *Store) expire(c *collectorData, now time.Time) {
	start := now.Add(-s.window)
	expired := 0
	for expired < len(c.logs) && c.logs[expired].at.Before(start) {
		c.logRecords -= c.logs[expired].records
		c.logBytes -= c.logs[expired].bytes
		s.bytes -= c.logs[expired].bytes
		expired++
	}
	c.logs = dropFront(c.logs, expired)
	expired = 0
	for expired < len(c.traces) && c.traces[expired].at.Before(start) {
		c.spans -= c.traces[expired].spans
		c.spanBytes -= c.traces[expired].bytes
		s.bytes -= c.traces[expired].bytes
		expired++
	}
	c.traces = dropFront(c.traces, expired)
}

// since returns when the sample of a signal of c starts, given when the newest batch of that
// signal that a cap evicted arrived.
func (s *Store) since(c *collectorData, capped, now time.Time) time.Time {
	since := now.Add(-s.window)
	for _, t := range []time.Time{c.first, capped} {
		if t.After(since) {
			since = t
		}
	}
	return since
}

// dropFront removes the first n elements of s in constant time. It clears them, so that the
// array no longer references their telemetry; append moves the rest to a new array when it
// needs room.
func dropFront[T any](s []T, n int) []T {
	clear(s[:n])
	return s[n:]
}

// dropFirstLogRecords removes the first n log records of l, and any resource or scope left
// without records.
func dropFirstLogRecords(l plog.Logs, n int) {
	l.ResourceLogs().RemoveIf(func(rl plog.ResourceLogs) bool {
		rl.ScopeLogs().RemoveIf(func(sl plog.ScopeLogs) bool {
			sl.LogRecords().RemoveIf(func(plog.LogRecord) bool {
				if n == 0 {
					return false
				}
				n--
				return true
			})
			return sl.LogRecords().Len() == 0
		})
		return rl.ScopeLogs().Len() == 0
	})
}

// dropFirstSpans removes the first n spans of t, and any resource or scope left without spans.
func dropFirstSpans(t ptrace.Traces, n int) {
	t.ResourceSpans().RemoveIf(func(rs ptrace.ResourceSpans) bool {
		rs.ScopeSpans().RemoveIf(func(ss ptrace.ScopeSpans) bool {
			ss.Spans().RemoveIf(func(ptrace.Span) bool {
				if n == 0 {
					return false
				}
				n--
				return true
			})
			return ss.Spans().Len() == 0
		})
		return rs.ScopeSpans().Len() == 0
	})
}
