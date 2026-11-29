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
	// Since is when the sample starts, to compute rates from: the sample holds the log records
	// and spans received from the collector from Since until the snapshot was taken (of a batch
	// that a cap cut, what is left). It is the latest of the start of the window, the first time
	// the store received from the collector, and the arrival of the newest batch that a cap
	// evicted, wholly or in part.
	Since time.Time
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
	now           func() time.Time

	mu         sync.Mutex
	collectors map[string]*collectorData
}

// collectorData is what the store holds for one collector, each signal in arrival order.
type collectorData struct {
	// first is when the store first received from the collector.
	first time.Time
	// capped is when the newest batch that a cap evicted, wholly or in part, arrived.
	capped     time.Time
	logs       []logBatch
	logRecords int
	traces     []traceBatch
	spans      int
}

type logBatch struct {
	at      time.Time
	logs    plog.Logs
	records int
}

type traceBatch struct {
	at     time.Time
	traces ptrace.Traces
	spans  int
}

// NewStore returns a store that keeps the telemetry of the last window. A window that is zero
// or negative is the advisor's default window, as AdvisorSampling.EffectiveWindow returns.
func NewStore(window time.Duration) *Store {
	return NewStoreWith(StoreOptions{Window: window})
}

// StoreOptions are the window, limits and clock of a store. A zero field takes its default: the
// advisor's default window, MaxLogRecords, MaxSpans and time.Now.
type StoreOptions struct {
	Window        time.Duration
	MaxLogRecords int
	MaxSpans      int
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
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Store{
		window:        o.Window,
		maxLogRecords: o.MaxLogRecords,
		maxSpans:      o.MaxSpans,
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
// telemetryadvisor.rand attribute. It ignores a collector beyond MaxCollectors.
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

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	c := s.collector(collector, now)
	if c == nil {
		return
	}
	s.expire(c, now)
	c.logs = append(c.logs, logBatch{at: now, logs: logs, records: records})
	c.logRecords += records
	for c.logRecords > s.maxLogRecords {
		oldest := &c.logs[0]
		c.capped = oldest.at
		excess := c.logRecords - s.maxLogRecords
		if oldest.records > excess {
			dropFirstLogRecords(oldest.logs, excess)
			oldest.records -= excess
			c.logRecords -= excess
			break
		}
		c.logRecords -= oldest.records
		c.logs = dropFront(c.logs, 1)
	}
}

// AddTraces stores a copy of the spans t that collector sent. It ignores a collector beyond
// MaxCollectors.
func (s *Store) AddTraces(collector string, t ptrace.Traces) {
	spans := t.SpanCount()
	if spans == 0 {
		return
	}
	traces := ptrace.NewTraces()
	t.CopyTo(traces)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	c := s.collector(collector, now)
	if c == nil {
		return
	}
	s.expire(c, now)
	c.traces = append(c.traces, traceBatch{at: now, traces: traces, spans: spans})
	c.spans += spans
	for c.spans > s.maxSpans {
		oldest := &c.traces[0]
		c.capped = oldest.at
		excess := c.spans - s.maxSpans
		if oldest.spans > excess {
			dropFirstSpans(oldest.traces, excess)
			oldest.spans -= excess
			c.spans -= excess
			break
		}
		c.spans -= oldest.spans
		c.traces = dropFront(c.traces, 1)
	}
}

// Snapshot returns a copy of what the store holds for collector from the start of the sample
// (see Sample.Since); records older than the window are gone. For a collector the store holds
// nothing of, the sample is empty and starts now.
func (s *Store) Snapshot(collector string) Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	sample := Sample{Logs: plog.NewLogs(), Traces: ptrace.NewTraces(), Since: now, FirstReceived: now}
	c, ok := s.collectors[collector]
	if !ok {
		return sample
	}
	s.expire(c, now)
	sample.Since = s.since(c, now)
	sample.FirstReceived = c.first
	// Both signals start at Since, though the store may hold older records of the signal that
	// a cap did not evict.
	for _, batch := range c.logs {
		if batch.at.Before(sample.Since) {
			continue
		}
		for _, rl := range batch.logs.ResourceLogs().All() {
			rl.CopyTo(sample.Logs.ResourceLogs().AppendEmpty())
		}
	}
	for _, batch := range c.traces {
		if batch.at.Before(sample.Since) {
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
		expired++
	}
	c.logs = dropFront(c.logs, expired)
	expired = 0
	for expired < len(c.traces) && c.traces[expired].at.Before(start) {
		c.spans -= c.traces[expired].spans
		expired++
	}
	c.traces = dropFront(c.traces, expired)
}

// since returns when the sample of c starts.
func (s *Store) since(c *collectorData, now time.Time) time.Time {
	since := now.Add(-s.window)
	for _, t := range []time.Time{c.first, c.capped} {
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
