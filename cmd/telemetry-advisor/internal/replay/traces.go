// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package replay

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/ottlrun"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// runTraces replays the spans of traces through the processor component with config, in OTLP JSON
// documents of at most maxBytes that each hold whole traces, and returns res with the counts of
// all of them and the verdict. A dropped span is protected when it belongs to a trace that holds a
// span with an error status and r.TracesWithErrors is set, or when its resource's
// k8s.namespace.name is one of r.Namespaces. A trace is dropped in part when the processor drops
// some of its spans and keeps others, or drops a span whose parent span ID is set but not in the
// sample. A kept span is orphaned when it has a parent span ID and its parent was replayed but
// dropped. Each document holds whole traces, so a parent is always replayed with its children.
func runTraces(ctx context.Context, res Result, component string, config map[string]any, traces ptrace.Traces, r protect.Rules, maxBytes int) Result {
	var protectedIn, protectedOut int64
	var message string
	skipped, skippedProtected, err := forEachTraceChunkCounted(traces, r, maxBytes, func(c traceChunk) bool {
		out := ottlrun.Run(ctx, ottlrun.Request{
			Component: component,
			Config:    config,
			Signal:    ottlrun.SignalTraces,
			Input:     c.doc,
		})
		if !out.OK {
			message = stageErrorMessage(out.Errors)
			return false
		}
		counts, countErr := countTraceOutput(out.Output, c)
		if countErr != nil {
			message = fmt.Sprintf("read the processor output: %v", countErr)
			return false
		}
		res.RecordsIn += int64(out.RecordsIn)
		res.Kept += counts.kept
		res.OrphanedSpans += counts.orphans
		res.PartialTraces += counts.partial
		protectedIn += int64(c.protected)
		protectedOut += counts.protected
		return true
	})
	res.Skipped = skipped
	res.SkippedProtected = skippedProtected
	switch {
	case err != nil:
		return engineError(res, fmt.Sprintf("split the sample: %v", err))
	case message != "":
		return engineError(res, message)
	}

	res.Dropped = res.RecordsIn - res.Kept
	res.ProtectedDropped = protectedIn - protectedOut
	return judge(res)
}

// judge returns res accepted, or rejected with the reason of the first check it fails: protected
// records, traces dropped in part, orphaned spans, then nothing dropped. Run checks a log replay
// in the same order, where no trace can be dropped in part.
func judge(res Result) Result {
	switch {
	case res.ProtectedDropped > 0:
		res.Reason = ReasonProtectedDropped
	case res.PartialTraces > 0:
		res.Reason = ReasonPartialTrace
	case res.OrphanedSpans > 0:
		res.Reason = ReasonOrphanedSpans
	case res.Dropped <= 0:
		res.Reason = ReasonNothingDropped
	default:
		res.Accepted = true
	}
	return res
}

// traceCounts are what an ottlrun output document shows of a chunk.
type traceCounts struct {
	// kept is the number of spans in the output.
	kept int64
	// protected is the number of kept spans that the chunk protects.
	protected int64
	// orphans is the number of kept spans whose parent span was in the chunk but is not in the
	// output.
	orphans int64
	// partial is the number of traces of the chunk that the processor dropped in part: some of
	// their spans dropped and others kept, or a span dropped whose parent span ID is set but not
	// in the chunk.
	partial int64
}

// countTraceOutput returns the counts of an ottlrun output document for chunk c. An empty output
// holds no span.
func countTraceOutput(output string, c traceChunk) (traceCounts, error) {
	traces := ptrace.NewTraces()
	if output != "" {
		var err error
		if traces, err = (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(output)); err != nil {
			return traceCounts{}, errors.New("the output is not an OTLP JSON traces document")
		}
	}
	var counts traceCounts
	kept := make(map[spanKey]struct{}, traces.SpanCount())
	keptOfTrace := make([]int, len(c.traceSpans))
	forEachOutputSpan(traces, func(span ptrace.Span) {
		key := spanKey{trace: span.TraceID(), span: span.SpanID()}
		kept[key] = struct{}{}
		if in, ok := c.input[key]; ok {
			keptOfTrace[in.trace]++
			if in.protected {
				counts.protected++
			}
		}
	})
	forEachOutputSpan(traces, func(span ptrace.Span) {
		if span.ParentSpanID().IsEmpty() {
			return
		}
		parent := spanKey{trace: span.TraceID(), span: span.ParentSpanID()}
		if _, ok := kept[parent]; ok {
			return
		}
		if _, ok := c.input[parent]; ok {
			counts.orphans++
		}
	})

	partial := make([]bool, len(c.traceSpans))
	for i, spans := range c.traceSpans {
		partial[i] = keptOfTrace[i] > 0 && keptOfTrace[i] < spans
	}
	for key, in := range c.input {
		if _, ok := kept[key]; ok || in.parent.IsEmpty() {
			continue
		}
		if _, ok := c.input[spanKey{trace: key.trace, span: in.parent}]; !ok {
			partial[in.trace] = true
		}
	}
	for _, p := range partial {
		if p {
			counts.partial++
		}
	}
	counts.kept = int64(traces.SpanCount())
	return counts, nil
}

func forEachOutputSpan(traces ptrace.Traces, f func(ptrace.Span)) {
	for _, rs := range traces.ResourceSpans().All() {
		for _, ss := range rs.ScopeSpans().All() {
			for _, span := range ss.Spans().All() {
				f(span)
			}
		}
	}
}

// spanKey identifies a span of a sample.
type spanKey struct {
	trace pcommon.TraceID
	span  pcommon.SpanID
}

// traceChunk is one OTLP JSON document of a sample's spans, which holds whole traces.
type traceChunk struct {
	doc []byte
	// spans is the number of spans in doc.
	spans int
	// input holds the spans of doc.
	input map[spanKey]inputSpan
	// traceSpans is the number of spans of each trace of doc, by its index in the chunk.
	traceSpans []int
	// protected is the number of protected spans of doc.
	protected int
}

// inputSpan is what a chunk knows of one of its spans.
type inputSpan struct {
	// trace is the index of the span's trace in the chunk.
	trace int
	// parent is the span's parent span ID, empty for a root span.
	parent pcommon.SpanID
	// protected is true when the span belongs to a trace that holds a span with an error status
	// and the rules protect such traces, or when its resource is in a protected namespace.
	protected bool
}

// spanRef locates a span in a ptrace.Traces.
type spanRef struct {
	resource, scope, span int
}

func compareSpanRefs(a, b spanRef) int {
	return cmp.Or(cmp.Compare(a.resource, b.resource), cmp.Compare(a.scope, b.scope), cmp.Compare(a.span, b.span))
}

// groupRef locates a resource and scope in a ptrace.Traces.
type groupRef struct {
	resource, scope int
}

// sampleTrace is the spans of one trace of a sample.
type sampleTrace struct {
	refs []spanRef
	// groups are the resources and scopes of the spans, each once.
	groups []groupRef
	// spanBytes estimates what the spans add to a document, without their resources and scopes.
	spanBytes int
	// protected is true when the trace holds a span with an error status and the rules protect
	// such traces: all its spans are protected.
	protected bool
}

// forEachTraceChunk splits traces into OTLP JSON documents of at most maxBytes each and calls fn
// with each, in order, until fn returns false. Each document holds whole traces: every span of
// the sample with the same trace ID, wherever it is in the sample, with its resource and scope.
// Spans without a trace ID are traces of their own. A trace that is larger than maxBytes in a
// document of its own is skipped. It returns the number of spans of skipped traces, and an error
// only when a document cannot be marshaled. It copies the spans and does not change traces, and a
// zero ptrace.Traces is an empty sample.
//
// Traces are packed by an estimate of their JSON size; the limit is enforced on the marshaled
// document, and a document over the limit is split in two, between traces, until it fits.
func forEachTraceChunk(traces ptrace.Traces, r protect.Rules, maxBytes int, fn func(traceChunk) bool) (int64, error) {
	skipped, _, err := forEachTraceChunkCounted(traces, r, maxBytes, fn)
	return skipped, err
}

// forEachTraceChunkCounted is forEachTraceChunk that also returns the number of spans of skipped
// traces that r protects.
func forEachTraceChunkCounted(traces ptrace.Traces, r protect.Rules, maxBytes int, fn func(traceChunk) bool) (skipped, skippedProtected int64, err error) {
	if traces == (ptrace.Traces{}) {
		return 0, 0, nil
	}
	c := &traceChunker{traces: traces, rules: r, maxBytes: maxBytes, fn: fn, groupSizes: map[groupRef]int{}, protectedResources: map[int]bool{}}
	err = c.run()
	return c.skipped, c.skippedProtected, err
}

type traceChunker struct {
	traces     ptrace.Traces
	rules      protect.Rules
	maxBytes   int
	fn         func(traceChunk) bool
	marshaler  ptrace.JSONMarshaler
	skipped    int64
	groupSizes map[groupRef]int
	// skippedProtected is the number of spans of skipped traces that the rules protect.
	skippedProtected int64
	// protectedResources holds the indexes of the resources in a protected namespace.
	protectedResources map[int]bool
}

// run groups the spans into traces, packs the traces into documents and flushes each. It stops
// early when fn returns false.
func (c *traceChunker) run() error {
	baseSize, err := c.size(ptrace.NewTraces())
	if err != nil {
		return err
	}
	all, err := c.index(baseSize)
	if err != nil {
		return err
	}

	var batch []*sampleTrace
	charged := map[groupRef]bool{}
	estimate := baseSize
	for _, tr := range all {
		add := c.cost(tr, charged)
		if len(batch) > 0 && estimate+add > c.maxBytes {
			var ok bool
			if ok, err = c.flush(batch); err != nil || !ok {
				return err
			}
			batch, estimate = batch[:0], baseSize
			clear(charged)
			add = c.cost(tr, charged)
		}
		batch = append(batch, tr)
		for _, g := range tr.groups {
			charged[g] = true
		}
		estimate += add
	}
	if len(batch) == 0 {
		return nil
	}
	_, err = c.flush(batch)
	return err
}

// index returns the traces of the sample in the order of their first span, with the size
// estimates of their spans and of their resources and scopes.
func (c *traceChunker) index(baseSize int) ([]*sampleTrace, error) {
	// A span's size is that of a document holding only it, with an empty resource and scope, less
	// that of the same document without it.
	scratch := ptrace.NewTraces()
	scratchSpans := scratch.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()
	emptyScopeSize, err := c.size(scratch)
	if err != nil {
		return nil, err
	}

	var all []*sampleTrace
	byID := map[pcommon.TraceID]*sampleTrace{}
	for i := range c.traces.ResourceSpans().Len() {
		rs := c.traces.ResourceSpans().At(i)
		if namespace, ok := rs.Resource().Attributes().Get(protect.NamespaceAttribute); ok && slices.Contains(c.rules.Namespaces, namespace.AsString()) {
			c.protectedResources[i] = true
		}
		for j := range rs.ScopeSpans().Len() {
			ss := rs.ScopeSpans().At(j)
			if ss.Spans().Len() == 0 {
				continue
			}
			group := groupRef{resource: i, scope: j}
			if _, ok := c.groupSizes[group]; !ok {
				if c.groupSizes[group], err = c.groupSize(rs, ss, baseSize); err != nil {
					return nil, err
				}
			}
			for k := range ss.Spans().Len() {
				span := ss.Spans().At(k)
				scratchSpans.RemoveIf(func(ptrace.Span) bool { return true })
				span.CopyTo(scratchSpans.AppendEmpty())
				var spanSize int
				if spanSize, err = c.size(scratch); err != nil {
					return nil, err
				}

				id := span.TraceID()
				tr, ok := byID[id]
				if !ok || id.IsEmpty() {
					tr = &sampleTrace{}
					all = append(all, tr)
					if !id.IsEmpty() {
						byID[id] = tr
					}
				}
				tr.refs = append(tr.refs, spanRef{resource: i, scope: j, span: k})
				if !slices.Contains(tr.groups, group) {
					tr.groups = append(tr.groups, group)
				}
				tr.spanBytes += spanSize - emptyScopeSize + 1
				if c.rules.TracesWithErrors && span.Status().Code() == ptrace.StatusCodeError {
					tr.protected = true
				}
			}
		}
	}
	return all, nil
}

// cost estimates what a trace adds to a document that already holds the resources and scopes of
// charged.
func (c *traceChunker) cost(tr *sampleTrace, charged map[groupRef]bool) int {
	add := tr.spanBytes
	for _, g := range tr.groups {
		if !charged[g] {
			add += c.groupSizes[g]
		}
	}
	return add
}

// groupSize estimates what a resource and scope add to a document.
func (c *traceChunker) groupSize(rs ptrace.ResourceSpans, ss ptrace.ScopeSpans, baseSize int) (int, error) {
	group := ptrace.NewTraces()
	groupRS := group.ResourceSpans().AppendEmpty()
	rs.Resource().CopyTo(groupRS.Resource())
	groupRS.SetSchemaUrl(rs.SchemaUrl())
	groupSS := groupRS.ScopeSpans().AppendEmpty()
	ss.Scope().CopyTo(groupSS.Scope())
	groupSS.SetSchemaUrl(ss.SchemaUrl())
	size, err := c.size(group)
	return size - baseSize + 1, err
}

// flush marshals the spans of batch into one document and calls fn with it. A document over the
// limit is split in two between traces, and a single trace over the limit is skipped. It returns
// false when fn asked to stop.
func (c *traceChunker) flush(batch []*sampleTrace) (bool, error) {
	traces, chunk := c.build(batch)
	doc, err := c.marshaler.MarshalTraces(traces)
	if err != nil {
		return false, fmt.Errorf("marshal %d spans: %w", chunk.spans, err)
	}
	if len(doc) > c.maxBytes {
		if len(batch) == 1 {
			c.skipped += int64(len(batch[0].refs))
			for _, ref := range batch[0].refs {
				if c.isProtected(batch[0], ref) {
					c.skippedProtected++
				}
			}
			return true, nil
		}
		half := len(batch) / 2
		ok, err := c.flush(batch[:half])
		if err != nil || !ok {
			return ok, err
		}
		return c.flush(batch[half:])
	}
	chunk.doc = doc
	return c.fn(chunk), nil
}

// isProtected reports whether the span at ref, of trace tr, is protected: tr holds a span with an
// error status and the rules protect such traces, or its resource is in a protected namespace.
func (c *traceChunker) isProtected(tr *sampleTrace, ref spanRef) bool {
	return tr.protected || c.protectedResources[ref.resource]
}

// build copies the spans of batch into new traces, each resource and scope once, and returns them
// with the chunk's spans and counts.
func (c *traceChunker) build(batch []*sampleTrace) (ptrace.Traces, traceChunk) {
	var refs []spanRef
	traceOf := map[spanRef]int{}
	chunk := traceChunk{traceSpans: make([]int, len(batch))}
	for i, tr := range batch {
		refs = append(refs, tr.refs...)
		for _, ref := range tr.refs {
			traceOf[ref] = i
		}
		chunk.traceSpans[i] = len(tr.refs)
	}
	slices.SortFunc(refs, compareSpanRefs)

	out := ptrace.NewTraces()
	chunk.spans, chunk.input = len(refs), make(map[spanKey]inputSpan, len(refs))
	var outRS ptrace.ResourceSpans
	var outSS ptrace.ScopeSpans
	lastResource, lastScope := -1, -1
	for _, ref := range refs {
		rs := c.traces.ResourceSpans().At(ref.resource)
		if ref.resource != lastResource {
			outRS = out.ResourceSpans().AppendEmpty()
			rs.Resource().CopyTo(outRS.Resource())
			outRS.SetSchemaUrl(rs.SchemaUrl())
			lastResource, lastScope = ref.resource, -1
		}
		ss := rs.ScopeSpans().At(ref.scope)
		if ref.scope != lastScope {
			outSS = outRS.ScopeSpans().AppendEmpty()
			ss.Scope().CopyTo(outSS.Scope())
			outSS.SetSchemaUrl(ss.SchemaUrl())
			lastScope = ref.scope
		}
		span := ss.Spans().At(ref.span)
		span.CopyTo(outSS.Spans().AppendEmpty())
		trace := traceOf[ref]
		protected := c.isProtected(batch[trace], ref)
		chunk.input[spanKey{trace: span.TraceID(), span: span.SpanID()}] = inputSpan{trace: trace, parent: span.ParentSpanID(), protected: protected}
		if protected {
			chunk.protected++
		}
	}
	return out, chunk
}

// size returns the length of the OTLP JSON document of traces.
func (c *traceChunker) size(traces ptrace.Traces) (int, error) {
	doc, err := c.marshaler.MarshalTraces(traces)
	if err != nil {
		return 0, fmt.Errorf("marshal spans: %w", err)
	}
	return len(doc), nil
}
