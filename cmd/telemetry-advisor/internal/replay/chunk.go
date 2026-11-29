// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package replay

import (
	"fmt"

	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// chunk is one OTLP JSON document of a sample.
type chunk struct {
	doc []byte
	// records is the number of log records in doc.
	records int
	// protected is the number of log records in doc that the protection rules protect.
	protected int
}

// recordRef locates a log record in a plog.Logs.
type recordRef struct {
	resource, scope, record int
}

// forEachChunk splits logs into OTLP JSON documents of at most maxBytes each and calls fn with
// each, in order, until fn returns false. Each record goes with its resource and scope. A record
// that is larger than maxBytes in a document of its own is skipped. It returns the number of
// skipped records, and an error only when a document cannot be marshaled. It copies the records
// and does not change logs.
//
// Records are packed by an estimate of their JSON size; the limit is enforced on the marshaled
// document, and a document over the limit is split in two until it fits.
func forEachChunk(logs plog.Logs, r protect.Rules, maxBytes int, fn func(chunk) bool) (int64, error) {
	skipped, _, err := forEachChunkCounted(logs, r, maxBytes, fn)
	return skipped, err
}

// forEachChunkCounted is forEachChunk that also returns the number of skipped records that r
// protects.
func forEachChunkCounted(logs plog.Logs, r protect.Rules, maxBytes int, fn func(chunk) bool) (skipped, skippedProtected int64, err error) {
	c := &chunker{logs: logs, rules: r, maxBytes: maxBytes, fn: fn}
	err = c.run()
	return c.skipped, c.skippedProtected, err
}

type chunker struct {
	logs      plog.Logs
	rules     protect.Rules
	maxBytes  int
	fn        func(chunk) bool
	marshaler plog.JSONMarshaler
	skipped   int64
	// skippedProtected is the number of skipped records that the rules protect.
	skippedProtected int64
}

// run packs the records into documents and flushes each. It stops early when fn returns false.
func (c *chunker) run() error {
	baseSize, err := c.size(plog.NewLogs())
	if err != nil {
		return err
	}
	// A record's size is that of a document holding only it, with an empty resource and scope,
	// less that of the same document without it.
	scratch := plog.NewLogs()
	scratchRecords := scratch.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	emptyScopeSize, err := c.size(scratch)
	if err != nil {
		return err
	}

	var refs []recordRef
	estimate := baseSize
	for i := range c.logs.ResourceLogs().Len() {
		rl := c.logs.ResourceLogs().At(i)
		for j := range rl.ScopeLogs().Len() {
			sl := rl.ScopeLogs().At(j)
			if sl.LogRecords().Len() == 0 {
				continue
			}
			var groupSize int
			groupSize, err = c.groupSize(rl, sl, baseSize)
			if err != nil {
				return err
			}
			inChunk := false
			for k := range sl.LogRecords().Len() {
				scratchRecords.RemoveIf(func(plog.LogRecord) bool { return true })
				sl.LogRecords().At(k).CopyTo(scratchRecords.AppendEmpty())
				var recordSize int
				recordSize, err = c.size(scratch)
				if err != nil {
					return err
				}
				add := recordSize - emptyScopeSize + 1
				if !inChunk {
					add += groupSize
				}
				if len(refs) > 0 && estimate+add > c.maxBytes {
					var ok bool
					if ok, err = c.flush(refs); err != nil || !ok {
						return err
					}
					refs, estimate = refs[:0], baseSize
					if inChunk {
						add += groupSize
					}
				}
				refs = append(refs, recordRef{resource: i, scope: j, record: k})
				estimate += add
				inChunk = true
			}
		}
	}
	if len(refs) == 0 {
		return nil
	}
	_, err = c.flush(refs)
	return err
}

// groupSize estimates what a resource and scope add to a document.
func (c *chunker) groupSize(rl plog.ResourceLogs, sl plog.ScopeLogs, baseSize int) (int, error) {
	group := plog.NewLogs()
	groupRL := group.ResourceLogs().AppendEmpty()
	rl.Resource().CopyTo(groupRL.Resource())
	groupRL.SetSchemaUrl(rl.SchemaUrl())
	groupSL := groupRL.ScopeLogs().AppendEmpty()
	sl.Scope().CopyTo(groupSL.Scope())
	groupSL.SetSchemaUrl(sl.SchemaUrl())
	size, err := c.size(group)
	return size - baseSize + 1, err
}

// flush marshals the records of refs into one document and calls fn with it. A document over the
// limit is split in two, and a single record over the limit is skipped. It returns false when fn
// asked to stop.
func (c *chunker) flush(refs []recordRef) (bool, error) {
	logs, protected := c.build(refs)
	doc, err := c.marshaler.MarshalLogs(logs)
	if err != nil {
		return false, fmt.Errorf("marshal %d log records: %w", len(refs), err)
	}
	if len(doc) > c.maxBytes {
		if len(refs) == 1 {
			c.skipped++
			c.skippedProtected += int64(protected)
			return true, nil
		}
		half := len(refs) / 2
		ok, err := c.flush(refs[:half])
		if err != nil || !ok {
			return ok, err
		}
		return c.flush(refs[half:])
	}
	return c.fn(chunk{doc: doc, records: len(refs), protected: protected}), nil
}

// build copies the records of refs, which are in order, into new logs with their resources and
// scopes, and counts the protected ones.
func (c *chunker) build(refs []recordRef) (out plog.Logs, protected int) {
	out = plog.NewLogs()
	var outRL plog.ResourceLogs
	var outSL plog.ScopeLogs
	lastResource, lastScope := -1, -1
	for _, ref := range refs {
		rl := c.logs.ResourceLogs().At(ref.resource)
		if ref.resource != lastResource {
			outRL = out.ResourceLogs().AppendEmpty()
			rl.Resource().CopyTo(outRL.Resource())
			outRL.SetSchemaUrl(rl.SchemaUrl())
			lastResource, lastScope = ref.resource, -1
		}
		sl := rl.ScopeLogs().At(ref.scope)
		if ref.scope != lastScope {
			outSL = outRL.ScopeLogs().AppendEmpty()
			sl.Scope().CopyTo(outSL.Scope())
			outSL.SetSchemaUrl(sl.SchemaUrl())
			lastScope = ref.scope
		}
		lr := sl.LogRecords().At(ref.record)
		lr.CopyTo(outSL.LogRecords().AppendEmpty())
		if c.rules.Log(rl.Resource(), lr) {
			protected++
		}
	}
	return out, protected
}

// size returns the length of the OTLP JSON document of logs.
func (c *chunker) size(logs plog.Logs) (int, error) {
	doc, err := c.marshaler.MarshalLogs(logs)
	if err != nil {
		return 0, fmt.Errorf("marshal log records: %w", err)
	}
	return len(doc), nil
}
