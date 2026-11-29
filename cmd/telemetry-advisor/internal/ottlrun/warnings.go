// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// maxWarnings caps the number of distinct processor log lines surfaced as warnings.
const maxWarnings = 20

// maxWarningBytes caps the total text kept for warnings.
const maxWarningBytes = 64 << 10

// maxWarningLineBytes caps one warning, so a single enormous value cannot use
// up the whole warning budget.
const maxWarningLineBytes = 4 << 10

// maxStatementChars is how much of the failing statement or condition each
// warning keeps, so a caller can tell which one failed.
const maxStatementChars = 200

// warnBudget collects the processor's warn-level log lines under a fixed
// budget. The processor reuses its transform context, so entries are rendered
// to text inside Write and the zapcore fields are never kept.
type warnBudget struct {
	mu      sync.Mutex
	lines   []string
	seen    map[string]struct{}
	bytes   int
	omitted int
}

// add records one rendered warning, or counts it as omitted once the budget is
// used up. Rendering stops at that point: nothing is built or buffered.
func (b *warnBudget) add(render func() string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.lines) >= maxWarnings || b.bytes >= maxWarningBytes {
		b.omitted++
		return
	}
	line := render()
	if line == "" {
		return
	}
	if _, dup := b.seen[line]; dup {
		return
	}
	if b.seen == nil {
		b.seen = make(map[string]struct{}, maxWarnings)
	}
	b.seen[line] = struct{}{}
	b.lines = append(b.lines, line)
	b.bytes += len(line)
}

// warnings returns the warnings kept, followed by a count of the ones dropped.
func (b *warnBudget) warnings() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.lines)+1)
	out = append(out, b.lines...)
	if b.omitted > 0 {
		out = append(out, fmt.Sprintf("%d more warnings omitted", b.omitted))
	}
	return out
}

// boundedWarnCore is a zapcore.Core that renders warn-level entries into a
// warnBudget. Debug must stay disabled: the OTTL sequences check it on every
// record and log the whole transform context when it is on.
type boundedWarnCore struct {
	budget *warnBudget
	fields []zapcore.Field
}

func newCaptureLogger() (*zap.Logger, *warnBudget) {
	budget := &warnBudget{}
	return zap.New(&boundedWarnCore{budget: budget}), budget
}

func (*boundedWarnCore) Enabled(level zapcore.Level) bool {
	return level >= zapcore.WarnLevel
}

func (c *boundedWarnCore) With(fields []zapcore.Field) zapcore.Core {
	merged := make([]zapcore.Field, 0, len(c.fields)+len(fields))
	merged = append(merged, c.fields...)
	merged = append(merged, fields...)
	return &boundedWarnCore{budget: c.budget, fields: merged}
}

func (c *boundedWarnCore) Check(entry zapcore.Entry, checked *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if !c.Enabled(entry.Level) {
		return checked
	}
	return checked.AddCore(entry, c)
}

func (c *boundedWarnCore) Write(entry zapcore.Entry, fields []zapcore.Field) error {
	c.budget.add(func() string { return renderWarning(entry, c.fields, fields) })
	return nil
}

func (*boundedWarnCore) Sync() error { return nil }

// renderWarning turns one log entry into "<msg>: <error>; statement: <text>",
// keeping only the fields that say which statement failed and why.
func renderWarning(entry zapcore.Entry, attached, fields []zapcore.Field) string {
	msg := entry.Message
	if msg == "" {
		return ""
	}
	var errText, stmtKey, stmtText string
	for _, field := range slices.Concat(attached, fields) {
		switch field.Key {
		case "error":
			if err, ok := field.Interface.(error); ok && err != nil {
				errText = err.Error()
			}
		case "statement", "condition":
			stmtKey, stmtText = field.Key, field.String
		}
	}

	var b strings.Builder
	b.WriteString(msg)
	if errText != "" {
		b.WriteString(": ")
		b.WriteString(errText)
	}
	if stmtText != "" {
		b.WriteString("; ")
		b.WriteString(stmtKey)
		b.WriteString(": ")
		b.WriteString(truncate(stmtText, maxStatementChars))
	}
	return truncate(b.String(), maxWarningLineBytes)
}

// truncate cuts s to at most limit bytes, marking that it was cut.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}
