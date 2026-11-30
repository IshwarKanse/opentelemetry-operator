// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package replay proves a candidate TelemetryPolicy before the telemetry advisor recommends it:
// it renders the policy as the operator would, runs the real filter or transform processor on
// the sampled telemetry, and checks what the processor dropped.
package replay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/ottlrun"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

// Reasons a replay rejects a policy, in the order Run checks them.
const (
	// ReasonEngineError is a policy that could not be rendered or run.
	ReasonEngineError = "EngineError"
	// ReasonProtectedDropped is a policy that drops protected records.
	ReasonProtectedDropped = "ProtectedDropped"
	// ReasonPartialTrace is a trace policy that drops some spans of a trace and keeps others, or
	// drops a span whose parent is not in the sample.
	ReasonPartialTrace = "PartialTrace"
	// ReasonOrphanedSpans is a policy that keeps spans whose parent span it drops. A trace policy
	// that does so also drops part of a trace, and is rejected with ReasonPartialTrace (see Run).
	ReasonOrphanedSpans = "OrphanedSpans"
	// ReasonNothingDropped is a policy that drops nothing from the sample.
	ReasonNothingDropped = "NothingDropped"
)

// maxMessageRunes is the most characters of Result.Message.
const maxMessageRunes = 512

// Result is what replaying a policy on a sample showed.
type Result struct {
	// RecordsIn is the number of records replayed: those of the sample, less the skipped ones.
	RecordsIn int64
	// Dropped is the number of replayed records that the processor dropped.
	Dropped int64
	// Kept is the number of replayed records that the processor kept.
	Kept int64
	// ProtectedDropped is the number of protected records that the processor dropped. A log
	// record is protected when the rules protect it (protect.Rules.Log). A span is protected
	// when its trace holds a span with an error status and the rules protect such traces
	// (TracesWithErrors), or when its resource's k8s.namespace.name is a protected namespace.
	ProtectedDropped int64
	// PartialTraces is the number of traces that a trace policy drops in part: the processor
	// dropped some of their spans and kept others, or dropped a span whose parent span ID is set
	// but not in the sample.
	PartialTraces int64
	// OrphanedSpans is the number of spans kept without the rest of their trace: spans that have a
	// parent span ID, whose parent was replayed and dropped. The trace of such a span is dropped
	// in part, so PartialTraces counts it too and the Reason is ReasonPartialTrace, never
	// ReasonOrphanedSpans. It is zero for a log policy.
	OrphanedSpans int64
	// Skipped is the number of records left out of the replay because each one alone is larger
	// than ottlrun.MaxInputBytes as an OTLP JSON document. For a trace policy, it is the number
	// of spans of the traces that are each larger alone.
	Skipped int64
	// SkippedProtected is the number of skipped records that the protection rules protect: for a
	// trace policy, the spans of skipped traces that are protected as for ProtectedDropped. The
	// replay cannot prove that a policy keeps them.
	SkippedProtected int64
	// EngineVersion is the version of the contrib processors that ran the policy.
	EngineVersion string
	// Accepted is true when the processor dropped records, no protected record, no part of a
	// trace, and no orphaned span, and ran without an error.
	Accepted bool
	// Reason is empty for an accepted policy, else one of the Reason constants.
	Reason string
	// Message says why the policy could not be rendered or run, for ReasonEngineError. It never
	// holds sample content.
	Message string
}

// Run renders a policy, replays the sample through the processor it renders to, and reports what
// the processor dropped. The sample is split into OTLP JSON documents of at most
// ottlrun.MaxInputBytes, each record with its resource and scope, and the counts of all of them
// are summed. A policy is accepted only when the processor dropped records and no protected
// record, and every document ran without an error. A log record is protected when r.Log protects
// it. Run does not change the sample.
//
// A trace policy replays the spans of the sample instead, in documents that each hold whole
// traces (see runTraces). A span is protected when its trace holds a span with an error status
// and r.TracesWithErrors is set, or when its resource's k8s.namespace.name is one of
// r.Namespaces. A trace policy is also rejected when it drops part of a trace (ReasonPartialTrace)
// or keeps a span whose parent span it drops. Such a span's trace is dropped in part, which is
// checked first, so a trace policy is never rejected with ReasonOrphanedSpans;
// Result.OrphanedSpans still counts the spans.
func Run(ctx context.Context, p v1alpha1.TelemetryPolicy, s intake.Sample, r protect.Rules) Result {
	res := Result{EngineVersion: ottlrun.EngineVersion}

	rendered, err := telemetrypolicy.Render(p)
	if err != nil {
		return engineError(res, fmt.Sprintf("render the policy: %v", err))
	}
	component, _, _ := strings.Cut(rendered.ProcessorID, "/")
	// The overlay doubles every "$" for the collector's confmap, which ottlrun emulates, so the
	// processor reads exactly what the renderer wrote.
	config, _ := telemetrypolicy.EscapeDollars(rendered.Config).(map[string]any)
	if rendered.Signal == telemetrypolicy.SignalTraces {
		return runTraces(ctx, res, component, config, s.Traces, r, ottlrun.MaxInputBytes)
	}

	var protectedIn, protectedOut int64
	var message string
	skipped, skippedProtected, err := forEachChunkCounted(s.Logs, r, ottlrun.MaxInputBytes, func(c chunk) bool {
		out := ottlrun.Run(ctx, ottlrun.Request{
			Component: component,
			Config:    config,
			Signal:    ottlrun.SignalLogs,
			Input:     c.doc,
		})
		if !out.OK {
			message = stageErrorMessage(out.Errors)
			return false
		}
		kept, protected, countErr := countOutput(out.Output, r)
		if countErr != nil {
			message = fmt.Sprintf("read the processor output: %v", countErr)
			return false
		}
		res.RecordsIn += int64(out.RecordsIn)
		res.Kept += kept
		protectedIn += int64(c.protected)
		protectedOut += protected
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
	switch {
	case res.ProtectedDropped > 0:
		res.Reason = ReasonProtectedDropped
	case res.OrphanedSpans > 0:
		res.Reason = ReasonOrphanedSpans
	case res.Dropped <= 0:
		res.Reason = ReasonNothingDropped
	default:
		res.Accepted = true
	}
	return res
}

// engineError returns res rejected with ReasonEngineError and message.
func engineError(res Result, message string) Result {
	res.Accepted = false
	res.Reason = ReasonEngineError
	res.Message = truncate(message, maxMessageRunes)
	return res
}

// stageErrorMessage describes the first error of a failed ottlrun run. An input error can quote
// the document, so only its stage is named.
func stageErrorMessage(errs []ottlrun.StageError) string {
	if len(errs) == 0 {
		return "the engine failed without an error"
	}
	first := errs[0]
	if first.Stage == ottlrun.StageInput {
		return "input stage: the engine could not read the replayed sample"
	}
	return first.Stage + " stage: " + first.Message
}

// countOutput returns the number of log records in an ottlrun output document and the number of
// them that r protects. An empty output holds no record.
func countOutput(output string, r protect.Rules) (records, protected int64, err error) {
	if output == "" {
		return 0, 0, nil
	}
	logs, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(output))
	if err != nil {
		return 0, 0, errors.New("the output is not an OTLP JSON logs document")
	}
	for i := range logs.ResourceLogs().Len() {
		rl := logs.ResourceLogs().At(i)
		for j := range rl.ScopeLogs().Len() {
			records := rl.ScopeLogs().At(j).LogRecords()
			for k := range records.Len() {
				if r.Log(rl.Resource(), records.At(k)) {
					protected++
				}
			}
		}
	}
	return int64(logs.LogRecordCount()), protected, nil
}

// truncate returns s cut to at most n characters, ending with an ellipsis when it is cut.
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := 0
	for i := range s {
		if runes == n-1 {
			return s[:i] + "…"
		}
		runes++
	}
	return s
}
