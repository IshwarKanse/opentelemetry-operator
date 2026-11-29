// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package replay

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/ottlrun"
)

func TestRun_CountsProtectedSkippedRecords(t *testing.T) {
	oversized := strings.Repeat("z", ottlrun.MaxInputBytes)
	logs := sample(
		record{namespace: "shop", severity: "INFO", body: "probe small"},
		record{namespace: "shop", severity: "INFO", body: "probe " + oversized},
		record{namespace: "shop", severity: "ERROR", body: "probe " + oversized},
		record{namespace: "shop", severity: "INFO", body: "request small"},
	)

	res := Run(context.Background(), logPolicy(v1alpha1.Matcher{LogField: "body", StartsWith: new("probe ")}), intake.Sample{Logs: logs}, defaultRules(t))

	assert.NotEqual(t, ReasonEngineError, res.Reason, res.Message)
	assert.Equal(t, int64(2), res.Skipped)
	assert.Equal(t, int64(1), res.SkippedProtected, "the ERROR record is protected")
}

func TestRun_NoProtectedSkippedRecords(t *testing.T) {
	logs := sample(
		record{namespace: "shop", severity: "INFO", body: "probe small"},
		record{namespace: "shop", severity: "INFO", body: "probe " + strings.Repeat("z", ottlrun.MaxInputBytes)},
	)

	res := Run(context.Background(), logPolicy(v1alpha1.Matcher{LogField: "body", StartsWith: new("probe ")}), intake.Sample{Logs: logs}, defaultRules(t))

	assert.Equal(t, int64(1), res.Skipped)
	assert.Equal(t, int64(0), res.SkippedProtected)
}

func TestRun_Traces_CountsProtectedSkippedSpans(t *testing.T) {
	huge := orderTrace(999, "")
	huge[1].attrs["filler"] = strings.Repeat("z", ottlrun.MaxInputBytes)
	huge[2].err = true
	traces := buildSpans(slices.Concat(probeTraces(5, 1), huge, orderTraces(5, 1001))...)
	policy := tracePolicy(
		v1alpha1.Matcher{ResourceAttribute: "service.name", Exact: new("checkout")},
		v1alpha1.Matcher{SpanAttribute: "http.route", Exact: new("/healthz")},
	)

	res := Run(context.Background(), policy, intake.Sample{Traces: traces}, defaultRules(t))

	assert.Empty(t, res.Message)
	assert.Equal(t, int64(3), res.Skipped)
	assert.Equal(t, int64(3), res.SkippedProtected, "every span of a trace with an error is protected")
}
