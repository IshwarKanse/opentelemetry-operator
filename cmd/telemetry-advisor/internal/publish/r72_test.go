// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
)

func TestEvidence_WindowOfItsSignal(t *testing.T) {
	// The store's caps shortened the log sample to 1h; the span sample covers the whole 6h.
	scale := Scale{SamplePercent: 1, LogsWindow: time.Hour, SpansWindow: 6 * time.Hour}
	adv := *advisor(testCollector)

	logs := evidence(adv, analyze.Finding{Signal: analyze.SignalLogs, Bytes: 1000}, scale)
	spans := evidence(adv, analyze.Finding{Signal: analyze.SignalTraces, Bytes: 1000}, scale)

	assert.Equal(t, "1h0m0s", logs.Window)
	assert.Equal(t, int64(1000*100*30*24), logs.EstimatedBytesPerMonth)
	assert.Equal(t, "6h0m0s", spans.Window)
	assert.Equal(t, int64(1000*100*30*4), spans.EstimatedBytesPerMonth)
}
