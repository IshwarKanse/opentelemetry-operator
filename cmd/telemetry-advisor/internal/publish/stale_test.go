// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/replay"
)

func TestSync_EstimateScalesByCoveredWindow(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	covered := 2*time.Minute + 29*time.Second

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{item(t, fingerprint(1), 1<<20, 10)}, Scale{SamplePercent: 1, LogsWindow: covered, SpansWindow: covered}))

	ev := getRec(t, c, fingerprint(1)).Spec.Evidence
	assert.Equal(t, "2m0s", ev.Window, "the covered window, rounded to the minute")
	want := int64(math.Round(float64(1<<20) * 100 * float64(30*24*time.Hour) / float64(covered)))
	assert.Equal(t, want, ev.EstimatedBytesPerMonth, "scaled by the exact covered window")
}

// staleTarget returns a publisher after a full pass of adv that published a Proposed
// recommendation of fingerprint(1), and a function that reads that recommendation.
func staleTarget(t *testing.T, adv v1alpha1.TelemetryAdvisor) (p *Publisher, rec func() v1alpha1.TelemetryRecommendation) {
	t.Helper()
	c := newTestClient(t, &adv)
	p = publisher(t, c, "")
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{item(t, fingerprint(1), 100, 10)}, Scale{SamplePercent: 1, LogsWindow: adv.Spec.Sampling.EffectiveWindow(), SpansWindow: adv.Spec.Sampling.EffectiveWindow(), Receiving: adv.Spec.Sampling.EffectiveWindow()}))
	return p, func() v1alpha1.TelemetryRecommendation { return getRec(t, c, fingerprint(1)) }
}

func TestSync_ShortPassDoesNotStale(t *testing.T) {
	adv := *advisor(testCollector)
	p, rec := staleTarget(t, adv)
	before := rec()

	// Receiving for 14m59s is under min(15m, 6h): too short to call a finding gone.
	for range 3 {
		require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, Scale{SamplePercent: 1, LogsWindow: 15*time.Minute - time.Second, SpansWindow: 15*time.Minute - time.Second, Receiving: 15*time.Minute - time.Second}))
	}

	after := rec()
	assert.Equal(t, v1alpha1.RecommendationStateProposed, after.Status.State)
	assert.NotContains(t, after.Annotations, AnnotationStalePasses)
	assert.Equal(t, before.ResourceVersion, after.ResourceVersion, "left untouched")

	// After receiving for 15m, a pass stales it.
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, Scale{SamplePercent: 1, LogsWindow: 15 * time.Minute, SpansWindow: 15 * time.Minute, Receiving: 15 * time.Minute}))
	assert.Equal(t, v1alpha1.RecommendationStateStale, rec().Status.State)
}

func TestSync_ShortPassKeepsTheStaleCount(t *testing.T) {
	adv := *advisor(testCollector)
	p, rec := staleTarget(t, adv)
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour, Receiving: 6 * time.Hour}))
	require.Equal(t, "1", rec().Annotations[AnnotationStalePasses])

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, Scale{SamplePercent: 1, LogsWindow: time.Minute, SpansWindow: time.Minute, Receiving: time.Minute}))

	got := rec()
	assert.Equal(t, v1alpha1.RecommendationStateStale, got.Status.State, "not deleted by a short pass")
	assert.Equal(t, "1", got.Annotations[AnnotationStalePasses])
}

func TestSync_ShortWindowIsNotAShortPass(t *testing.T) {
	// With a 5m window, a pass that covers the whole window is not short: min(15m, 5m) = 5m.
	adv := *advisor(testCollector)
	adv.Spec.Sampling.Window = metav1.Duration{Duration: 5 * time.Minute}
	p, rec := staleTarget(t, adv)

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, Scale{SamplePercent: 1, LogsWindow: 5 * time.Minute, SpansWindow: 5 * time.Minute, Receiving: 5 * time.Minute}))

	assert.Equal(t, v1alpha1.RecommendationStateStale, rec().Status.State)
}

func TestSync_EngineErrorDoesNotStale(t *testing.T) {
	adv := *advisor(testCollector)
	c := newTestClient(t, &adv)
	p := publisher(t, c, "")
	full := Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour, Receiving: 6 * time.Hour}
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{item(t, fingerprint(1), 100, 10), item(t, fingerprint(2), 50, 5)}, full))
	// fingerprint(1) has one stale pass already.
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{item(t, fingerprint(2), 50, 5)}, full))
	require.Equal(t, "1", getRec(t, c, fingerprint(1)).Annotations[AnnotationStalePasses])
	before := getRec(t, c, fingerprint(1))

	failed := item(t, fingerprint(1), 100, 10)
	failed.Replay = replay.Result{Reason: replay.ReasonEngineError, Message: "engine busy", EngineVersion: "0.166.0"}
	for range 2 {
		require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{failed}, full))
	}

	after := getRec(t, c, fingerprint(1))
	assert.Equal(t, before.ResourceVersion, after.ResourceVersion, "left untouched")
	assert.Equal(t, "1", after.Annotations[AnnotationStalePasses])
	assert.Equal(t, v1alpha1.RecommendationStateStale, after.Status.State)
	assert.Equal(t, int64(600), after.Spec.Replay.RecordsDropped, "not published from the failed replay")
	// The other finding, gone without an engine error, went stale and was deleted.
	assert.Len(t, recommendations(t, c), 1)
}

func TestSync_OtherRejectionsStillStale(t *testing.T) {
	adv := *advisor(testCollector)
	p, rec := staleTarget(t, adv)
	rejected := item(t, fingerprint(1), 100, 10)
	rejected.Replay = replay.Result{RecordsIn: 1000, Dropped: 600, ProtectedDropped: 1, Reason: replay.ReasonProtectedDropped}

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{rejected}, Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour, Receiving: 6 * time.Hour}))

	assert.Equal(t, v1alpha1.RecommendationStateStale, rec().Status.State)
}

func TestSync_CapPressureDoesNotHoldStaleness(t *testing.T) {
	// Under cap pressure the sample covers only the last minute, but the advisor has been
	// receiving for hours: the pass can tell that a finding is gone.
	adv := *advisor(testCollector)
	p, rec := staleTarget(t, adv)
	pressed := Scale{SamplePercent: 1, LogsWindow: time.Minute, SpansWindow: time.Minute, Receiving: 6 * time.Hour}

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, pressed))
	assert.Equal(t, v1alpha1.RecommendationStateStale, rec().Status.State)
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, pressed))
	assert.Empty(t, recommendations(t, p.Client))
}

func TestSync_UnknownReceivingHoldsStaleness(t *testing.T) {
	adv := *advisor(testCollector)
	p, rec := staleTarget(t, adv)
	before := rec()

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour}))

	assert.Equal(t, before.ResourceVersion, rec().ResourceVersion, "a zero Receiving fails closed")
}
