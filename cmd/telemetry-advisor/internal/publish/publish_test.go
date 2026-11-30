// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/candidate"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/model"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/replay"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

const (
	testNamespace = "observability"
	testAdvisor   = "advisor"
	testCollector = "gw"
)

var sixHours = Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour, Receiving: 6 * time.Hour, LogRecords: 1000, Spans: 50}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, v1alpha1.AddToScheme(s))
	return s
}

func newTestClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&v1alpha1.TelemetryRecommendation{}, &v1alpha1.TelemetryAdvisor{}, &v1alpha1.TelemetryPolicy{}).
		Build()
}

func advisor(collectors ...string) *v1alpha1.TelemetryAdvisor {
	adv := &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: testAdvisor, Namespace: testNamespace, UID: types.UID("advisor-uid")},
	}
	for _, name := range collectors {
		adv.Status.Collectors = append(adv.Status.Collectors, v1alpha1.AdvisorCollectorStatus{Name: name})
	}
	return adv
}

func testRules(t *testing.T) protect.Rules {
	t.Helper()
	r, err := protect.FromSpec(v1alpha1.AdvisorProtect{})
	require.NoError(t, err)
	return r
}

// logFinding returns a probe finding of ingress-nginx/controller with fingerprint fp.
func logFinding(fp string, bytes int64, share int) analyze.Finding {
	return analyze.Finding{
		Signal:      analyze.SignalLogs,
		Kind:        analyze.KindProbe,
		Fingerprint: fp,
		Title:       "Health probe logs in ingress-nginx/controller",
		Match: []v1alpha1.Matcher{
			{ResourceAttribute: "k8s.namespace.name", Exact: new("ingress-nginx")},
			{ResourceAttribute: "k8s.container.name", Exact: new("controller")},
			{LogField: "severity_text", Regex: new("^(INFO)$"), CaseInsensitive: true},
			{LogField: "body", Regex: new(`^GET /healthz 200 \S* kube-probe/1\.31\s*$`)},
		},
		HasSeverity:  true,
		Records:      600,
		Bytes:        bytes,
		SharePercent: share,
		Samples:      []string{"GET /healthz 200 0.009s kube-probe/1.31", "GET /healthz 200 0.002s kube-probe/1.31"},
	}
}

func accepted() replay.Result {
	return replay.Result{RecordsIn: 1000, Dropped: 600, Kept: 400, EngineVersion: "0.166.0", Accepted: true}
}

func item(t *testing.T, fp string, bytes int64, share int) Item {
	t.Helper()
	f := logFinding(fp, bytes, share)
	return Item{Finding: f, Policy: candidate.Policy(f, testCollector, testNamespace, testRules(t)), Replay: accepted()}
}

func fingerprint(i int) string {
	return fmt.Sprintf("%012x", i)
}

// publisher returns a publisher whose metrics come from metricsURL; an empty URL fails the test
// if Sync scrapes.
func publisher(t *testing.T, c client.Client, metricsURL string) *Publisher {
	t.Helper()
	p := New(c, zap.New(zap.WriteTo(&bytes.Buffer{}), zap.UseDevMode(true)))
	p.MetricsURL = func(collector, namespace string) string {
		if metricsURL == "" {
			t.Errorf("Sync scraped the metrics of %s/%s", namespace, collector)
			return "http://127.0.0.1:1/metrics"
		}
		return metricsURL
	}
	return p
}

func recommendations(t *testing.T, c client.Client) []v1alpha1.TelemetryRecommendation {
	t.Helper()
	var list v1alpha1.TelemetryRecommendationList
	require.NoError(t, c.List(context.Background(), &list, client.InNamespace(testNamespace)))
	return list.Items
}

func getRec(t *testing.T, c client.Client, fp string) v1alpha1.TelemetryRecommendation {
	t.Helper()
	var rec v1alpha1.TelemetryRecommendation
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: Name(testCollector, fp)}, &rec))
	return rec
}

// appliedPolicy returns a TelemetryPolicy created from the recommendation of fp, with an Applied
// condition of the given status.
func appliedPolicy(name, fp string, status metav1.ConditionStatus) *v1alpha1.TelemetryPolicy {
	return &v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNamespace,
			Annotations: map[string]string{v1alpha1.AdvisorAnnotationRecommendation: Name(testCollector, fp)},
		},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: testCollector}},
			Policy:     v1alpha1.PolicySpec{ID: name, Name: name, Log: &v1alpha1.LogTarget{Match: []v1alpha1.Matcher{{LogField: "body", Contains: new("x")}}, Keep: "none"}},
		},
		Status: v1alpha1.TelemetryPolicyStatus{Conditions: []metav1.Condition{{
			Type: "Applied", Status: status, Reason: "Applied", LastTransitionTime: metav1.Now(),
		}}},
	}
}

// metricsServer serves the collector's own metrics with the given filtered-logs counter for
// the processor of policy, and counts the scrapes.
func metricsServer(t *testing.T, policy string, filtered int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var scrapes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		scrapes.Add(1)
		_, _ = fmt.Fprintf(w, "# HELP otelcol_processor_filter_logs_filtered_total Number of logs dropped by the filter processor\n"+
			"# TYPE otelcol_processor_filter_logs_filtered_total counter\n"+
			"otelcol_processor_filter_logs_filtered_total{filter=%q,otel_scope_name=\"filterprocessor\"} %d\n"+
			"otelcol_processor_filter_logs_filtered_total{filter=\"filter/other\",otel_scope_name=\"filterprocessor\"} 7\n",
			"filter/policy-"+telemetrypolicy.ProcessorSuffix(policy), filtered)
	}))
	t.Cleanup(srv.Close)
	return srv, &scrapes
}

func TestSync_CreatesRankedTopTwenty(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	var items []Item
	for i := range 25 {
		// Out of order, so that Sync must rank them.
		n := (i*7)%25 + 1
		items = append(items, item(t, fingerprint(n), int64(n)*1000, n))
	}

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, items, sixHours))

	recs := recommendations(t, c)
	require.Len(t, recs, MaxRecommendations)
	slices.SortFunc(recs, func(a, b v1alpha1.TelemetryRecommendation) int {
		return int(b.Spec.Evidence.SharePercent - a.Spec.Evidence.SharePercent)
	})
	assert.Equal(t, int32(25), recs[0].Spec.Evidence.SharePercent, "the largest first")
	assert.Equal(t, int32(6), recs[MaxRecommendations-1].Spec.Evidence.SharePercent)
	for n := 1; n <= 5; n++ {
		err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: Name(testCollector, fingerprint(n))}, &v1alpha1.TelemetryRecommendation{})
		assert.True(t, apierrors.IsNotFound(err), "the %d smallest is not published", n)
	}

	rec := getRec(t, c, fingerprint(25))
	assert.Equal(t, "gw-000000000019", rec.Name)
	assert.Equal(t, map[string]string{
		v1alpha1.AdvisorLabelAdvisor:     testAdvisor,
		v1alpha1.AdvisorLabelCollector:   testCollector,
		v1alpha1.AdvisorLabelFingerprint: fingerprint(25),
	}, rec.Labels)
	require.Len(t, rec.OwnerReferences, 1)
	owner := rec.OwnerReferences[0]
	assert.Equal(t, "TelemetryAdvisor", owner.Kind)
	assert.Equal(t, v1alpha1.GroupVersion.String(), owner.APIVersion)
	assert.Equal(t, testAdvisor, owner.Name)
	assert.Equal(t, types.UID("advisor-uid"), owner.UID)
	assert.True(t, *owner.Controller)
	assert.Nil(t, owner.BlockOwnerDeletion, "blockOwnerDeletion needs the advisor's finalizers permission")
	assert.Equal(t, testCollector, rec.Spec.CollectorRef)
	assert.Equal(t, analyze.SignalLogs, rec.Spec.Signal)
	assert.Equal(t, fingerprint(25), rec.Spec.Fingerprint)
	assert.Equal(t, "Health probe logs in ingress-nginx/controller", rec.Spec.Title)
	assert.Empty(t, rec.Spec.Explanation)
	assert.Equal(t, v1alpha1.RecommendationRiskLow, rec.Spec.Risk)
	assert.Equal(t, int64(1000), rec.Spec.Evidence.RecordsSampled)
	assert.Equal(t, "6h0m0s", rec.Spec.Evidence.Window)
	assert.Equal(t, int32(1), rec.Spec.Evidence.SamplePercent)
	assert.Len(t, rec.Spec.Evidence.Samples, 2)
	assert.Equal(t, v1alpha1.RecReplay{RecordsIn: 1000, RecordsDropped: 600, RecordsKept: 400, EngineVersion: "0.166.0"}, rec.Spec.Replay)
	assert.Equal(t, "advisor-"+testCollector+"-"+fingerprint(25), rec.Spec.Policy.ID)
	assert.Contains(t, rec.Spec.Manifest, v1alpha1.AdvisorAnnotationRecommendation+": "+rec.Name)
	assert.Contains(t, rec.Spec.RenderedConfig, "filter/policy-"+telemetrypolicy.ProcessorSuffix("advisor-"+testCollector+"-"+fingerprint(25))+":")
	assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State)
}

func TestSync_HonoursIgnore(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	adv := advisor(testCollector)
	adv.Spec.Ignore = []string{fingerprint(2)}

	require.NoError(t, Sync(context.Background(), c, *adv, testCollector, []Item{item(t, fingerprint(1), 100, 10), item(t, fingerprint(2), 200, 20)}, sixHours))

	recs := recommendations(t, c)
	require.Len(t, recs, 1)
	assert.Equal(t, fingerprint(1), recs[0].Spec.Fingerprint)
}

func TestSync_ScalesEstimate(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{item(t, fingerprint(1), 1<<20, 10)}, Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour}))

	assert.Equal(t, int64(1048576*100*120), getRec(t, c, fingerprint(1)).Spec.Evidence.EstimatedBytesPerMonth)
}

func TestSync_ScaleGuardsZero(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{item(t, fingerprint(1), 1<<20, 10)}, Scale{}))

	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, int64(1048576*100*120), rec.Spec.Evidence.EstimatedBytesPerMonth, "the defaults: 1% over 6h")
	assert.Equal(t, int32(1), rec.Spec.Evidence.SamplePercent)
	assert.Equal(t, "6h0m0s", rec.Spec.Evidence.Window)
}

func TestSync_MarksAppliedFromAnnotatedPolicy(t *testing.T) {
	srv, _ := metricsServer(t, "drop-probes", 1234)
	c := newTestClient(t, advisor(testCollector), appliedPolicy("drop-probes", fingerprint(1), metav1.ConditionTrue))
	p := publisher(t, c, srv.URL)

	require.NoError(t, p.Sync(context.Background(), *advisor(testCollector), testCollector, []Item{item(t, fingerprint(1), 100, 10)}, sixHours))

	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, v1alpha1.RecommendationStateApplied, rec.Status.State)
	assert.Equal(t, "drop-probes", rec.Status.AppliedBy)
	assert.Equal(t, int64(1234), rec.Status.MeasuredDropped, "from the processor of the policy that applies it")
}

func TestSync_NotAppliedWhilePolicyNotApplied(t *testing.T) {
	c := newTestClient(t, advisor(testCollector), appliedPolicy("drop-probes", fingerprint(1), metav1.ConditionFalse))
	p := publisher(t, c, "")

	require.NoError(t, p.Sync(context.Background(), *advisor(testCollector), testCollector, []Item{item(t, fingerprint(1), 100, 10)}, sixHours))

	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State)
	assert.Empty(t, rec.Status.AppliedBy)
}

func TestSync_ReturnsToProposedWhenPolicyRemoved(t *testing.T) {
	for _, tt := range []struct {
		name  string
		found bool
	}{
		{name: "finding still found", found: true},
		// The policy dropped the records before the tap, so the finding is usually gone.
		{name: "finding gone", found: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := metricsServer(t, "drop-probes", 5)
			policy := appliedPolicy("drop-probes", fingerprint(1), metav1.ConditionTrue)
			c := newTestClient(t, advisor(testCollector), policy)
			p := publisher(t, c, srv.URL)
			items := []Item{item(t, fingerprint(1), 100, 10)}
			require.NoError(t, p.Sync(context.Background(), *advisor(testCollector), testCollector, items, sixHours))
			require.Equal(t, v1alpha1.RecommendationStateApplied, getRec(t, c, fingerprint(1)).Status.State)

			require.NoError(t, c.Delete(context.Background(), policy))
			if !tt.found {
				items = nil
			}
			require.NoError(t, p.Sync(context.Background(), *advisor(testCollector), testCollector, items, sixHours))

			rec := getRec(t, c, fingerprint(1))
			assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State)
			assert.Empty(t, rec.Status.AppliedBy)
			assert.Zero(t, rec.Status.MeasuredDropped)
			assert.NotContains(t, rec.Annotations, AnnotationStalePasses)
		})
	}
}

func TestSync_OmitsSamplesWhenDisabled(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	adv := advisor(testCollector)
	adv.Spec.Evidence.IncludeSamples = new(false)

	require.NoError(t, Sync(context.Background(), c, *adv, testCollector, []Item{item(t, fingerprint(1), 100, 10)}, sixHours))

	assert.Empty(t, getRec(t, c, fingerprint(1)).Spec.Evidence.Samples)
}

func TestSync_CutsSamples(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	it := item(t, fingerprint(1), 100, 10)
	it.Finding.Samples = []string{strings.Repeat("é", 400), "b", "c", "d"}

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{it}, sixHours))

	samples := getRec(t, c, fingerprint(1)).Spec.Evidence.Samples
	require.Len(t, samples, 3)
	assert.Equal(t, strings.Repeat("é", 300), samples[0])
}

func TestSync_WritesStateAfterCreate(t *testing.T) {
	// The fake client, like the API server, drops the status of a created object.
	c := newTestClient(t, advisor(testCollector))

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{item(t, fingerprint(1), 100, 10)}, sixHours))

	assert.Equal(t, v1alpha1.RecommendationStateProposed, getRec(t, c, fingerprint(1)).Status.State)
}

func TestSync_StaleCountingAndDeletion(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	p := publisher(t, c, "")
	adv := *advisor(testCollector)
	found := []Item{item(t, fingerprint(1), 100, 10)}

	require.NoError(t, p.Sync(context.Background(), adv, testCollector, found, sixHours))
	require.Equal(t, v1alpha1.RecommendationStateProposed, getRec(t, c, fingerprint(1)).Status.State)

	// Not found once: Stale.
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, sixHours))
	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, v1alpha1.RecommendationStateStale, rec.Status.State)
	assert.Equal(t, "1", rec.Annotations[AnnotationStalePasses])

	// Found again: Proposed, and the count starts over.
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, found, sixHours))
	rec = getRec(t, c, fingerprint(1))
	assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State)
	assert.NotContains(t, rec.Annotations, AnnotationStalePasses)

	// Not found twice in a row: deleted.
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, sixHours))
	assert.Equal(t, v1alpha1.RecommendationStateStale, getRec(t, c, fingerprint(1)).Status.State)
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, sixHours))
	assert.Empty(t, recommendations(t, c))
}

func TestSync_StaleLeavesOtherCollectorsAndAdvisors(t *testing.T) {
	c := newTestClient(t, advisor(testCollector, "other"))
	adv := *advisor(testCollector, "other")
	require.NoError(t, Sync(context.Background(), c, adv, "other", []Item{item(t, fingerprint(1), 100, 10)}, sixHours))
	foreign := &v1alpha1.TelemetryRecommendation{ObjectMeta: metav1.ObjectMeta{
		Name: "foreign", Namespace: testNamespace,
		Labels: map[string]string{v1alpha1.AdvisorLabelAdvisor: "another", v1alpha1.AdvisorLabelCollector: testCollector},
	}}
	require.NoError(t, c.Create(context.Background(), foreign))

	for range 3 {
		require.NoError(t, Sync(context.Background(), c, adv, testCollector, nil, sixHours))
	}

	assert.Len(t, recommendations(t, c), 2)
}

func TestSync_AppliedNeverGoesStale(t *testing.T) {
	srv, scrapes := metricsServer(t, "drop-probes", 42)
	c := newTestClient(t, advisor(testCollector), appliedPolicy("drop-probes", fingerprint(1), metav1.ConditionTrue))
	p := publisher(t, c, srv.URL)
	adv := *advisor(testCollector)
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{item(t, fingerprint(1), 100, 10)}, sixHours))

	for range 3 {
		require.NoError(t, p.Sync(context.Background(), adv, testCollector, nil, sixHours))
	}

	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, v1alpha1.RecommendationStateApplied, rec.Status.State)
	assert.Equal(t, int64(42), rec.Status.MeasuredDropped)
	assert.NotContains(t, rec.Annotations, AnnotationStalePasses)
	assert.Equal(t, int32(4), scrapes.Load(), "one scrape per pass")
}

func TestSync_ScrapeErrorKeepsMeasuredDropped(t *testing.T) {
	srv, _ := metricsServer(t, "drop-probes", 42)
	c := newTestClient(t, advisor(testCollector), appliedPolicy("drop-probes", fingerprint(1), metav1.ConditionTrue))
	p := publisher(t, c, srv.URL)
	adv := *advisor(testCollector)
	items := []Item{item(t, fingerprint(1), 100, 10)}
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, items, sixHours))
	require.Equal(t, int64(42), getRec(t, c, fingerprint(1)).Status.MeasuredDropped)

	srv.Close()
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, items, sixHours))

	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, v1alpha1.RecommendationStateApplied, rec.Status.State)
	assert.Equal(t, int64(42), rec.Status.MeasuredDropped)
}

func TestSync_UsesModelDescription(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	it := item(t, fingerprint(1), 100, 10)
	it.Describe = model.Response{Title: "Kubelet probes\r\nof the ingress controller " + strings.Repeat("x", 200), Explanation: "Probe lines carry no signal.", Risk: model.RiskMedium}

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{it}, sixHours))

	rec := getRec(t, c, fingerprint(1))
	assert.NotContains(t, rec.Spec.Title, "\r")
	assert.NotContains(t, rec.Spec.Title, "\n")
	assert.Equal(t, 120, len([]rune(rec.Spec.Title)))
	assert.True(t, strings.HasPrefix(rec.Spec.Title, "Kubelet probes of the ingress controller"), rec.Spec.Title)
	assert.Equal(t, "Probe lines carry no signal.", rec.Spec.Explanation)
	assert.Equal(t, v1alpha1.RecommendationRiskMedium, rec.Spec.Risk)
	assert.Equal(t, fingerprint(1), rec.Annotations[v1alpha1.AdvisorAnnotationDescribedFingerprint])
}

func TestSync_KeepsDescribedText(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	adv := *advisor(testCollector)
	described := item(t, fingerprint(1), 100, 10)
	described.Describe = model.Response{Title: "Kubelet probes", Explanation: "Probe lines.", Risk: model.RiskMedium}
	require.NoError(t, Sync(context.Background(), c, adv, testCollector, []Item{described}, sixHours))

	// The next pass has no description, as when the model is not called again.
	require.NoError(t, Sync(context.Background(), c, adv, testCollector, []Item{item(t, fingerprint(1), 200, 20)}, sixHours))

	rec := getRec(t, c, fingerprint(1))
	assert.Equal(t, "Kubelet probes", rec.Spec.Title)
	assert.Equal(t, "Probe lines.", rec.Spec.Explanation)
	assert.Equal(t, v1alpha1.RecommendationRiskMedium, rec.Spec.Risk)
	assert.Equal(t, fingerprint(1), rec.Annotations[v1alpha1.AdvisorAnnotationDescribedFingerprint])
	assert.Equal(t, int32(20), rec.Spec.Evidence.SharePercent, "the evidence is this pass's")
}

func TestSync_RuleBasedRisk(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	probe := item(t, fingerprint(1), 100, 10)
	pattern := item(t, fingerprint(2), 100, 10)
	pattern.Finding.Kind = analyze.KindPattern
	scrape := item(t, fingerprint(3), 100, 10)
	scrape.Finding.Kind = analyze.KindScrape

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{probe, pattern, scrape}, sixHours))

	assert.Equal(t, v1alpha1.RecommendationRiskLow, getRec(t, c, fingerprint(1)).Spec.Risk)
	assert.Equal(t, v1alpha1.RecommendationRiskMedium, getRec(t, c, fingerprint(2)).Spec.Risk)
	assert.Equal(t, v1alpha1.RecommendationRiskLow, getRec(t, c, fingerprint(3)).Spec.Risk)
	assert.NotContains(t, getRec(t, c, fingerprint(2)).Annotations, v1alpha1.AdvisorAnnotationDescribedFingerprint)
}

func TestSync_PublishesOnlyAcceptedReplays(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	rejected := item(t, fingerprint(1), 100, 10)
	rejected.Replay = replay.Result{RecordsIn: 1000, Dropped: 600, ProtectedDropped: 1, Reason: replay.ReasonProtectedDropped}
	skippedProtected := item(t, fingerprint(2), 100, 10)
	skippedProtected.Replay.Skipped = 2
	skippedProtected.Replay.SkippedProtected = 1
	skippedUnprotected := item(t, fingerprint(3), 100, 10)
	skippedUnprotected.Replay.Skipped = 2

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{rejected, skippedProtected, skippedUnprotected}, sixHours))

	recs := recommendations(t, c)
	require.Len(t, recs, 1)
	assert.Equal(t, fingerprint(3), recs[0].Spec.Fingerprint)
}

func TestSync_SkipsItemWithoutManifest(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	it := item(t, fingerprint(1), 100, 10)
	for range 40 {
		it.Policy.Spec.Policy.Log.Match = append(it.Policy.Spec.Policy.Log.Match, v1alpha1.Matcher{LogField: "body", Contains: new("x")})
	}

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{it, item(t, fingerprint(2), 50, 5)}, sixHours))

	recs := recommendations(t, c)
	require.Len(t, recs, 1)
	assert.Equal(t, fingerprint(2), recs[0].Spec.Fingerprint)
}

func TestSync_RenderedConfigDoublesDollars(t *testing.T) {
	c := newTestClient(t, advisor(testCollector))
	it := item(t, fingerprint(1), 100, 10)
	match := it.Policy.Spec.Policy.Log.Match
	match[3].Regex = new(`^GET /healthz$`)

	require.NoError(t, Sync(context.Background(), c, *advisor(testCollector), testCollector, []Item{it}, sixHours))

	rec := getRec(t, c, fingerprint(1))
	r, err := telemetrypolicy.Render(it.Policy)
	require.NoError(t, err)
	want, err := yaml.Marshal(map[string]any{r.ProcessorID: telemetrypolicy.EscapeDollars(r.Config)})
	require.NoError(t, err)
	assert.Equal(t, string(want), rec.Spec.RenderedConfig)
	assert.Contains(t, rec.Spec.RenderedConfig, "/healthz$$")
	assert.Equal(t, `^GET /healthz$`, *rec.Spec.Policy.Log.Match[3].Regex, "the policy keeps one dollar")
}

func TestSync_UpdatesCollectorStatus(t *testing.T) {
	adv := advisor(testCollector, "other")
	adv.Status.Collectors[1].Findings = 3
	adv.Status.Collectors[1].Conflict = "another"
	c := newTestClient(t, adv)
	p := publisher(t, c, "")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	p.Now = func() time.Time { return now }

	require.NoError(t, p.Sync(context.Background(), *adv, testCollector, []Item{item(t, fingerprint(1), 100, 10), item(t, fingerprint(2), 50, 5)}, sixHours))

	var got v1alpha1.TelemetryAdvisor
	require.NoError(t, c.Get(context.Background(), client.ObjectKeyFromObject(adv), &got))
	require.Len(t, got.Status.Collectors, 2)
	gw := got.Status.Collectors[0]
	assert.True(t, gw.LastAnalysis.Equal(&metav1.Time{Time: now}), gw.LastAnalysis)
	gw.LastAnalysis = metav1.Time{}
	assert.Equal(t, v1alpha1.AdvisorCollectorStatus{Name: testCollector, Findings: 2, RecordsSampled: 1050}, gw)
	assert.Equal(t, v1alpha1.AdvisorCollectorStatus{Name: "other", Findings: 3, Conflict: "another"}, got.Status.Collectors[1])
}

func TestSync_NeverAddsCollectorStatus(t *testing.T) {
	adv := advisor("other")
	c := newTestClient(t, adv)

	require.NoError(t, Sync(context.Background(), c, *adv, testCollector, []Item{item(t, fingerprint(1), 100, 10)}, sixHours))

	var got v1alpha1.TelemetryAdvisor
	require.NoError(t, c.Get(context.Background(), client.ObjectKeyFromObject(adv), &got))
	assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{{Name: "other"}}, got.Status.Collectors)
}

func TestSync_ExampleRecommendation(t *testing.T) {
	srv, _ := metricsServer(t, "advisor-"+fingerprint(1), 321)
	c := newTestClient(t, advisor(testCollector), appliedPolicy("advisor-"+fingerprint(1), fingerprint(1), metav1.ConditionTrue))
	p := publisher(t, c, srv.URL)
	it := item(t, fingerprint(1), 1<<20, 61)
	it.Describe = model.Response{Title: "Kubelet health probes of ingress-nginx", Explanation: "The kubelet's /healthz probe lines repeat every few seconds and carry no signal.", Risk: model.RiskLow}

	require.NoError(t, p.Sync(context.Background(), *advisor(testCollector), testCollector, []Item{it}, sixHours))

	rec := getRec(t, c, fingerprint(1))
	rec.ManagedFields = nil
	out, err := yaml.Marshal(rec)
	require.NoError(t, err)
	t.Logf("example TelemetryRecommendation:\n%s", out)
	assert.Equal(t, v1alpha1.RecommendationStateApplied, rec.Status.State)
}

func TestName(t *testing.T) {
	assert.Equal(t, "gw-0123456789ab", Name("gw", "0123456789ab"))
	long := Name(strings.Repeat("a", 300), "0123456789ab")
	assert.LessOrEqual(t, len(long), 253)
	assert.True(t, strings.HasSuffix(long, "-0123456789ab"))
	assert.Equal(t, "gw-x-0123456789ab", Name("GW_x", "0123456789ab"))
	assert.Equal(t, "0123456789ab", Name("--", "0123456789ab"))
}

func TestSelect(t *testing.T) {
	adv := advisor(testCollector)
	adv.Spec.Ignore = []string{fingerprint(3)}
	dup := item(t, fingerprint(1), 10, 1)
	items := []Item{dup, item(t, fingerprint(1), 500, 50), item(t, fingerprint(2), 300, 30), item(t, fingerprint(3), 900, 90)}

	got := Select(*adv, items)

	require.Len(t, got, 2)
	assert.Equal(t, fingerprint(1), got[0].Finding.Fingerprint)
	assert.Equal(t, int64(500), got[0].Finding.Bytes, "the larger of two items of one fingerprint")
	assert.Equal(t, fingerprint(2), got[1].Finding.Fingerprint)
}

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
