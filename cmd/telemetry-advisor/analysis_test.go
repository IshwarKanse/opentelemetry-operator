// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap/zapcore"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/candidate"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/model"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/publish"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/replay"
)

// The tests in this file do not run in parallel: ottlrun runs one replay at a time.

const (
	testNamespace = "observability"
	testAdvisor   = "advisor"
	testCollector = "gw"
	testSecret    = "advisor-model"
	// testKey is a made-up model key that the tests look for in every log line and object.
	testKey = "test-model-key-7f3a9c1e-not-a-real-key"
)

// globalLogs captures what the packages that log through controller-runtime's logger write,
// such as analyze, at every verbosity.
var globalLogs syncBuffer

func TestMain(m *testing.M) {
	ctrllog.SetLogger(zap.New(zap.WriteTo(&globalLogs), zap.Level(zapcore.Level(-10))))
	os.Exit(m.Run())
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s, err := newScheme()
	require.NoError(t, err)
	return s
}

func testAdvisorObject(m *v1alpha1.AdvisorModel) *v1alpha1.TelemetryAdvisor {
	return &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: testAdvisor, Namespace: testNamespace, UID: types.UID("advisor-uid")},
		Spec:       v1alpha1.TelemetryAdvisorSpec{Model: m},
		Status:     v1alpha1.TelemetryAdvisorStatus{Collectors: []v1alpha1.AdvisorCollectorStatus{{Name: testCollector}}},
	}
}

func modelSecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testSecret, Namespace: testNamespace},
		Data:       map[string][]byte{modelKeySecretKey: []byte(testKey)},
	}
}

func newFakeClient(t *testing.T, funcs *interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	b := fake.NewClientBuilder().
		WithScheme(testScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&v1alpha1.TelemetryRecommendation{}, &v1alpha1.TelemetryAdvisor{}, &v1alpha1.TelemetryPolicy{})
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	return b.Build()
}

func readProbeLogs(t *testing.T) plog.Logs {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("internal", "testdata", "logs-probe.json"))
	require.NoError(t, err)
	logs, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(data)
	require.NoError(t, err)
	return logs
}

func probeStore(t *testing.T) *intake.Store {
	t.Helper()
	store := intake.NewStore(time.Hour)
	store.AddLogs(testCollector, readProbeLogs(t))
	return store
}

func newTestAnalyzer(t *testing.T, c client.Client, store *intake.Store) (*analyzer, *syncBuffer) {
	t.Helper()
	var logs syncBuffer
	a := newAnalyzer(c, store, options{namespace: testNamespace, advisor: testAdvisor}, zap.New(zap.WriteTo(&logs), zap.Level(zapcore.Level(-10))))
	a.publisher.MetricsURL = func(collector, namespace string) string {
		t.Errorf("the pass scraped the metrics of %s/%s", namespace, collector)
		return "http://127.0.0.1:1/metrics"
	}
	return a, &logs
}

func recommendations(t *testing.T, c client.Client) []v1alpha1.TelemetryRecommendation {
	t.Helper()
	var list v1alpha1.TelemetryRecommendationList
	require.NoError(t, c.List(context.Background(), &list, client.InNamespace(testNamespace)))
	return list.Items
}

func probeRecommendation(t *testing.T, c client.Client) v1alpha1.TelemetryRecommendation {
	t.Helper()
	for _, rec := range recommendations(t, c) {
		if strings.Contains(rec.Spec.Manifest, "healthz") {
			return rec
		}
	}
	require.FailNow(t, "no recommendation for the probe finding")
	return v1alpha1.TelemetryRecommendation{}
}

// modelServer is an Anthropic Messages API test server. reply returns the status and the model's
// text for a finding.
type modelServer struct {
	*httptest.Server
	calls    atomic.Int32
	mu       sync.Mutex
	requests []map[string]any
}

func newModelServer(t *testing.T, reply func(f map[string]any) (int, string)) *modelServer {
	t.Helper()
	s := &modelServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		if r.Header.Get("x-api-key") != testKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
			return
		}
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) || !assert.Len(t, req.Messages, 1) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, payload, _ := strings.Cut(req.Messages[0].Content, "\n")
		var finding map[string]any
		assert.NoError(t, json.Unmarshal([]byte(payload), &finding))
		s.mu.Lock()
		s.requests = append(s.requests, finding)
		s.mu.Unlock()

		status, text := reply(finding)
		w.WriteHeader(status)
		if status != http.StatusOK {
			_, _ = w.Write([]byte(text))
			return
		}
		body, err := json.Marshal(map[string]any{
			"stop_reason": "end_turn",
			"content":     []map[string]any{{"type": "text", "text": text}},
		})
		assert.NoError(t, err)
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

// modelTitle is the title the test model gives every finding.
const modelTitle = "Kubelet health probes"

func describedAs(risk, regex string) func(map[string]any) (int, string) {
	return func(map[string]any) (int, string) {
		out, _ := json.Marshal(map[string]string{"title": modelTitle, "explanation": "Repeated lines that carry no signal.", "risk": risk, "regex": regex})
		return http.StatusOK, string(out)
	}
}

func (s *modelServer) spec() *v1alpha1.AdvisorModel {
	return &v1alpha1.AdvisorModel{Protocol: model.ProtocolAnthropic, Endpoint: s.URL, Name: model.DefaultModelName, CredentialsSecret: testSecret}
}

func TestPass_PublishesRuleBasedRecommendations(t *testing.T) {
	c := newFakeClient(t, nil, testAdvisorObject(nil))
	a, logs := newTestAnalyzer(t, c, probeStore(t))

	a.pass(context.Background())

	rec := probeRecommendation(t, c)
	assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State)
	assert.Equal(t, "Health probe logs in ingress-nginx/controller", rec.Spec.Title)
	assert.Equal(t, v1alpha1.RecommendationRiskLow, rec.Spec.Risk)
	assert.NotContains(t, rec.Annotations, v1alpha1.AdvisorAnnotationDescribedFingerprint)
	assert.Equal(t, int64(600), rec.Spec.Replay.RecordsDropped)
	assert.Equal(t, int64(1000), rec.Spec.Evidence.RecordsSampled)
	assert.Equal(t, "1m0s", rec.Spec.Evidence.Window, "a sample received just now covers the minimum (R58)")
	assert.Equal(t, testCollector+"-"+rec.Spec.Fingerprint, rec.Name)

	var adv v1alpha1.TelemetryAdvisor
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testAdvisor}, &adv))
	require.Len(t, adv.Status.Collectors, 1)
	assert.Equal(t, int32(len(recommendations(t, c))), adv.Status.Collectors[0].Findings)
	assert.Equal(t, int64(1000), adv.Status.Collectors[0].RecordsSampled)
	assert.False(t, adv.Status.Collectors[0].LastAnalysis.IsZero())
	assert.Contains(t, logs.String(), `"skipped":0`, "the pass logs the skipped records")
}

func TestPass_HonoursSignals(t *testing.T) {
	adv := testAdvisorObject(nil)
	adv.Spec.Signals = []string{"traces"}
	c := newFakeClient(t, nil, adv)
	a, _ := newTestAnalyzer(t, c, probeStore(t))

	a.pass(context.Background())

	assert.Empty(t, recommendations(t, c))
}

func TestPass_DescribeCachePreventsSecondCall(t *testing.T) {
	srv := newModelServer(t, describedAs("Medium", ""))
	c := newFakeClient(t, nil, testAdvisorObject(srv.spec()), modelSecret())
	a, _ := newTestAnalyzer(t, c, probeStore(t))

	a.pass(context.Background())
	published := len(recommendations(t, c))
	require.Positive(t, published)
	require.Equal(t, int32(published), srv.calls.Load(), "one call per published finding")

	a.pass(context.Background())
	a.pass(context.Background())

	assert.Equal(t, int32(published), srv.calls.Load(), "no second call for a described fingerprint")
	rec := probeRecommendation(t, c)
	assert.Equal(t, modelTitle, rec.Spec.Title)
	assert.Equal(t, v1alpha1.RecommendationRiskMedium, rec.Spec.Risk, "the model's risk")
	assert.Equal(t, rec.Spec.Fingerprint, rec.Annotations[v1alpha1.AdvisorAnnotationDescribedFingerprint])
}

func TestPass_ModelGetsSamplesOnlyWhenIncluded(t *testing.T) {
	for _, include := range []bool{true, false} {
		t.Run(fmt.Sprint(include), func(t *testing.T) {
			srv := newModelServer(t, describedAs("Low", ""))
			adv := testAdvisorObject(srv.spec())
			adv.Spec.Evidence.IncludeSamples = new(include)
			c := newFakeClient(t, nil, adv, modelSecret())
			a, _ := newTestAnalyzer(t, c, probeStore(t))

			a.pass(context.Background())

			srv.mu.Lock()
			defer srv.mu.Unlock()
			require.NotEmpty(t, srv.requests)
			var probe map[string]any
			for _, r := range srv.requests {
				if strings.Contains(fmt.Sprint(r["template"]), "healthz") {
					probe = r
				}
			}
			require.NotNil(t, probe)
			assert.Equal(t, "ingress-nginx", probe["namespace"])
			assert.Equal(t, "controller", probe["container"])
			assert.Equal(t, "probe", probe["kind"])
			if include {
				assert.NotEmpty(t, probe["samples"])
			} else {
				assert.Empty(t, probe["samples"])
			}
		})
	}
}

func TestPass_ModelErrorFallsBackToRuleBasedText(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	good := describedAs("Low", "")
	srv := newModelServer(t, func(f map[string]any) (int, string) {
		if failing.Load() {
			return http.StatusInternalServerError, `{"type":"error","error":{"type":"api_error","message":"overloaded"}}`
		}
		return good(f)
	})
	c := newFakeClient(t, nil, testAdvisorObject(srv.spec()), modelSecret())
	a, logs := newTestAnalyzer(t, c, probeStore(t))

	a.pass(context.Background())

	rec := probeRecommendation(t, c)
	assert.Equal(t, "Health probe logs in ingress-nginx/controller", rec.Spec.Title)
	assert.Equal(t, v1alpha1.RecommendationRiskLow, rec.Spec.Risk)
	assert.NotContains(t, rec.Annotations, v1alpha1.AdvisorAnnotationDescribedFingerprint)
	assert.Contains(t, logs.String(), "model endpoint returned status 500")

	// A pass after the backoff asks again (R62).
	failing.Store(false)
	calls := srv.calls.Load()
	for range describeBackoffPasses {
		a.pass(context.Background())
	}
	assert.Equal(t, calls, srv.calls.Load(), "no call during the backoff")
	a.pass(context.Background())
	assert.Equal(t, modelTitle, probeRecommendation(t, c).Spec.Title)
}

func TestPass_TighterRegexAdopted(t *testing.T) {
	template := `^GET /healthz 200 \S* kube-probe/1\.31\s*$`
	tighter := `^GET /healthz 200 \d\.\d{3}s kube-probe/1\.31$`
	srv := newModelServer(t, func(f map[string]any) (int, string) {
		regex := ""
		if strings.Contains(fmt.Sprint(f["template"]), "healthz") {
			regex = tighter
		}
		return describedAs("Low", regex)(f)
	})
	c := newFakeClient(t, nil, testAdvisorObject(srv.spec()), modelSecret())
	a, _ := newTestAnalyzer(t, c, probeStore(t))

	a.pass(context.Background())

	// The model's regex narrows the template's; it does not replace it.
	rec := probeRecommendation(t, c)
	assertBodyRegexes(t, rec, template, tighter)
	assert.Equal(t, int64(600), rec.Spec.Replay.RecordsDropped)
	assert.Contains(t, rec.Spec.Manifest, `\d\.\d{3}s`)

	// The next pass does not call the model again, and keeps the tighter regex.
	calls := srv.calls.Load()
	a.pass(context.Background())
	assert.Equal(t, calls, srv.calls.Load())
	assertBodyRegexes(t, probeRecommendation(t, c), template, tighter)
}

// assertBodyRegexes asserts the regexes of the body regex matchers of a recommendation's policy
// that are not negated, in order.
func assertBodyRegexes(t *testing.T, rec v1alpha1.TelemetryRecommendation, want ...string) {
	t.Helper()
	require.NotNil(t, rec.Spec.Policy.Log)
	var regexes []string
	for _, m := range rec.Spec.Policy.Log.Match {
		if m.LogField == "body" && m.Regex != nil && !m.Negate {
			regexes = append(regexes, *m.Regex)
		}
	}
	assert.Equal(t, want, regexes)
}

// probeFinding returns the probe finding of the probe sample under rules.
func probeFinding(t *testing.T, sample intake.Sample, rules protect.Rules) analyze.Finding {
	t.Helper()
	for _, f := range analyze.Logs(sample.Logs, rules) {
		if f.Kind == analyze.KindProbe {
			return f
		}
	}
	require.FailNow(t, "no probe finding")
	return analyze.Finding{}
}

// unseenProbeLines returns a log record of the probe sample's workload that the sample does not
// hold: a failing probe, outside the probe finding's template.
func unseenProbeLines() intake.Sample {
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("k8s.namespace.name", "ingress-nginx")
	rl.Resource().Attributes().PutStr("k8s.container.name", "controller")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetSeverityText("INFO")
	lr.SetSeverityNumber(plog.SeverityNumberInfo)
	lr.Body().SetStr("GET /healthz 500 0.004s kube-probe/1.31")
	return intake.Sample{Logs: logs}
}

func TestTighten(t *testing.T) {
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{})
	require.NoError(t, err)
	sample := intake.Sample{Logs: readProbeLogs(t)}
	probe := probeFinding(t, sample, rules)
	original := *probe.Match[len(probe.Match)-1].Regex

	for _, tt := range []struct {
		name, regex string
		adopted     bool
		dropped     int64
	}{
		{name: "narrower, same drops", regex: `^GET /healthz 200 \d\.\d{3}s kube-probe/1\.31$`, adopted: true, dropped: 600},
		{name: "narrower, fewer drops", regex: `^GET /healthz 200 0\.00[0-4]s`, adopted: true},
		// A broader regex selects nothing outside the template: the template still applies.
		{name: "broader, a prefix of the template", regex: `^GET /healthz`, adopted: true, dropped: 600},
		{name: "broader, to the end of the line", regex: `^GET /healthz .*$`, adopted: true, dropped: 600},
		{name: "broader, any request", regex: `^GET `, adopted: true, dropped: 600},
		{name: "the template itself", regex: original, dropped: 600},
		{name: "drops nothing", regex: `^nothing matches this$`, dropped: 600},
		{name: "not RE2", regex: `^(?=GET)`, dropped: 600},
		{name: "too long", regex: "^GET /healthz" + strings.Repeat("x?", 500), dropped: 600},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, _ := newTestAnalyzer(t, newFakeClient(t, nil), intake.NewStore(time.Hour))
			policy := candidate.Policy(probe, testCollector, testNamespace, rules)
			it := publish.Item{Finding: probe, Policy: policy, Replay: replay.Run(context.Background(), policy, sample, rules)}
			require.True(t, it.Replay.Accepted)
			it.Describe = model.Response{Title: "t", Risk: model.RiskLow, Regex: tt.regex}

			a.tighten(context.Background(), &it, sample, rules)

			// Whatever the model's regex, the policy keeps a failing probe that the sample does not
			// hold, and that its template does not match.
			unseen := replay.Run(context.Background(), it.Policy, unseenProbeLines(), rules)
			assert.Equal(t, int64(1), unseen.RecordsIn)
			assert.Zero(t, unseen.Dropped, "the policy drops a line outside its template")

			match := it.Policy.Spec.Policy.Log.Match
			assert.Equal(t, original, *match[len(probe.Match)-1].Regex, "the template's regex stays")
			if tt.adopted {
				require.Len(t, match, len(policy.Spec.Policy.Log.Match)+1)
				assert.Equal(t, v1alpha1.Matcher{LogField: "body", Regex: new(tt.regex)}, match[len(probe.Match)], "the model's regex follows the template's")
				assert.Equal(t, policy.Spec.Policy.Log.Match[len(probe.Match):], match[len(probe.Match)+1:], "the exclusions follow")
			} else {
				assert.Equal(t, policy, it.Policy, "the policy is unchanged")
			}
			assert.True(t, it.Replay.Accepted)
			if tt.dropped != 0 {
				assert.Equal(t, tt.dropped, it.Replay.Dropped)
			} else {
				assert.Positive(t, it.Replay.Dropped)
				assert.Less(t, it.Replay.Dropped, int64(600))
			}
			assert.Equal(t, original, *probe.Match[len(probe.Match)-1].Regex, "the finding is unchanged")
		})
	}
}

func TestTighten_NoRoomForAnotherMatcher(t *testing.T) {
	// 13 log types and a namespace make the probe's policy 32 matchers long, the most the CRD
	// allows: there is no room for the model's regex.
	spec := v1alpha1.AdvisorProtect{Namespaces: []string{"payments"}}
	for i := range 13 {
		spec.LogTypes = append(spec.LogTypes, fmt.Sprintf("type-%d", i))
	}
	rules, err := protect.FromSpec(spec)
	require.NoError(t, err)
	sample := intake.Sample{Logs: readProbeLogs(t)}
	probe := probeFinding(t, sample, rules)
	policy := candidate.Policy(probe, testCollector, testNamespace, rules)
	require.Len(t, policy.Spec.Policy.Log.Match, 32)
	it := publish.Item{Finding: probe, Policy: policy, Replay: replay.Run(context.Background(), policy, sample, rules)}
	require.True(t, it.Replay.Accepted)
	it.Describe = model.Response{Title: "t", Risk: model.RiskLow, Regex: `^GET /healthz 200 \d\.\d{3}s kube-probe/1\.31$`}

	a, _ := newTestAnalyzer(t, newFakeClient(t, nil), intake.NewStore(time.Hour))
	a.tighten(context.Background(), &it, sample, rules)

	assert.Equal(t, policy, it.Policy, "the policy is unchanged")
	_, err = candidate.Manifest(it.Policy, "rec")
	assert.NoError(t, err)
}

func TestCarriedRegex(t *testing.T) {
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{})
	require.NoError(t, err)
	probe := probeFinding(t, intake.Sample{Logs: readProbeLogs(t)}, rules)
	template := *probe.Match[len(probe.Match)-1].Regex
	tighter := `^GET /healthz 200 \d\.\d{3}s kube-probe/1\.31$`
	policy := candidate.Policy(probe, testCollector, testNamespace, rules)
	rec := func(match []v1alpha1.Matcher) v1alpha1.TelemetryRecommendation {
		return v1alpha1.TelemetryRecommendation{Spec: v1alpha1.TelemetryRecommendationSpec{Policy: v1alpha1.PolicySpec{Log: &v1alpha1.LogTarget{Match: match}}}}
	}

	narrowed, ok := withBodyRegex(policy, len(probe.Match), tighter)
	require.True(t, ok)
	assert.Equal(t, tighter, carriedRegex(rec(narrowed.Spec.Policy.Log.Match), probe), "the model's regex after the template's")
	assert.Empty(t, carriedRegex(rec(policy.Spec.Policy.Log.Match), probe), "the template's regex alone")

	// A policy whose model regex replaced the template's carries nothing: the template applies.
	replaced := slices.Clone(policy.Spec.Policy.Log.Match)
	replaced[len(probe.Match)-1] = v1alpha1.Matcher{LogField: "body", Regex: new(tighter)}
	assert.Empty(t, carriedRegex(rec(replaced), probe))
	assert.NotEqual(t, template, tighter)
}

func TestPass_KeyNeverLeaks(t *testing.T) {
	// The model first rejects the key and echoes it, then describes the findings.
	var echo atomic.Bool
	echo.Store(true)
	good := describedAs("Low", "")
	srv := newModelServer(t, func(f map[string]any) (int, string) {
		if echo.Load() {
			return http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error","message":"invalid key ` + testKey + `"}}`
		}
		return good(f)
	})
	c := newFakeClient(t, nil, testAdvisorObject(srv.spec()), modelSecret())
	a, logs := newTestAnalyzer(t, c, probeStore(t))

	a.pass(context.Background())
	echo.Store(false)
	a.pass(context.Background())

	require.Positive(t, srv.calls.Load())
	require.Contains(t, logs.String(), "authentication_error", "the failed call was logged")
	assert.NotContains(t, logs.String(), testKey)
	assert.NotContains(t, globalLogs.String(), testKey)
	assert.NotContains(t, logs.String(), srv.URL, "the model endpoint stays out of the logs")

	var objects []any
	for _, rec := range recommendations(t, c) {
		objects = append(objects, rec)
	}
	var adv v1alpha1.TelemetryAdvisor
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testAdvisor}, &adv))
	objects = append(objects, adv)
	require.Greater(t, len(objects), 1)
	for _, obj := range objects {
		out, err := json.Marshal(obj)
		require.NoError(t, err)
		assert.NotContains(t, string(out), testKey)
	}
}

func TestPass_NoModelWhenSecretUnreadable(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
	}{
		{name: "forbidden", err: apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, testSecret, errors.New("not labeled"))},
		{name: "not found", err: apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, testSecret)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := newModelServer(t, describedAs("Low", ""))
			funcs := &interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*corev1.Secret); ok {
					return tt.err
				}
				return c.Get(ctx, key, obj, opts...)
			}}
			c := newFakeClient(t, funcs, testAdvisorObject(srv.spec()), modelSecret())
			var logs syncBuffer
			a := newAnalyzer(c, probeStore(t), options{namespace: testNamespace, advisor: testAdvisor}, zap.New(zap.WriteTo(&logs)))

			a.pass(context.Background())
			a.pass(context.Background())

			assert.Zero(t, srv.calls.Load())
			assert.Equal(t, "Health probe logs in ingress-nginx/controller", probeRecommendation(t, c).Spec.Title)
			assert.Equal(t, 1, strings.Count(logs.String(), "no model this pass"), "logged once at info")
		})
	}
}

func TestPass_ModelKeyFile(t *testing.T) {
	srv := newModelServer(t, describedAs("Low", ""))
	keyFile := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(keyFile, []byte(testKey+"\n"), 0o600))
	// No Secret: the key file is enough.
	c := newFakeClient(t, nil, testAdvisorObject(srv.spec()))
	a := newAnalyzer(c, probeStore(t), options{namespace: testNamespace, advisor: testAdvisor, modelKeyFile: keyFile}, zap.New(zap.WriteTo(&syncBuffer{})))

	a.pass(context.Background())

	assert.Positive(t, srv.calls.Load())
	assert.Equal(t, modelTitle, probeRecommendation(t, c).Spec.Title)
}

func TestPass_CollectorFailureDoesNotStopThePass(t *testing.T) {
	store := intake.NewStore(time.Hour)
	store.AddLogs("a", readProbeLogs(t))
	store.AddLogs("b", readProbeLogs(t))
	c := newFakeClient(t, nil, testAdvisorObject(nil))
	a, logs := newTestAnalyzer(t, c, store)
	a.publisher = nil // Sync panics

	a.pass(context.Background())

	assert.Contains(t, logs.String(), `"collector":"a"`)
	assert.Contains(t, logs.String(), `"collector":"b"`)
	assert.Equal(t, 2, strings.Count(logs.String(), "the analysis of a collector failed"))
}

func TestPass_Traces(t *testing.T) {
	store := intake.NewStore(time.Hour)
	store.AddTraces(testCollector, probeAndOrderTraces(300, 20))
	c := newFakeClient(t, nil, testAdvisorObject(nil))
	a, _ := newTestAnalyzer(t, c, store)

	a.pass(context.Background())

	recs := recommendations(t, c)
	require.Len(t, recs, 1)
	rec := recs[0]
	assert.Equal(t, analyze.SignalTraces, rec.Spec.Signal)
	assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State)
	assert.Equal(t, int64(300), rec.Spec.Replay.RecordsDropped)
	require.NotNil(t, rec.Spec.Policy.Trace)
	assert.Nil(t, rec.Spec.Policy.Log)
	assert.Equal(t, int64(300+20*2), rec.Spec.Evidence.RecordsSampled)
}

// probeAndOrderTraces returns probes single-span kubelet probe traces of checkout on /healthz and
// orders two-span order traces.
func probeAndOrderTraces(probes, orders int) ptrace.Traces {
	traces := ptrace.NewTraces()
	rs := traces.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	spans := rs.ScopeSpans().AppendEmpty().Spans()
	id := func(n uint64) (pcommon.TraceID, pcommon.SpanID) {
		var trace [16]byte
		var span [8]byte
		binary.BigEndian.PutUint64(trace[8:], n)
		binary.BigEndian.PutUint64(span[:], n)
		return trace, span
	}
	for i := range uint64(probes) {
		trace, span := id(i + 1)
		s := spans.AppendEmpty()
		s.SetTraceID(trace)
		s.SetSpanID(span)
		s.SetName("GET /healthz")
		s.Attributes().PutStr("http.route", "/healthz")
		s.Attributes().PutStr("user_agent.original", "kube-probe/1.31")
	}
	for i := range uint64(orders) {
		trace, root := id(10_000 + i)
		s := spans.AppendEmpty()
		s.SetTraceID(trace)
		s.SetSpanID(root)
		s.SetName("POST /orders")
		s.Attributes().PutStr("http.route", "/orders")
		s.Attributes().PutStr("body", strings.Repeat("x", 200))
		_, child := id(20_000 + i)
		c := spans.AppendEmpty()
		c.SetTraceID(trace)
		c.SetSpanID(child)
		c.SetParentSpanID(root)
		c.SetName("SELECT orders")
	}
	return traces
}

func TestRunLoop_FirstPassThenInterval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var passes atomic.Int32
	done := make(chan struct{})
	go func() {
		runLoop(ctx, 10*time.Millisecond, 20*time.Millisecond, func(context.Context) {
			if passes.Add(1) == 3 {
				cancel()
			}
		})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not stop")
	}
	assert.Equal(t, int32(3), passes.Load())
}

func TestRunLoop_WaitsForFirstAnalysis(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var passes atomic.Int32

	runLoop(ctx, time.Hour, time.Hour, func(context.Context) { passes.Add(1) })

	assert.Zero(t, passes.Load())
}

func TestKubeConfig_NeverFallsBackToTheDefaultKubeconfig(t *testing.T) {
	// Outside a cluster, with no --kubeconfig, there is no configuration, even when KUBECONFIG is
	// set: the default kubeconfig must never be used.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	path := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(path, []byte(`apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: test
  context:
    cluster: test
    user: test
current-context: test
users:
- name: test
  user: {}
`), 0o600))
	t.Setenv("KUBECONFIG", path)

	_, err := kubeConfig("")
	require.Error(t, err)

	cfg, err := kubeConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "https://127.0.0.1:1", cfg.Host)
}

func TestParseFlags_FirstAnalysis(t *testing.T) {
	opts, err := parseFlags([]string{"--namespace=ns", "--advisor=a"})
	require.NoError(t, err)
	assert.Equal(t, 2*time.Minute, opts.firstAnalysis)

	opts, err = parseFlags([]string{"--namespace=ns", "--advisor=a", "--first-analysis=0s"})
	require.NoError(t, err)
	assert.Zero(t, opts.firstAnalysis)

	_, err = parseFlags([]string{"--namespace=ns", "--advisor=a", "--first-analysis=-1s"})
	require.ErrorContains(t, err, "--first-analysis")
}

// later returns a clock that runs d ahead, so that a sample received now covers d.
func later(d time.Duration) func() time.Time {
	return func() time.Time { return time.Now().Add(d) }
}

func probeFindingBytes(t *testing.T) int64 {
	t.Helper()
	rules, err := protect.FromSpec(v1alpha1.AdvisorProtect{})
	require.NoError(t, err)
	for _, f := range analyze.Logs(readProbeLogs(t), rules) {
		if f.Kind == analyze.KindProbe {
			return f.Bytes
		}
	}
	require.FailNow(t, "no probe finding")
	return 0
}

func TestPass_EstimateScalesByCoveredWindow(t *testing.T) {
	bytes := probeFindingBytes(t)
	for _, tt := range []struct {
		name   string
		clock  func() time.Time
		window string
		factor int64
	}{
		// The sample covers the whole 6h window: the brief's 1% over 6h is ×100×120.
		{name: "full window", clock: later(6*time.Hour + 30*time.Minute), window: "6h0m0s", factor: 100 * 120},
		// The sample was just received: it covers the minimum, 1m.
		{name: "just started", clock: time.Now, window: "1m0s", factor: 100 * 30 * 24 * 60},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newFakeClient(t, nil, testAdvisorObject(nil))
			a, _ := newTestAnalyzer(t, c, probeStore(t))
			a.now = tt.clock

			a.pass(context.Background())

			ev := probeRecommendation(t, c).Spec.Evidence
			assert.Equal(t, tt.window, ev.Window)
			assert.Equal(t, bytes*tt.factor, ev.EstimatedBytesPerMonth)
		})
	}
}

func TestPass_ShortPassDoesNotStale(t *testing.T) {
	c := newFakeClient(t, nil, testAdvisorObject(nil))
	a, _ := newTestAnalyzer(t, c, probeStore(t))
	a.now = later(6 * time.Hour)
	a.pass(context.Background())
	published := recommendations(t, c)
	require.NotEmpty(t, published)

	// The collector now sends only spans: its log findings are gone, but the sample of this
	// pass was just received.
	store := intake.NewStore(time.Hour)
	store.AddTraces(testCollector, probeAndOrderTraces(300, 20))
	a.store = store
	a.now = time.Now
	a.pass(context.Background())

	for _, rec := range recommendations(t, c) {
		if rec.Spec.Signal != analyze.SignalLogs {
			continue
		}
		assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State, rec.Name)
		assert.NotContains(t, rec.Annotations, publish.AnnotationStalePasses, rec.Name)
	}

	// Once the sample covers 15m, they go stale.
	a.now = later(15 * time.Minute)
	a.pass(context.Background())
	for _, rec := range recommendations(t, c) {
		if rec.Spec.Signal == analyze.SignalLogs {
			assert.Equal(t, v1alpha1.RecommendationStateStale, rec.Status.State, rec.Name)
		}
	}
}

func TestPass_EngineErrorDoesNotStale(t *testing.T) {
	c := newFakeClient(t, nil, testAdvisorObject(nil))
	a, logs := newTestAnalyzer(t, c, probeStore(t))
	a.now = later(6 * time.Hour)
	a.pass(context.Background())
	before := map[string]string{}
	for _, rec := range recommendations(t, c) {
		before[rec.Name] = rec.ResourceVersion
	}
	require.NotEmpty(t, before)

	// Every replay of the next passes fails in the engine.
	a.runReplay = func(context.Context, v1alpha1.TelemetryPolicy, intake.Sample, protect.Rules) replay.Result {
		return replay.Result{Reason: replay.ReasonEngineError, Message: "engine busy", EngineVersion: "0.166.0"}
	}
	a.pass(context.Background())
	a.pass(context.Background())

	after := recommendations(t, c)
	require.Len(t, after, len(before), "none deleted")
	for _, rec := range after {
		assert.Equal(t, before[rec.Name], rec.ResourceVersion, "%s left untouched", rec.Name)
		assert.Equal(t, v1alpha1.RecommendationStateProposed, rec.Status.State)
	}
	assert.Contains(t, logs.String(), fmt.Sprintf(`"engineErrors":%d`, len(before)))
}

func TestCoveredWindow(t *testing.T) {
	assert.Equal(t, time.Minute, coveredWindow(0, 6*time.Hour))
	assert.Equal(t, time.Minute, coveredWindow(-time.Hour, 6*time.Hour))
	assert.Equal(t, 90*time.Minute, coveredWindow(90*time.Minute, 6*time.Hour))
	assert.Equal(t, 6*time.Hour, coveredWindow(7*time.Hour, 6*time.Hour))
}
