// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// createObject creates obj in the envtest API server and, when that succeeds, deletes it
// again at the end of the test.
func createObject(t *testing.T, obj client.Object) error {
	t.Helper()
	err := k8sClient.Create(ctx, obj)
	if err == nil {
		t.Cleanup(func() {
			assert.NoError(t, client.IgnoreNotFound(k8sClient.Delete(ctx, obj)))
		})
	}
	return err
}

// createUnstructuredTelemetryAdvisor creates a TelemetryAdvisor with exactly the given spec,
// as a person would write it in YAML. A typed client cannot send an empty spec, because it
// always sends the sampling window, as "0s" when unset.
func createUnstructuredTelemetryAdvisor(t *testing.T, name string, spec map[string]any) error {
	t.Helper()
	advisor := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.GroupVersion.String(),
		"kind":       "TelemetryAdvisor",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "default",
		},
		"spec": spec,
	}}
	return createObject(t, advisor)
}

// newTestTelemetryAdvisor returns a valid advisor that uses a model. Each test applies a
// single change to it.
func newTestTelemetryAdvisor(name string) *v1alpha1.TelemetryAdvisor {
	return &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "default",
		},
		Spec: v1alpha1.TelemetryAdvisorSpec{
			Signals: []string{"logs"},
			Model: &v1alpha1.AdvisorModel{
				Protocol:          "anthropic",
				Endpoint:          "https://models.example/v1",
				Name:              "claude-sonnet-5-5",
				CredentialsSecret: "advisor-model-credentials",
			},
		},
	}
}

// newTestTelemetryRecommendation returns a valid recommendation, with three samples, to drop
// health check logs. Each test applies a single change to it.
func newTestTelemetryRecommendation(name string) *v1alpha1.TelemetryRecommendation {
	return &v1alpha1.TelemetryRecommendation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "default",
			Labels: map[string]string{
				v1alpha1.AdvisorLabelAdvisor:     "my-advisor",
				v1alpha1.AdvisorLabelCollector:   "my-collector",
				v1alpha1.AdvisorLabelFingerprint: "3f2a9c1e5b7d4a60",
			},
		},
		Spec: v1alpha1.TelemetryRecommendationSpec{
			CollectorRef: "my-collector",
			Signal:       "logs",
			Title:        "Health check logs",
			Explanation:  "Health check requests log one line each and make up most of the sampled logs.",
			Risk:         v1alpha1.RecommendationRiskLow,
			Fingerprint:  "3f2a9c1e5b7d4a60",
			Evidence: v1alpha1.RecEvidence{
				SharePercent:           42,
				EstimatedBytesPerMonth: 12884901888,
				RecordsSampled:         1200,
				Window:                 "6h",
				SamplePercent:          1,
				Samples: []string{
					"GET /healthz 200 1ms",
					"GET /healthz 200 2ms",
					"GET /healthz 200 1ms",
				},
			},
			UsedBy: []string{"dashboard/requests"},
			Policy: newTestLogTelemetryPolicy("unused").Spec.Policy,
			Manifest: `apiVersion: opentelemetry.io/v1alpha1
kind: TelemetryPolicy
metadata:
  name: drop-healthz-logs
  annotations:
    advisor.opentelemetry.io/recommendation: ` + name + `
spec:
  targetRefs:
  - name: my-collector
  policy:
    id: drop-healthz-logs
    name: Drop health check logs
    log:
      match:
      - logField: body
        contains: healthz
      keep: none
`,
			RenderedConfig: `filter/policy-drop-healthz-logs-0a1b2c3d:
  error_mode: ignore
  log_conditions:
  - IsMatch(log.body, "healthz")
`,
			Replay: v1alpha1.RecReplay{
				RecordsIn:        1200,
				RecordsDropped:   504,
				RecordsKept:      696,
				ProtectedDropped: 0,
				OrphanedSpans:    0,
				EngineVersion:    "v0.140.0",
			},
		},
	}
}

func TestTelemetryAdvisor_DefaultsApplied(t *testing.T) {
	const name = "telemetryadvisor-defaults"
	require.NoError(t, createUnstructuredTelemetryAdvisor(t, name, map[string]any{}))

	got := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Name: name, Namespace: "default"}, got))
	assert.Equal(t, v1alpha1.DefaultAdvisorSamplingPercent, got.Spec.Sampling.Percent)
	assert.Equal(t, v1alpha1.DefaultAdvisorSamplingWindow, got.Spec.Sampling.Window.Duration)
	assert.Equal(t, "WARN", got.Spec.Protect.MinSeverity)
	assert.Equal(t, []string{"(?i)(error|fail|panic|exception|fatal|warn)"}, got.Spec.Protect.BodyPatterns)
	assert.Equal(t, []string{"audit"}, got.Spec.Protect.LogTypes)
	assert.Nil(t, got.Spec.Model)
}

func TestTelemetryAdvisor_EmptyLogTypesStayEmpty(t *testing.T) {
	const name = "telemetryadvisor-no-log-types"
	require.NoError(t, createUnstructuredTelemetryAdvisor(t, name, map[string]any{
		"protect": map[string]any{"logTypes": []any{}},
	}))

	got := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Name: name, Namespace: "default"}, got))
	assert.NotNil(t, got.Spec.Protect.LogTypes, "an explicitly empty list is not defaulted")
	assert.Empty(t, got.Spec.Protect.LogTypes)
}

func TestTelemetryAdvisor_ModelDefaultsApplied(t *testing.T) {
	const name = "telemetryadvisor-model-defaults"
	require.NoError(t, createUnstructuredTelemetryAdvisor(t, name, map[string]any{
		"model": map[string]any{
			"endpoint":          "https://models.example/v1",
			"credentialsSecret": "advisor-model-credentials",
		},
	}))

	got := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Name: name, Namespace: "default"}, got))
	require.NotNil(t, got.Spec.Model)
	assert.Equal(t, "anthropic", got.Spec.Model.Protocol)
	assert.Equal(t, "claude-sonnet-5-5", got.Spec.Model.Name)
}

func TestTelemetryAdvisor_TypedModelDefaultsApplied(t *testing.T) {
	advisor := newTestTelemetryAdvisor("telemetryadvisor-typed-model-defaults")
	advisor.Spec.Model.Protocol = ""
	advisor.Spec.Model.Name = ""

	require.NoError(t, createObject(t, advisor))

	got := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(advisor), got))
	require.NotNil(t, got.Spec.Model)
	assert.Equal(t, "anthropic", got.Spec.Model.Protocol)
	assert.Equal(t, "claude-sonnet-5-5", got.Spec.Model.Name)
}

func TestTelemetryAdvisor_TypedZeroWindowHasEffectiveDefault(t *testing.T) {
	advisor := newTestTelemetryAdvisor("telemetryadvisor-typed-zero-window")
	require.Zero(t, advisor.Spec.Sampling.Window.Duration)

	require.NoError(t, createObject(t, advisor))

	got := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(advisor), got))
	// A typed client sends the unset window as "0s", so the API server's default does not fire.
	assert.Zero(t, got.Spec.Sampling.Window.Duration)
	assert.Equal(t, v1alpha1.DefaultAdvisorSamplingWindow, got.Spec.Sampling.EffectiveWindow())
	assert.Equal(t, v1alpha1.DefaultAdvisorSamplingPercent, got.Spec.Sampling.Percent)
	assert.Equal(t, v1alpha1.DefaultAdvisorSamplingPercent, got.Spec.Sampling.EffectivePercent())
}

func TestTelemetryAdvisor_RejectsBadWindow(t *testing.T) {
	for i, window := range []string{"-1h", "1d"} {
		t.Run(window, func(t *testing.T) {
			name := fmt.Sprintf("telemetryadvisor-bad-window-%d", i)
			requireInvalid(t, createUnstructuredTelemetryAdvisor(t, name, map[string]any{
				"sampling": map[string]any{"window": window},
			}), "spec.sampling.window")
		})
	}
}

func TestTelemetryAdvisor_AcceptsUnsignedWindows(t *testing.T) {
	// "6h0m0s" is what a typed client sends back when it updates an advisor it has read.
	for i, window := range []string{"0s", "6h0m0s", "1h30m", "1.5h", "500ms", "10µs"} {
		t.Run(window, func(t *testing.T) {
			name := fmt.Sprintf("telemetryadvisor-window-%d", i)
			require.NoError(t, createUnstructuredTelemetryAdvisor(t, name, map[string]any{
				"sampling": map[string]any{"window": window},
			}))
		})
	}
}

func TestTelemetryAdvisor_RejectsBadProtocol(t *testing.T) {
	advisor := newTestTelemetryAdvisor("telemetryadvisor-bad-protocol")
	advisor.Spec.Model.Protocol = "gemini"

	requireInvalid(t, createObject(t, advisor), "spec.model.protocol")
}

func TestTelemetryAdvisor_RejectsSamplingPercentAbove100(t *testing.T) {
	advisor := newTestTelemetryAdvisor("telemetryadvisor-percent-above-100")
	advisor.Spec.Sampling.Percent = 101

	requireInvalid(t, createObject(t, advisor), "spec.sampling.percent")
}

func TestTelemetryRecommendation_RejectsMoreThanThreeSamples(t *testing.T) {
	rec := newTestTelemetryRecommendation("telemetryrecommendation-four-samples")
	rec.Spec.Evidence.Samples = append(rec.Spec.Evidence.Samples, "GET /healthz 200 3ms")

	requireInvalid(t, createObject(t, rec), "spec.evidence.samples")
}

func TestTelemetryRecommendation_RejectsTitleWithNewline(t *testing.T) {
	rec := newTestTelemetryRecommendation("telemetryrecommendation-title-newline")
	rec.Spec.Title = "Health check logs\nSECOND LINE"

	requireInvalid(t, createObject(t, rec), "spec.title")
}

func TestTelemetryRecommendation_RejectsTitleLongerThan120(t *testing.T) {
	rec := newTestTelemetryRecommendation("telemetryrecommendation-title-long")
	rec.Spec.Title = strings.Repeat("a", 121)

	requireInvalid(t, createObject(t, rec), "spec.title")
}

func TestTelemetryRecommendation_PrinterColumnsAndValidSpec(t *testing.T) {
	rec := newTestTelemetryRecommendation("telemetryrecommendation-valid")
	want := rec.Spec.DeepCopy()

	require.NoError(t, createObject(t, rec))

	got := &v1alpha1.TelemetryRecommendation{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(rec), got))
	assert.Equal(t, *want, got.Spec)

	crd := &unstructured.Unstructured{}
	crd.SetGroupVersionKind(schema.GroupVersionKind{
		Group:   "apiextensions.k8s.io",
		Version: "v1",
		Kind:    "CustomResourceDefinition",
	})
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Name: "telemetryrecommendations.opentelemetry.io"}, crd))
	versions, found, err := unstructured.NestedSlice(crd.Object, "spec", "versions")
	require.NoError(t, err)
	require.True(t, found)
	require.Len(t, versions, 1)
	columns, found, err := unstructured.NestedSlice(versions[0].(map[string]any), "additionalPrinterColumns")
	require.NoError(t, err)
	require.True(t, found)

	var gotColumns [][2]string
	for _, column := range columns {
		c := column.(map[string]any)
		gotColumns = append(gotColumns, [2]string{c["name"].(string), c["jsonPath"].(string)})
	}
	assert.Equal(t, [][2]string{
		{"Collector", ".spec.collectorRef"},
		{"Signal", ".spec.signal"},
		{"Finding", ".spec.title"},
		{"Share", ".spec.evidence.sharePercent"},
		{"Risk", ".spec.risk"},
		{"State", ".status.state"},
		{"Age", ".metadata.creationTimestamp"},
	}, gotColumns)
}
