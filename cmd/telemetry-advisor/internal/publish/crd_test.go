// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package publish

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/candidate"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/model"
)

// crdPath is the generated TelemetryRecommendation CRD.
var crdPath = filepath.Join("..", "..", "..", "..", "config", "crd", "bases", "opentelemetry.io_telemetryrecommendations.yaml")

// recommendationValidator validates objects against the OpenAPI schema and the CEL rules of the
// v1alpha1 TelemetryRecommendation CRD, as the API server does: the fake client does not.
type recommendationValidator struct {
	schema     validation.SchemaCreateValidator
	structural *schema.Structural
	cel        *cel.Validator
}

func newRecommendationValidator(t *testing.T) recommendationValidator {
	t.Helper()
	data, err := os.ReadFile(crdPath)
	require.NoError(t, err)
	var crd apiextensionsv1.CustomResourceDefinition
	require.NoError(t, yaml.Unmarshal(data, &crd))
	var openAPI *apiextensionsv1.JSONSchemaProps
	for _, version := range crd.Spec.Versions {
		if version.Name == v1alpha1.GroupVersion.Version {
			openAPI = version.Schema.OpenAPIV3Schema
		}
	}
	require.NotNil(t, openAPI)

	var internal apiextensions.JSONSchemaProps
	require.NoError(t, apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(openAPI, &internal, nil))
	schemaValidator, _, err := validation.NewSchemaValidator(&internal)
	require.NoError(t, err)
	structural, err := schema.NewStructural(&internal)
	require.NoError(t, err)
	return recommendationValidator{schema: schemaValidator, structural: structural, cel: cel.NewValidator(structural, true, celconfig.PerCallLimit)}
}

func (v recommendationValidator) assertValid(t *testing.T, rec v1alpha1.TelemetryRecommendation) {
	t.Helper()
	rec.APIVersion, rec.Kind = v1alpha1.GroupVersion.String(), "TelemetryRecommendation"
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&rec)
	require.NoError(t, err)
	errs := validation.ValidateCustomResource(nil, obj, v.schema)
	celErrs, _ := v.cel.Validate(context.Background(), nil, v.structural, obj, nil, celconfig.RuntimeCELCostBudget)
	assert.Empty(t, append(errs, celErrs...), "recommendation %s", rec.Name)
}

func TestSync_RecommendationsPassTheCRDValidation(t *testing.T) {
	v := newRecommendationValidator(t)
	srv, _ := metricsServer(t, "drop-probes", 12)
	c := newTestClient(t, advisor(testCollector), appliedPolicy("drop-probes", fingerprint(1), metav1.ConditionTrue))
	p := publisher(t, c, srv.URL)

	described := item(t, fingerprint(1), 1<<20, 61)
	described.Describe = model.Response{
		Title:       "Kubelet\r\nprobes " + strings.Repeat("é", 200),
		Explanation: strings.Repeat("Probe lines carry no signal. ", 20),
		Risk:        model.RiskLow,
	}
	described.Finding.Samples = []string{strings.Repeat("ü", 500), "line\nwith a break", strings.Repeat("x", 300), "fourth"}
	ruleBased := item(t, fingerprint(2), 1000, 5)
	ruleBased.Finding.Kind = analyze.KindPattern
	ruleBased.Finding.Title = strings.Repeat("t", 120)

	traceFinding := analyze.Finding{
		Signal:      analyze.SignalTraces,
		Kind:        analyze.KindScrape,
		Fingerprint: fingerprint(3),
		Title:       "Metrics scrape spans of checkout: /metrics",
		Match: []v1alpha1.Matcher{
			{ResourceAttribute: "service.name", Exact: new("checkout")},
			{SpanAttribute: "http.route", Exact: new("/metrics")},
		},
		Records:      300,
		Bytes:        9000,
		SharePercent: 40,
		Samples:      []string{"GET /metrics"},
	}
	trace := Item{Finding: traceFinding, Policy: candidate.Policy(traceFinding, testCollector, testNamespace, testRules(t)), Replay: accepted()}

	adv := *advisor(testCollector)
	scale := Scale{SamplePercent: 1, LogsWindow: 6 * time.Hour, SpansWindow: 6 * time.Hour, Receiving: 6 * time.Hour, LogRecords: 1000, Spans: 400}
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{described, ruleBased, trace}, scale))
	// A second pass without the first two makes them Stale.
	require.NoError(t, p.Sync(context.Background(), adv, testCollector, []Item{trace}, scale))

	recs := recommendations(t, c)
	require.Len(t, recs, 3)
	states := map[string]string{}
	for _, rec := range recs {
		states[rec.Spec.Fingerprint] = rec.Status.State
		v.assertValid(t, rec)
	}
	assert.Equal(t, map[string]string{
		fingerprint(1): v1alpha1.RecommendationStateApplied,
		fingerprint(2): v1alpha1.RecommendationStateStale,
		fingerprint(3): v1alpha1.RecommendationStateProposed,
	}, states)
}

func TestRecommendationValidator_RejectsABadTitle(t *testing.T) {
	v := newRecommendationValidator(t)
	rec := v1alpha1.TelemetryRecommendation{Spec: v1alpha1.TelemetryRecommendationSpec{Title: "two\nlines"}}
	rec.APIVersion, rec.Kind = v1alpha1.GroupVersion.String(), "TelemetryRecommendation"
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&rec)
	require.NoError(t, err)

	assert.NotEmpty(t, validation.ValidateCustomResource(nil, obj, v.schema), "the validator catches what the API server rejects")
}
