// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package candidate

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// crdPath is the generated TelemetryPolicy CRD.
var crdPath = filepath.Join("..", "..", "..", "..", "config", "crd", "bases", "opentelemetry.io_telemetrypolicies.yaml")

// crdValidator validates objects against the OpenAPI schema and the CEL rules of the v1alpha1
// TelemetryPolicy CRD, as the API server does on create.
type crdValidator struct {
	schema     validation.SchemaCreateValidator
	structural *schema.Structural
	cel        *cel.Validator
}

func newCRDValidator(t *testing.T) crdValidator {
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
	require.NotNil(t, openAPI, "the CRD has no %s schema", v1alpha1.GroupVersion.Version)

	var internal apiextensions.JSONSchemaProps
	require.NoError(t, apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(openAPI, &internal, nil))
	schemaValidator, _, err := validation.NewSchemaValidator(&internal)
	require.NoError(t, err)
	structural, err := schema.NewStructural(&internal)
	require.NoError(t, err)
	return crdValidator{
		schema:     schemaValidator,
		structural: structural,
		cel:        cel.NewValidator(structural, true, celconfig.PerCallLimit),
	}
}

// validate returns the errors the API server would return for a manifest on create.
func (v crdValidator) validate(t *testing.T, manifest string) field.ErrorList {
	t.Helper()
	var obj map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(manifest), &obj))
	errs := validation.ValidateCustomResource(nil, obj, v.schema)
	celErrs, _ := v.cel.Validate(context.Background(), nil, v.structural, obj, nil, celconfig.RuntimeCELCostBudget)
	return append(errs, celErrs...)
}

func TestManifest_PassesTheCRDValidation(t *testing.T) {
	v := newCRDValidator(t)
	for name, protectSpec := range map[string]v1alpha1.AdvisorProtect{
		"default":   {},
		"log types": {LogTypes: []string{"audit", "infrastructure"}, Namespaces: []string{"openshift-etcd"}},
		"body":      {BodyPatterns: []string{"(?i)timeout", `\bOOM\b`}},
	} {
		for _, hasSeverity := range []bool{true, false} {
			p := Policy(probeFinding(hasSeverity), "gw", "observability", rules(t, protectSpec))
			manifest, err := Manifest(p, "advisor-0123456789ab")
			require.NoError(t, err)

			assert.Empty(t, v.validate(t, manifest), "%s, hasSeverity %t:\n%s", name, hasSeverity, manifest)
		}
	}
}

// TestManifest_ProbeFixturePassesTheCRDValidation validates the manifest of a finding as the
// analysis makes it, with the matchers that pin its group.
func TestManifest_ProbeFixturePassesTheCRDValidation(t *testing.T) {
	v := newCRDValidator(t)
	r := rules(t, v1alpha1.AdvisorProtect{})
	finding := fixtureProbeFinding(t, r)

	p := Policy(finding, "gw", "observability", r)
	require.Equal(t, "advisor-gw-"+finding.Fingerprint, p.Name)
	manifest, err := Manifest(p, "gw-"+finding.Fingerprint)
	require.NoError(t, err)

	assert.Contains(t, manifest, "name: advisor-gw-"+finding.Fingerprint+"\n")
	assert.Empty(t, v.validate(t, manifest), manifest)
}

// TestCRDValidator_RejectsInvalidPolicies keeps the validator honest: it must reject what the API
// server rejects.
func TestCRDValidator_RejectsInvalidPolicies(t *testing.T) {
	v := newCRDValidator(t)
	valid := func() v1alpha1.TelemetryPolicy {
		return Policy(probeFinding(true), "gw", "observability", rules(t, v1alpha1.AdvisorProtect{}))
	}
	for name, change := range map[string]func(p *v1alpha1.TelemetryPolicy){
		"two match keys": func(p *v1alpha1.TelemetryPolicy) {
			p.Spec.Policy.Log.Match[0].Contains = new("x")
		},
		"two field keys": func(p *v1alpha1.TelemetryPolicy) {
			p.Spec.Policy.Log.Match[0].LogAttribute = "x"
		},
		"log and trace": func(p *v1alpha1.TelemetryPolicy) {
			p.Spec.Policy.Trace = &v1alpha1.TraceTarget{Match: []v1alpha1.Matcher{{TraceField: "name", Exact: new("x")}}}
		},
		"bad keep": func(p *v1alpha1.TelemetryPolicy) {
			p.Spec.Policy.Log.Keep = "some"
		},
		"no target": func(p *v1alpha1.TelemetryPolicy) {
			p.Spec.TargetRefs = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := valid()
			change(&p)
			manifest, err := Manifest(p, "advisor-0123456789ab")
			require.NoError(t, err)

			assert.NotEmpty(t, v.validate(t, manifest))
		})
	}
}
