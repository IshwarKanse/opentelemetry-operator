// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetryadvisor

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
)

const testDefaultImage = "registry.example/telemetry-advisor:1.2.3"

func testAdvisor() *v1alpha1.TelemetryAdvisor {
	return &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "advisor",
			Namespace: "observability",
			UID:       types.UID("advisor-uid"),
			Labels:    map[string]string{"team": "a"},
		},
	}
}

func testParams(advisor *v1alpha1.TelemetryAdvisor) Params {
	cfg := config.New()
	cfg.TelemetryAdvisorImage = testDefaultImage
	return Params{Params: manifests.Params{Config: cfg, TelemetryAdvisor: advisor}}
}

// testModelAdvisor returns the test advisor with a model whose API key is in the Secret model-key.
func testModelAdvisor() *v1alpha1.TelemetryAdvisor {
	advisor := testAdvisor()
	advisor.Spec.Model = &v1alpha1.AdvisorModel{
		Endpoint:          "https://models.example/v1",
		CredentialsSecret: "model-key",
	}
	return advisor
}

// secretRules returns the rules of role that are about Secrets.
func secretRules(role *rbacv1.Role) []rbacv1.PolicyRule {
	var rules []rbacv1.PolicyRule
	for _, rule := range role.Rules {
		if slices.Contains(rule.Resources, "secrets") {
			rules = append(rules, rule)
		}
	}
	return rules
}

func TestBuild_AdvisorObjects(t *testing.T) {
	advisor := testAdvisor()

	objects, err := Build(testParams(advisor))
	require.NoError(t, err)

	byKind := map[string][]client.Object{}
	for _, obj := range objects {
		var kind string
		switch obj.(type) {
		case *appsv1.Deployment:
			kind = "Deployment"
		case *corev1.Service:
			kind = "Service"
		case *corev1.ServiceAccount:
			kind = "ServiceAccount"
		case *rbacv1.Role:
			kind = "Role"
		case *rbacv1.RoleBinding:
			kind = "RoleBinding"
		default:
			t.Fatalf("unexpected object %T", obj)
		}
		byKind[kind] = append(byKind[kind], obj)
	}
	for _, kind := range []string{"Deployment", "Service", "ServiceAccount", "Role", "RoleBinding"} {
		assert.Len(t, byKind[kind], 1, kind)
	}
	assert.Len(t, objects, 5)

	for _, obj := range objects {
		assert.Equal(t, "advisor-telemetry-advisor", obj.GetName(), "%T name", obj)
		assert.Equal(t, "observability", obj.GetNamespace(), "%T namespace", obj)
		owner := metav1.GetControllerOf(obj)
		if assert.NotNil(t, owner, "%T has no controller owner", obj) {
			assert.Equal(t, "opentelemetry.io/v1alpha1", owner.APIVersion)
			assert.Equal(t, "TelemetryAdvisor", owner.Kind)
			assert.Equal(t, "advisor", owner.Name)
			assert.Equal(t, types.UID("advisor-uid"), owner.UID)
		}
		labels := obj.GetLabels()
		assert.Equal(t, "opentelemetry-telemetry-advisor", labels["app.kubernetes.io/component"], "%T component label", obj)
		assert.Equal(t, "opentelemetry-operator", labels["app.kubernetes.io/managed-by"], "%T managed-by label", obj)
		assert.Equal(t, "observability.advisor", labels["app.kubernetes.io/instance"], "%T instance label", obj)
		assert.Equal(t, "opentelemetry", labels["app.kubernetes.io/part-of"], "%T part-of label", obj)
		assert.Equal(t, "a", labels["team"], "%T keeps the advisor's labels", obj)
	}

	service := byKind["Service"][0].(*corev1.Service)
	assert.Equal(t, corev1.ServiceTypeClusterIP, service.Spec.Type)
	require.Len(t, service.Spec.Ports, 1)
	assert.Equal(t, int32(4317), service.Spec.Ports[0].Port)
	assert.Equal(t, "otlp-grpc", service.Spec.Ports[0].Name)
	assert.Equal(t, intstr.FromString("otlp-grpc"), service.Spec.Ports[0].TargetPort)
	assert.Equal(t, corev1.ProtocolTCP, service.Spec.Ports[0].Protocol)

	deployment := byKind["Deployment"][0].(*appsv1.Deployment)
	assert.Equal(t, service.Spec.Selector, deployment.Spec.Selector.MatchLabels, "the Service selects the Deployment's pods")
	for k, v := range deployment.Spec.Selector.MatchLabels {
		assert.Equal(t, v, deployment.Spec.Template.Labels[k], "pod label %s", k)
	}

	binding := byKind["RoleBinding"][0].(*rbacv1.RoleBinding)
	assert.Equal(t, rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "advisor-telemetry-advisor"}, binding.RoleRef)
	assert.Equal(t, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "advisor-telemetry-advisor", Namespace: "observability"}}, binding.Subjects)
	assert.Equal(t, "advisor-telemetry-advisor", deployment.Spec.Template.Spec.ServiceAccountName)
}

func TestBuild_NoAdvisor(t *testing.T) {
	_, err := Build(Params{Params: manifests.Params{Config: config.New()}})
	require.Error(t, err)
}

func TestDeployment(t *testing.T) {
	deployment := Deployment(testParams(testAdvisor()))

	require.NotNil(t, deployment.Spec.Replicas)
	assert.Equal(t, int32(1), *deployment.Spec.Replicas)
	pod := deployment.Spec.Template.Spec
	require.Len(t, pod.Containers, 1)
	container := pod.Containers[0]
	assert.Equal(t, "telemetry-advisor", container.Name)
	assert.Equal(t, testDefaultImage, container.Image)
	assert.Equal(t, []string{"--namespace=observability", "--advisor=advisor", "--listen=:4317"}, container.Args)
	assert.Equal(t, []corev1.ContainerPort{{Name: "otlp-grpc", ContainerPort: 4317, Protocol: corev1.ProtocolTCP}}, container.Ports)

	assert.Equal(t, corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("50m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceMemory: resource.MustParse("512Mi"),
		},
	}, container.Resources)

	sc := container.SecurityContext
	require.NotNil(t, sc)
	require.NotNil(t, sc.RunAsNonRoot)
	assert.True(t, *sc.RunAsNonRoot)
	require.NotNil(t, sc.AllowPrivilegeEscalation)
	assert.False(t, *sc.AllowPrivilegeEscalation)
	require.NotNil(t, sc.Capabilities)
	assert.Equal(t, []corev1.Capability{"ALL"}, sc.Capabilities.Drop)
	require.NotNil(t, sc.SeccompProfile)
	assert.Equal(t, corev1.SeccompProfileTypeRuntimeDefault, sc.SeccompProfile.Type)
}

func TestDeployment_ImageOverride(t *testing.T) {
	advisor := testAdvisor()
	advisor.Spec.Image = "registry.example/custom-advisor:dev"

	deployment := Deployment(testParams(advisor))

	assert.Equal(t, "registry.example/custom-advisor:dev", deployment.Spec.Template.Spec.Containers[0].Image)
	assert.Equal(t, "dev", deployment.Labels["app.kubernetes.io/version"])
}

func TestRole_WithoutModelSecret(t *testing.T) {
	role := Role(testParams(testAdvisor()))

	assert.Equal(t, []rbacv1.PolicyRule{
		{
			APIGroups: []string{"opentelemetry.io"},
			Resources: []string{"opentelemetrycollectors", "telemetryadvisors", "telemetrypolicies"},
			Verbs:     []string{"get", "list", "watch"},
		},
		{
			APIGroups:     []string{"opentelemetry.io"},
			Resources:     []string{"telemetryadvisors/status"},
			ResourceNames: []string{"advisor"},
			Verbs:         []string{"patch", "update"},
		},
		{
			APIGroups: []string{"opentelemetry.io"},
			Resources: []string{"telemetryrecommendations", "telemetryrecommendations/status"},
			Verbs:     []string{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"},
		},
	}, role.Rules)
}

func TestRole_NoServiceProxy(t *testing.T) {
	params := testParams(testModelAdvisor())
	params.ModelCredentialsAllowed = true

	for _, rule := range Role(params).Rules {
		assert.NotContains(t, rule.Resources, "services/proxy")
	}
}

func TestRole_ModelSecretAllowed(t *testing.T) {
	params := testParams(testModelAdvisor())
	params.ModelCredentialsAllowed = true

	role := Role(params)

	assert.Equal(t, []rbacv1.PolicyRule{{
		APIGroups:     []string{""},
		Resources:     []string{"secrets"},
		ResourceNames: []string{"model-key"},
		Verbs:         []string{"get"},
	}}, secretRules(role))
	assert.Len(t, role.Rules, 4)
}

func TestRole_ModelSecretNotAllowed(t *testing.T) {
	// The Secret is missing, or not labeled for this advisor.
	role := Role(testParams(testModelAdvisor()))

	assert.Empty(t, secretRules(role))
}

func TestRole_ModelWithoutSecretName(t *testing.T) {
	advisor := testAdvisor()
	advisor.Spec.Model = &v1alpha1.AdvisorModel{Endpoint: "https://models.example/v1"}
	params := testParams(advisor)
	params.ModelCredentialsAllowed = true

	assert.Empty(t, secretRules(Role(params)))
}
