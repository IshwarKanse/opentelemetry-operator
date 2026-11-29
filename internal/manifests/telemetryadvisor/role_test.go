// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetryadvisor

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// TestRole_OperatorHoldsEveryPermission checks that the operator's ClusterRole, generated from
// the RBAC markers, grants every permission of the advisor's Role. Kubernetes refuses to let the
// operator create a Role, or bind it, that grants more than the operator holds.
func TestRole_OperatorHoldsEveryPermission(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "rbac", "role.yaml"))
	require.NoError(t, err)
	operator := rbacv1.ClusterRole{}
	require.NoError(t, yaml.Unmarshal(data, &operator))
	require.NotEmpty(t, operator.Rules)

	withSecret := testAdvisor()
	withSecret.Spec.Model = &v1alpha1.AdvisorModel{Endpoint: "https://models.example/v1", CredentialsSecret: "model-key"}
	for name, advisor := range map[string]*v1alpha1.TelemetryAdvisor{
		"without a model Secret": testAdvisor(),
		"with a model Secret":    withSecret,
	} {
		t.Run(name, func(t *testing.T) {
			role := Role(testParams(advisor))
			for _, rule := range role.Rules {
				for _, group := range rule.APIGroups {
					for _, resource := range rule.Resources {
						for _, verb := range rule.Verbs {
							names := rule.ResourceNames
							if len(names) == 0 {
								names = []string{""}
							}
							for _, resourceName := range names {
								assert.True(t, operatorAllows(operator.Rules, group, resource, verb, resourceName),
									"the operator cannot %s %q %s %q", verb, group, resource, resourceName)
							}
						}
					}
				}
			}
		})
	}
}

// operatorAllows reports whether rules allow verb on resource (named resourceName, or any when
// empty) in the API group.
func operatorAllows(rules []rbacv1.PolicyRule, group, resource, verb, resourceName string) bool {
	matches := func(values []string, value string) bool {
		return slices.Contains(values, rbacv1.ResourceAll) || slices.Contains(values, value)
	}
	for _, rule := range rules {
		if !matches(rule.APIGroups, group) || !matches(rule.Resources, resource) || !matches(rule.Verbs, verb) {
			continue
		}
		if len(rule.ResourceNames) == 0 || (resourceName != "" && slices.Contains(rule.ResourceNames, resourceName)) {
			return true
		}
	}
	return false
}
