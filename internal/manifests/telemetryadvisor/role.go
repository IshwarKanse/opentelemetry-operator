// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetryadvisor

import (
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
)

// The operator can only create the Role if it holds every permission the Role grants. The RBAC
// markers on the TelemetryAdvisor reconciler (internal/controllers) grant the operator each of
// them; keep the two in step.

// Role returns the Role of the advisor, in its namespace. It allows the advisor to:
//   - read the collectors it analyzes, the policies already applied to them and its own advisor;
//   - write its status fields (findings, recordsSampled, lastAnalysis) in the advisor's status;
//   - manage the TelemetryRecommendations it publishes;
//   - read the collectors' metrics through the Service proxy;
//   - read the Secret that holds the model API key, when spec.model.credentialsSecret names one.
func Role(params manifests.Params) *rbacv1.Role {
	rules := []rbacv1.PolicyRule{
		{
			APIGroups: []string{"opentelemetry.io"},
			Resources: []string{"opentelemetrycollectors", "telemetryadvisors", "telemetrypolicies"},
			Verbs:     []string{"get", "list", "watch"},
		},
		{
			APIGroups: []string{"opentelemetry.io"},
			Resources: []string{"telemetryadvisors/status"},
			Verbs:     []string{"patch", "update"},
		},
		{
			APIGroups: []string{"opentelemetry.io"},
			Resources: []string{"telemetryrecommendations", "telemetryrecommendations/status"},
			Verbs:     []string{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"},
		},
		{
			APIGroups: []string{""},
			Resources: []string{"services/proxy"},
			Verbs:     []string{"get"},
		},
	}
	if model := params.TelemetryAdvisor.Spec.Model; model != nil && model.CredentialsSecret != "" {
		rules = append(rules, rbacv1.PolicyRule{
			APIGroups:     []string{""},
			Resources:     []string{"secrets"},
			ResourceNames: []string{model.CredentialsSecret},
			Verbs:         []string{"get"},
		})
	}
	return &rbacv1.Role{
		ObjectMeta: objectMeta(params),
		Rules:      rules,
	}
}

// RoleBinding returns the RoleBinding that grants the advisor's Role to its ServiceAccount.
func RoleBinding(params manifests.Params) *rbacv1.RoleBinding {
	meta := objectMeta(params)
	return &rbacv1.RoleBinding{
		ObjectMeta: meta,
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     meta.Name,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      meta.Name,
			Namespace: meta.Namespace,
		}},
	}
}
