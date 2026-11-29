// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/rbac"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/collector"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/manifestutils"
)

// errClusterRBACListed stands for the List of a cluster-scoped RBAC type that an operator without
// cluster RBAC permissions cannot make. Through the cached client such a List never returns,
// because its informer never syncs.
var errClusterRBACListed = errors.New("listed a cluster-scoped RBAC type the operator cannot list")

// rbacFinalizerTestClient returns a fake client holding a ClusterRole, a ClusterRoleBinding, a
// Role and a RoleBinding of instance, made the way the collector controller makes them: without
// owner references, with the collector's selector labels, the namespaced ones in another
// namespace. It records the RBAC types listed into listed, and fails any List of a cluster-scoped
// RBAC type unless allowClusterLists is set.
func rbacFinalizerTestClient(instance v1beta1.OpenTelemetryCollector, allowClusterLists bool, listed *[]string) client.Client {
	labels := manifestutils.SelectorLabels(instance.ObjectMeta, collector.ComponentOpenTelemetryCollector)
	// The operator keys the objects it lists by UID, which the fake client does not set.
	meta := func(namespace, uid string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: "gw-collector", Namespace: namespace, Labels: labels, UID: types.UID(uid)}
	}
	return fake.NewClientBuilder().
		WithScheme(reconcilerTestScheme).
		WithObjects(
			&rbacv1.ClusterRole{ObjectMeta: meta("", "cluster-role")},
			&rbacv1.ClusterRoleBinding{ObjectMeta: meta("", "cluster-role-binding"), RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "gw-collector"}},
			&rbacv1.Role{ObjectMeta: meta("watched", "role")},
			&rbacv1.RoleBinding{ObjectMeta: meta("watched", "role-binding"), RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "gw-collector"}},
		).
		WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			switch list.(type) {
			case *rbacv1.ClusterRoleList, *rbacv1.ClusterRoleBindingList:
				*listed = append(*listed, fmt.Sprintf("%T", list))
				if !allowClusterLists {
					return errClusterRBACListed
				}
			case *rbacv1.RoleList, *rbacv1.RoleBindingList:
				*listed = append(*listed, fmt.Sprintf("%T", list))
			}
			return c.List(ctx, list, opts...)
		}}).
		Build()
}

// rbacFinalizerTestRemaining returns the kinds of the collector's RBAC objects left in cl.
func rbacFinalizerTestRemaining(t *testing.T, cl client.Client) []string {
	t.Helper()
	var remaining []string
	for obj, namespace := range map[client.Object]string{
		&rbacv1.ClusterRole{}:        "",
		&rbacv1.ClusterRoleBinding{}: "",
		&rbacv1.Role{}:               "watched",
		&rbacv1.RoleBinding{}:        "watched",
	} {
		err := cl.Get(t.Context(), client.ObjectKey{Namespace: namespace, Name: "gw-collector"}, obj)
		if apierrors.IsNotFound(err) {
			continue
		}
		require.NoError(t, err)
		remaining = append(remaining, fmt.Sprintf("%T", obj))
	}
	slices.Sort(remaining)
	return remaining
}

// TestFinalizeCollector_NamespacedRBACOnly checks that an operator that may create Roles and
// RoleBindings, but not ClusterRoles and ClusterRoleBindings, never lists the latter when it
// finalizes a collector. Through the cached client that List would never return.
func TestFinalizeCollector_NamespacedRBACOnly(t *testing.T) {
	instance := v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "ns-a"}}
	var listed []string
	cl := rbacFinalizerTestClient(instance, false, &listed)
	cfg := config.New()
	cfg.Internal.CreateNamespacedRBACPermissions = rbac.Available
	cfg.Internal.CreateClusterRBACPermissions = rbac.NotAvailable
	r := &OpenTelemetryCollectorReconciler{Client: cl, log: logr.Discard(), config: cfg}

	err := r.finalizeCollector(t.Context(), manifests.Params{OtelCol: instance, Config: cfg})

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"*v1.RoleList", "*v1.RoleBindingList"}, listed, "only the namespaced RBAC types are listed")
	assert.Equal(t, []string{"*v1.ClusterRole", "*v1.ClusterRoleBinding"}, rbacFinalizerTestRemaining(t, cl),
		"the namespaced RBAC objects are deleted, the cluster-scoped ones are left alone")
}

// TestFinalizeCollector_ClusterAndNamespacedRBAC checks that an operator that may create both
// cluster-scoped and namespaced RBAC objects finalizes all four types of a collector.
func TestFinalizeCollector_ClusterAndNamespacedRBAC(t *testing.T) {
	instance := v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "ns-a"}}
	var listed []string
	cl := rbacFinalizerTestClient(instance, true, &listed)
	cfg := config.New()
	cfg.Internal.CreateNamespacedRBACPermissions = rbac.Available
	cfg.Internal.CreateClusterRBACPermissions = rbac.Available
	r := &OpenTelemetryCollectorReconciler{Client: cl, log: logr.Discard(), config: cfg}

	err := r.finalizeCollector(t.Context(), manifests.Params{OtelCol: instance, Config: cfg})

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"*v1.ClusterRoleList", "*v1.ClusterRoleBindingList", "*v1.RoleList", "*v1.RoleBindingList"}, listed)
	assert.Empty(t, rbacFinalizerTestRemaining(t, cl), "every RBAC object of the collector is deleted")
}

// TestFinalizeCollector_ClusterRBACOnly checks that an operator that may create cluster-scoped
// RBAC objects but not namespaced ones lists and deletes only the cluster-scoped ones.
func TestFinalizeCollector_ClusterRBACOnly(t *testing.T) {
	instance := v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "ns-a"}}
	var listed []string
	cl := rbacFinalizerTestClient(instance, true, &listed)
	cfg := config.New()
	cfg.Internal.CreateNamespacedRBACPermissions = rbac.NotAvailable
	cfg.Internal.CreateClusterRBACPermissions = rbac.Available
	r := &OpenTelemetryCollectorReconciler{Client: cl, log: logr.Discard(), config: cfg}

	err := r.finalizeCollector(t.Context(), manifests.Params{OtelCol: instance, Config: cfg})

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"*v1.ClusterRoleList", "*v1.ClusterRoleBindingList"}, listed)
	assert.Equal(t, []string{"*v1.Role", "*v1.RoleBinding"}, rbacFinalizerTestRemaining(t, cl))
}
