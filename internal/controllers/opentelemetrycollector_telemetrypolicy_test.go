// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	colfg "go.opentelemetry.io/collector/featuregate"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

func TestGetParams_TelemetryPolicies(t *testing.T) {
	setGate := func(t *testing.T, enabled bool) {
		t.Helper()
		previous := featuregate.EnableTelemetryPolicy.IsEnabled()
		require.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryPolicy.ID(), enabled))
		t.Cleanup(func() {
			assert.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryPolicy.ID(), previous))
		})
	}
	policy := func(name, namespace string) *v1alpha1.TelemetryPolicy {
		return &v1alpha1.TelemetryPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: v1alpha1.TelemetryPolicySpec{
				TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "gw"}},
				Policy:     v1alpha1.PolicySpec{ID: name, Name: name, Trace: &v1alpha1.TraceTarget{}},
			},
		}
	}
	instance := v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "ns-a"}}
	reconciler := func(cl client.Client) *OpenTelemetryCollectorReconciler {
		return &OpenTelemetryCollectorReconciler{Client: cl, log: logr.Discard()}
	}
	objects := []client.Object{policy("same-namespace", "ns-a"), policy("other-namespace", "ns-b")}

	t.Run("gate enabled lists the policies in the collector's namespace", func(t *testing.T) {
		setGate(t, true)
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).WithObjects(objects...).Build()

		params, err := reconciler(cl).GetParams(t.Context(), instance)

		require.NoError(t, err)
		require.Len(t, params.TelemetryPolicies, 1)
		assert.Equal(t, "same-namespace", params.TelemetryPolicies[0].Name)
	})

	t.Run("gate disabled lists nothing", func(t *testing.T) {
		setGate(t, false)
		listed := false
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).WithObjects(objects...).
			WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*v1alpha1.TelemetryPolicyList); ok {
					listed = true
				}
				return c.List(ctx, list, opts...)
			}}).Build()

		params, err := reconciler(cl).GetParams(t.Context(), instance)

		require.NoError(t, err)
		assert.Empty(t, params.TelemetryPolicies)
		assert.False(t, listed)
	})

	t.Run("a collector being deleted does not list policies", func(t *testing.T) {
		setGate(t, true)
		listed := false
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).
			WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*v1alpha1.TelemetryPolicyList); ok {
					listed = true
					return errors.New("list failed")
				}
				return c.List(ctx, list, opts...)
			}}).Build()
		deleting := *instance.DeepCopy()
		now := metav1.Now()
		deleting.DeletionTimestamp = &now

		params, err := reconciler(cl).GetParams(t.Context(), deleting)

		require.NoError(t, err)
		assert.Empty(t, params.TelemetryPolicies)
		assert.False(t, listed)
	})

	t.Run("a list error fails GetParams", func(t *testing.T) {
		setGate(t, true)
		listErr := errors.New("list failed")
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).
			WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*v1alpha1.TelemetryPolicyList); ok {
					return listErr
				}
				return c.List(ctx, list, opts...)
			}}).Build()

		_, err := reconciler(cl).GetParams(t.Context(), instance)

		require.ErrorIs(t, err, listErr)
	})
}
