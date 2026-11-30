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
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	autodetectcollector "github.com/open-telemetry/opentelemetry-operator/internal/autodetect/collector"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/rbac"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

func setTelemetryAdvisorGate(t *testing.T, enabled bool) {
	t.Helper()
	previous := featuregate.EnableTelemetryAdvisor.IsEnabled()
	require.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryAdvisor.ID(), enabled))
	t.Cleanup(func() {
		assert.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryAdvisor.ID(), previous))
	})
}

func TestGetParams_TelemetryAdvisor(t *testing.T) {
	advisor := func(name, namespace string, selector *metav1.LabelSelector) *v1alpha1.TelemetryAdvisor {
		return &v1alpha1.TelemetryAdvisor{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec:       v1alpha1.TelemetryAdvisorSpec{Selector: selector},
		}
	}
	instance := v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{
		Name:      "gw",
		Namespace: "ns-a",
		Labels:    map[string]string{"tier": "gateway"},
	}}
	// The operator runs the TelemetryAdvisor controller with this configuration and the gate.
	cfg := config.New()
	cfg.CollectorAvailability = autodetectcollector.Available
	cfg.Internal.CreateNamespacedRBACPermissions = rbac.Available
	reconciler := func(cl client.Client) *OpenTelemetryCollectorReconciler {
		return &OpenTelemetryCollectorReconciler{Client: cl, log: logr.Discard(), config: cfg}
	}
	countAdvisorLists := func(listed *bool, err error) interceptor.Funcs {
		return interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*v1alpha1.TelemetryAdvisorList); ok {
				*listed = true
				if err != nil {
					return err
				}
			}
			return c.List(ctx, list, opts...)
		}}
	}

	t.Run("gate enabled sets the advisor that selects the collector", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).WithObjects(
			advisor("owner", "ns-a", &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "gateway"}}),
			advisor("agents", "ns-a", &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "agent"}}),
			advisor("other-namespace", "ns-b", nil),
		).Build()

		params, err := reconciler(cl).GetParams(t.Context(), instance)

		require.NoError(t, err)
		require.NotNil(t, params.TelemetryAdvisor)
		assert.Equal(t, "owner", params.TelemetryAdvisor.Name)
	})

	t.Run("two advisors selecting the collector set none", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).WithObjects(
			advisor("first", "ns-a", nil),
			advisor("second", "ns-a", &metav1.LabelSelector{}),
		).Build()

		params, err := reconciler(cl).GetParams(t.Context(), instance)

		require.NoError(t, err)
		assert.Nil(t, params.TelemetryAdvisor)
	})

	t.Run("gate disabled lists nothing", func(t *testing.T) {
		setTelemetryAdvisorGate(t, false)
		listed := false
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).
			WithObjects(advisor("owner", "ns-a", nil)).
			WithInterceptorFuncs(countAdvisorLists(&listed, nil)).Build()

		params, err := reconciler(cl).GetParams(t.Context(), instance)

		require.NoError(t, err)
		assert.Nil(t, params.TelemetryAdvisor)
		assert.False(t, listed)
	})

	t.Run("an operator that cannot manage Roles lists nothing", func(t *testing.T) {
		// The TelemetryAdvisor controller does not run, so no advisor Service exists to tap
		// toward (R47).
		setTelemetryAdvisorGate(t, true)
		listed := false
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).
			WithObjects(advisor("owner", "ns-a", nil)).
			WithInterceptorFuncs(countAdvisorLists(&listed, nil)).Build()
		r := reconciler(cl)
		r.config.Internal.CreateNamespacedRBACPermissions = rbac.NotAvailable

		params, err := r.GetParams(t.Context(), instance)

		require.NoError(t, err)
		assert.Nil(t, params.TelemetryAdvisor)
		assert.False(t, listed)
	})

	t.Run("a collector being deleted does not list advisors", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		listed := false
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).
			WithInterceptorFuncs(countAdvisorLists(&listed, errors.New("list failed"))).Build()
		deleting := *instance.DeepCopy()
		now := metav1.Now()
		deleting.DeletionTimestamp = &now

		params, err := reconciler(cl).GetParams(t.Context(), deleting)

		require.NoError(t, err)
		assert.Nil(t, params.TelemetryAdvisor)
		assert.False(t, listed)
	})

	t.Run("a list error fails GetParams", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		listErr := errors.New("list failed")
		listed := false
		cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).
			WithInterceptorFuncs(countAdvisorLists(&listed, listErr)).Build()

		_, err := reconciler(cl).GetParams(t.Context(), instance)

		require.ErrorIs(t, err, listErr)
	})
}

func TestCollectorsInNamespace_TelemetryAdvisor(t *testing.T) {
	collector := func(name, namespace string) *v1beta1.OpenTelemetryCollector {
		return &v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	}
	cl := fake.NewClientBuilder().WithScheme(reconcilerTestScheme).WithObjects(
		collector("gw", "ns-a"),
		collector("agent", "ns-a"),
		collector("elsewhere", "ns-b"),
	).Build()
	r := &OpenTelemetryCollectorReconciler{Client: cl, log: logr.Discard()}
	// An advisor that selects no collector still requeues them all: one it selected before
	// may need its tap removed.
	advisor := &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: "advisor", Namespace: "ns-a"},
		Spec: v1alpha1.TelemetryAdvisorSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "none"}},
		},
	}

	requests := r.collectorsInNamespace(t.Context(), advisor)

	assert.ElementsMatch(t, []reconcile.Request{
		{NamespacedName: client.ObjectKey{Name: "gw", Namespace: "ns-a"}},
		{NamespacedName: client.ObjectKey{Name: "agent", Namespace: "ns-a"}},
	}, requests)
}

// TestAdvisorsEnabled covers the predicate on which the collector controller watches advisors and
// taps collectors: the gate alone is not enough.
func TestAdvisorsEnabled(t *testing.T) {
	reconciler := func(rbacAvailability rbac.Availability) *OpenTelemetryCollectorReconciler {
		cfg := config.New()
		cfg.CollectorAvailability = autodetectcollector.Available
		cfg.Internal.CreateNamespacedRBACPermissions = rbacAvailability
		return &OpenTelemetryCollectorReconciler{log: logr.Discard(), config: cfg}
	}

	t.Run("gate disabled", func(t *testing.T) {
		setTelemetryAdvisorGate(t, false)
		assert.False(t, reconciler(rbac.Available).advisorsEnabled())
	})
	t.Run("gate enabled, but the operator cannot manage Roles", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		assert.False(t, reconciler(rbac.NotAvailable).advisorsEnabled())
	})
	t.Run("gate enabled and the operator runs the advisor controller", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		assert.True(t, reconciler(rbac.Available).advisorsEnabled())
	})
}

func TestTelemetryAdvisorWatchPredicate(t *testing.T) {
	advisor := func(generation int64, collectors int) *v1alpha1.TelemetryAdvisor {
		a := &v1alpha1.TelemetryAdvisor{ObjectMeta: metav1.ObjectMeta{
			Name: "advisor", Namespace: "ns-a", Generation: generation,
		}}
		for range collectors {
			a.Status.Collectors = append(a.Status.Collectors, v1alpha1.AdvisorCollectorStatus{Name: "gw"})
		}
		return a
	}

	assert.True(t, telemetryAdvisorWatchPredicate.Create(event.CreateEvent{Object: advisor(1, 0)}))
	assert.True(t, telemetryAdvisorWatchPredicate.Delete(event.DeleteEvent{Object: advisor(1, 0)}))
	assert.True(t, telemetryAdvisorWatchPredicate.Update(event.UpdateEvent{ObjectOld: advisor(1, 0), ObjectNew: advisor(2, 0)}),
		"a spec change requeues the collectors")
	assert.False(t, telemetryAdvisorWatchPredicate.Update(event.UpdateEvent{ObjectOld: advisor(1, 0), ObjectNew: advisor(1, 1)}),
		"a status write does not requeue the collectors")
}
