// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	autodetectcollector "github.com/open-telemetry/opentelemetry-operator/internal/autodetect/collector"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/rbac"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
)

func TestAdvisorCollectorMembers(t *testing.T) {
	advisor := func(name, namespace string, selector *metav1.LabelSelector) v1alpha1.TelemetryAdvisor {
		return v1alpha1.TelemetryAdvisor{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec:       v1alpha1.TelemetryAdvisorSpec{Selector: selector},
		}
	}
	collector := func(name, namespace, tier string) v1beta1.OpenTelemetryCollector {
		return v1beta1.OpenTelemetryCollector{ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"tier": tier},
		}}
	}
	gateways := &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "gateway"}}

	deleting := collector("deleting", "ns-a", "gateway")
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	deleting.Finalizers = []string{"example.com/finalizer"}
	collectors := []v1beta1.OpenTelemetryCollector{
		collector("gw", "ns-a", "gateway"),
		collector("agent", "ns-a", "agent"),
		deleting,
		collector("gw", "ns-b", "gateway"),
	}

	t.Run("one advisor", func(t *testing.T) {
		all := advisor("all", "ns-a", nil)
		members := advisorCollectorMembers(all, []v1alpha1.TelemetryAdvisor{all}, collectors)
		assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{{Name: "agent"}, {Name: "gw"}}, members)
	})

	t.Run("conflict names the other advisors only", func(t *testing.T) {
		all := advisor("all", "ns-a", nil)
		gw := advisor("gateways", "ns-a", gateways)
		elsewhere := advisor("elsewhere", "ns-b", nil)
		advisors := []v1alpha1.TelemetryAdvisor{all, gw, elsewhere}

		assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{
			{Name: "agent"},
			{Name: "gw", Conflict: "gateways"},
		}, advisorCollectorMembers(all, advisors, collectors))
		assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{
			{Name: "gw", Conflict: "all"},
		}, advisorCollectorMembers(gw, advisors, collectors))
		assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{
			{Name: "gw"},
		}, advisorCollectorMembers(elsewhere, advisors, collectors))
	})

	t.Run("three advisors", func(t *testing.T) {
		a := advisor("a", "ns-a", gateways)
		b := advisor("b", "ns-a", gateways)
		c := advisor("c", "ns-a", gateways)
		advisors := []v1alpha1.TelemetryAdvisor{c, a, b}

		assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{{Name: "gw", Conflict: "a,c"}}, advisorCollectorMembers(b, advisors, collectors))
	})

	t.Run("selects nothing", func(t *testing.T) {
		none := advisor("none", "ns-a", &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "missing"}})
		assert.Empty(t, advisorCollectorMembers(none, []v1alpha1.TelemetryAdvisor{none}, collectors))
	})
}

func TestMergeAdvisorCollectors_PreservesWorkloadFields(t *testing.T) {
	analyzed := metav1.NewTime(time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC))
	existing := []v1alpha1.AdvisorCollectorStatus{
		{Name: "gone", Findings: 1, RecordsSampled: 10},
		{Name: "gw", Conflict: "stale", Findings: 3, RecordsSampled: 1000, LastAnalysis: analyzed},
	}
	members := []v1alpha1.AdvisorCollectorStatus{
		{Name: "agent"},
		{Name: "gw", Conflict: "other"},
	}

	merged := mergeAdvisorCollectors(existing, members)

	assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{
		{Name: "agent"},
		{Name: "gw", Conflict: "other", Findings: 3, RecordsSampled: 1000, LastAnalysis: analyzed},
	}, merged)
	assert.Equal(t, "stale", existing[1].Conflict, "the input is not modified")
}

func TestMergeAdvisorCollectors_ClearsConflict(t *testing.T) {
	existing := []v1alpha1.AdvisorCollectorStatus{{Name: "gw", Conflict: "other", Findings: 2}}

	merged := mergeAdvisorCollectors(existing, []v1alpha1.AdvisorCollectorStatus{{Name: "gw"}})

	assert.Equal(t, []v1alpha1.AdvisorCollectorStatus{{Name: "gw", Findings: 2}}, merged)
}

func TestAdvisorReadyCondition(t *testing.T) {
	deployment := func(available corev1.ConditionStatus) *appsv1.Deployment {
		return &appsv1.Deployment{Status: appsv1.DeploymentStatus{Conditions: []appsv1.DeploymentCondition{
			{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionTrue},
			{Type: appsv1.DeploymentAvailable, Status: available},
		}}}
	}

	for _, tc := range []struct {
		name       string
		deployment *appsv1.Deployment
		applyErr   error
		status     metav1.ConditionStatus
		reason     string
	}{
		{name: "available", deployment: deployment(corev1.ConditionTrue), status: metav1.ConditionTrue, reason: "DeploymentAvailable"},
		{name: "not available", deployment: deployment(corev1.ConditionFalse), status: metav1.ConditionFalse, reason: "DeploymentUnavailable"},
		{name: "no condition yet", deployment: &appsv1.Deployment{}, status: metav1.ConditionFalse, reason: "DeploymentUnavailable"},
		{name: "no deployment", status: metav1.ConditionFalse, reason: "DeploymentUnavailable"},
		{name: "apply failed", deployment: deployment(corev1.ConditionTrue), applyErr: errors.New("boom"), status: metav1.ConditionFalse, reason: "ReconcileFailed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			condition := advisorReadyCondition(tc.deployment, tc.applyErr)
			assert.Equal(t, "Ready", condition.Type)
			assert.Equal(t, tc.status, condition.Status)
			assert.Equal(t, tc.reason, condition.Reason)
			assert.NotEmpty(t, condition.Message)
			if tc.applyErr != nil {
				assert.Contains(t, condition.Message, "boom")
			}
		})
	}
}

// TestTelemetryAdvisorUpdateStatus_RetriesOnConflict checks that a status write that loses a
// race with the workload reads the advisor again and keeps the workload's fields.
func TestTelemetryAdvisorUpdateStatus_RetriesOnConflict(t *testing.T) {
	advisor := &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: "advisor", Namespace: "ns-a", Generation: 4},
		Status: v1alpha1.TelemetryAdvisorStatus{
			Collectors: []v1alpha1.AdvisorCollectorStatus{{Name: "gw"}},
		},
	}
	analyzed := metav1.NewTime(time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC))
	conflicts := 0
	cl := fake.NewClientBuilder().
		WithScheme(reconcilerTestScheme).
		WithObjects(advisor).
		WithStatusSubresource(&v1alpha1.TelemetryAdvisor{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, subResource string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if conflicts == 0 {
					conflicts++
					// The workload writes its fields first.
					workload := &v1alpha1.TelemetryAdvisor{}
					require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(obj), workload))
					workload.Status.Collectors[0].Findings = 3
					workload.Status.Collectors[0].RecordsSampled = 1000
					workload.Status.Collectors[0].LastAnalysis = analyzed
					require.NoError(t, c.Status().Update(ctx, workload))
					return apierrors.NewConflict(schema.GroupResource{Group: "opentelemetry.io", Resource: "telemetryadvisors"}, obj.GetName(), errors.New("modified"))
				}
				return c.SubResource(subResource).Update(ctx, obj, opts...)
			},
		}).
		Build()
	r := NewTelemetryAdvisorReconciler(cl, reconcilerTestScheme, config.New(), logr.Discard())

	members := []v1alpha1.AdvisorCollectorStatus{{Name: "agent"}, {Name: "gw", Conflict: "other"}}
	conditions := []metav1.Condition{advisorReadyCondition(nil, nil)}
	require.NoError(t, r.updateStatus(t.Context(), client.ObjectKeyFromObject(advisor), members, conditions, nil))

	got := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(advisor), got))
	assert.Equal(t, 1, conflicts)
	require.Len(t, got.Status.Collectors, 2)
	assert.Equal(t, v1alpha1.AdvisorCollectorStatus{Name: "agent"}, got.Status.Collectors[0])
	assert.Equal(t, "gw", got.Status.Collectors[1].Name)
	assert.Equal(t, "other", got.Status.Collectors[1].Conflict)
	assert.Equal(t, int32(3), got.Status.Collectors[1].Findings)
	assert.Equal(t, int64(1000), got.Status.Collectors[1].RecordsSampled)
	assert.True(t, analyzed.Equal(&got.Status.Collectors[1].LastAnalysis))
	condition := meta.FindStatusCondition(got.Status.Conditions, "Ready")
	require.NotNil(t, condition)
	assert.Equal(t, int64(4), condition.ObservedGeneration)
}

// TestTelemetryAdvisorUpdateStatus_SkipsUnchanged checks that an unchanged status is not written
// again, so status writes do not requeue the collectors the advisor selects for nothing.
func TestTelemetryAdvisorUpdateStatus_SkipsUnchanged(t *testing.T) {
	advisor := &v1alpha1.TelemetryAdvisor{ObjectMeta: metav1.ObjectMeta{Name: "advisor", Namespace: "ns-a"}}
	writes := 0
	cl := fake.NewClientBuilder().
		WithScheme(reconcilerTestScheme).
		WithObjects(advisor).
		WithStatusSubresource(&v1alpha1.TelemetryAdvisor{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, subResource string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				writes++
				return c.SubResource(subResource).Update(ctx, obj, opts...)
			},
		}).
		Build()
	r := NewTelemetryAdvisorReconciler(cl, reconcilerTestScheme, config.New(), logr.Discard())
	members := []v1alpha1.AdvisorCollectorStatus{{Name: "gw"}}

	conditions := []metav1.Condition{advisorReadyCondition(nil, nil)}
	require.NoError(t, r.updateStatus(t.Context(), client.ObjectKeyFromObject(advisor), members, conditions, nil))
	require.NoError(t, r.updateStatus(t.Context(), client.ObjectKeyFromObject(advisor), members, conditions, nil))

	assert.Equal(t, 1, writes)
}

func TestTelemetryAdvisorUpdateStatus_RemovesConditions(t *testing.T) {
	advisor := &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: "advisor", Namespace: "ns-a"},
		Status: v1alpha1.TelemetryAdvisorStatus{Conditions: []metav1.Condition{{
			Type: "ModelReady", Status: metav1.ConditionTrue, Reason: "CredentialsLabelled", LastTransitionTime: metav1.Now(),
		}}},
	}
	cl := fake.NewClientBuilder().
		WithScheme(reconcilerTestScheme).
		WithObjects(advisor).
		WithStatusSubresource(&v1alpha1.TelemetryAdvisor{}).
		Build()
	r := NewTelemetryAdvisorReconciler(cl, reconcilerTestScheme, config.New(), logr.Discard())

	conditions := []metav1.Condition{advisorReadyCondition(nil, nil)}
	require.NoError(t, r.updateStatus(t.Context(), client.ObjectKeyFromObject(advisor), nil, conditions, []string{"ModelReady"}))

	got := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(advisor), got))
	assert.Nil(t, meta.FindStatusCondition(got.Status.Conditions, "ModelReady"))
	assert.NotNil(t, meta.FindStatusCondition(got.Status.Conditions, "Ready"))
}

func TestModelReadyCondition(t *testing.T) {
	advisor := v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: "advisor", Namespace: "ns-a"},
		Spec: v1alpha1.TelemetryAdvisorSpec{Model: &v1alpha1.AdvisorModel{
			Endpoint:          "https://models.example/v1",
			CredentialsSecret: "model-key",
		}},
	}
	secret := func(labels map[string]string) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: "model-key", Namespace: "ns-a", Labels: labels}}
	}

	for _, tc := range []struct {
		name    string
		secret  *metav1.PartialObjectMetadata
		allowed bool
		status  metav1.ConditionStatus
		reason  string
		message string
	}{
		{name: "missing", status: metav1.ConditionFalse, reason: "CredentialsNotLabelled", message: "does not exist"},
		{name: "unlabeled", secret: secret(nil), status: metav1.ConditionFalse, reason: "CredentialsNotLabelled", message: "opentelemetry.io/telemetry-advisor=advisor"},
		{name: "labeled for another advisor", secret: secret(map[string]string{"opentelemetry.io/telemetry-advisor": "other"}), status: metav1.ConditionFalse, reason: "CredentialsNotLabelled", message: "opentelemetry.io/telemetry-advisor=advisor"},
		{name: "labeled for this advisor", secret: secret(map[string]string{"opentelemetry.io/telemetry-advisor": "advisor"}), allowed: true, status: metav1.ConditionTrue, reason: "CredentialsLabelled", message: "model-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowed, condition := modelReadyCondition(advisor, tc.secret)
			assert.Equal(t, tc.allowed, allowed)
			assert.Equal(t, "ModelReady", condition.Type)
			assert.Equal(t, tc.status, condition.Status)
			assert.Equal(t, tc.reason, condition.Reason)
			assert.Contains(t, condition.Message, tc.message)
		})
	}
}

func TestTelemetryAdvisorControllerEnabled(t *testing.T) {
	usable := func() config.Config {
		cfg := config.New()
		cfg.CollectorAvailability = autodetectcollector.Available
		cfg.Internal.CreateNamespacedRBACPermissions = rbac.Available
		return cfg
	}

	t.Run("gate disabled", func(t *testing.T) {
		setTelemetryAdvisorGate(t, false)
		enabled, reason := TelemetryAdvisorControllerEnabled(usable())
		assert.False(t, enabled)
		assert.Contains(t, reason, "disabled")
	})
	t.Run("no collector CRDs", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		cfg := usable()
		cfg.CollectorAvailability = autodetectcollector.NotAvailable
		enabled, reason := TelemetryAdvisorControllerEnabled(cfg)
		assert.False(t, enabled)
		assert.Contains(t, reason, "OpenTelemetryCollector CRDs")
	})
	t.Run("operator cannot manage Roles", func(t *testing.T) {
		// The controller owns Roles and RoleBindings: without list and watch on them its informers
		// never sync, and the manager, and so the operator, would exit.
		setTelemetryAdvisorGate(t, true)
		cfg := usable()
		cfg.Internal.CreateNamespacedRBACPermissions = rbac.NotAvailable
		enabled, reason := TelemetryAdvisorControllerEnabled(cfg)
		assert.False(t, enabled)
		assert.Contains(t, reason, "cannot manage Roles")
	})
	t.Run("enabled", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		enabled, reason := TelemetryAdvisorControllerEnabled(usable())
		assert.True(t, enabled)
		assert.Equal(t, "TelemetryAdvisor feature is enabled", reason)
	})
}
