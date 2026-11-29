// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
	"github.com/open-telemetry/opentelemetry-operator/internal/controllers"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
)

const advisorTestImage = "registry.example/telemetry-advisor:test"

func TestTelemetryAdvisorReconciler_CreatesWorkload(t *testing.T) {
	ns := startTelemetryAdvisorManager(t)
	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))
	advisor := newAdvisorTestAdvisor("advisor", ns, nil)
	createForTest(t, advisor)
	current := &v1alpha1.TelemetryAdvisor{}
	require.NoError(t, k8sClient.Get(t.Context(), client.ObjectKeyFromObject(advisor), current))

	name := naming.TelemetryAdvisor("advisor")
	objects := []client.Object{&appsv1.Deployment{}, &corev1.Service{}, &corev1.ServiceAccount{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		for _, obj := range objects {
			if !assert.NoError(c, k8sClient.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, obj), "%T", obj) {
				continue
			}
			owner := metav1.GetControllerOf(obj)
			if assert.NotNil(c, owner, "%T has no controller owner", obj) {
				assert.Equal(c, "TelemetryAdvisor", owner.Kind)
				assert.Equal(c, current.UID, owner.UID)
			}
		}
	}, policyTestTimeout, policyTestInterval)

	deployment := objects[0].(*appsv1.Deployment)
	assert.Equal(t, advisorTestImage, deployment.Spec.Template.Spec.Containers[0].Image)
	service := objects[1].(*corev1.Service)
	require.Len(t, service.Spec.Ports, 1)
	assert.Equal(t, int32(4317), service.Spec.Ports[0].Port)

	got := requireAdvisorStatus(t, advisor, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assert.Equal(c, []v1alpha1.AdvisorCollectorStatus{{Name: "gw"}}, a.Status.Collectors)
		// envtest runs no Deployment controller, so the Deployment never becomes available.
		assertAdvisorReady(c, a, metav1.ConditionFalse, "DeploymentUnavailable")
	})

	// The advisor's status write requeues it, and so does each write to an object it owns; the
	// requeues settle because neither an unchanged status nor an unchanged object is written again.
	watched := append([]client.Object{&v1alpha1.TelemetryAdvisor{ObjectMeta: metav1.ObjectMeta{Name: "advisor"}}}, objects...)
	resourceVersions := func() (map[string]string, error) {
		versions := map[string]string{}
		for _, obj := range watched {
			key := client.ObjectKey{Namespace: ns, Name: obj.GetName()}
			if err := k8sClient.Get(context.Background(), key, obj); err != nil {
				return nil, err
			}
			versions[fmt.Sprintf("%T", obj)] = obj.GetResourceVersion()
		}
		return versions, nil
	}
	settled, err := resourceVersions()
	require.NoError(t, err)
	assert.Equal(t, got.ResourceVersion, settled["*v1alpha1.TelemetryAdvisor"])
	require.Never(t, func() bool {
		versions, err := resourceVersions()
		return err != nil || !assert.ObjectsAreEqual(settled, versions)
	}, 3*time.Second, policyTestInterval, "the advisor or an object it owns was written again")
}

func TestTelemetryAdvisorReconciler_ReadyWhenDeploymentAvailable(t *testing.T) {
	ns := startTelemetryAdvisorManager(t)
	advisor := newAdvisorTestAdvisor("advisor", ns, nil)
	createForTest(t, advisor)
	requireAdvisorStatus(t, advisor, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assertAdvisorReady(c, a, metav1.ConditionFalse, "DeploymentUnavailable")
	})

	// Stand in for the Deployment controller.
	key := client.ObjectKey{Namespace: ns, Name: naming.TelemetryAdvisor("advisor")}
	require.NoError(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
		deployment := &appsv1.Deployment{}
		if err := k8sClient.Get(t.Context(), key, deployment); err != nil {
			return err
		}
		deployment.Status.Replicas = 1
		deployment.Status.ReadyReplicas = 1
		deployment.Status.AvailableReplicas = 1
		deployment.Status.Conditions = []appsv1.DeploymentCondition{{
			Type:   appsv1.DeploymentAvailable,
			Status: corev1.ConditionTrue,
			Reason: "MinimumReplicasAvailable",
		}}
		return k8sClient.Status().Update(t.Context(), deployment)
	}))

	requireAdvisorStatus(t, advisor, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assertAdvisorReady(c, a, metav1.ConditionTrue, "DeploymentAvailable")
	})
}

func TestTelemetryAdvisorReconciler_Conflict(t *testing.T) {
	ns := startTelemetryAdvisorManager(t)
	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))
	first := newAdvisorTestAdvisor("first", ns, nil)
	createForTest(t, first)
	requireAdvisorStatus(t, first, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assert.Equal(c, []v1alpha1.AdvisorCollectorStatus{{Name: "gw"}}, a.Status.Collectors)
	})

	second := newAdvisorTestAdvisor("second", ns, nil)
	createForTest(t, second)

	requireAdvisorStatus(t, first, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assert.Equal(c, []v1alpha1.AdvisorCollectorStatus{{Name: "gw", Conflict: "second"}}, a.Status.Collectors)
	})
	requireAdvisorStatus(t, second, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assert.Equal(c, []v1alpha1.AdvisorCollectorStatus{{Name: "gw", Conflict: "first"}}, a.Status.Collectors)
	})

	require.NoError(t, k8sClient.Delete(t.Context(), second))

	requireAdvisorStatus(t, first, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assert.Equal(c, []v1alpha1.AdvisorCollectorStatus{{Name: "gw"}}, a.Status.Collectors)
	})
}

func TestTelemetryAdvisorReconciler_MembershipKeepsWorkloadFields(t *testing.T) {
	ns := startTelemetryAdvisorManager(t)
	teamA := map[string]string{"team": "a"}
	gwA := newPolicyTestCollector("gw-a", ns, "logs")
	gwA.Labels = teamA
	createForTest(t, gwA)
	advisor := newAdvisorTestAdvisor("advisor", ns, &metav1.LabelSelector{MatchLabels: teamA})
	createForTest(t, advisor)
	requireAdvisorStatus(t, advisor, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assert.Equal(c, []v1alpha1.AdvisorCollectorStatus{{Name: "gw-a"}}, a.Status.Collectors)
	})

	// Stand in for the advisor workload, which writes the analysis fields of each entry.
	analyzed := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
	require.NoError(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &v1alpha1.TelemetryAdvisor{}
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(advisor), current); err != nil {
			return err
		}
		current.Status.Collectors[0].Findings = 3
		current.Status.Collectors[0].RecordsSampled = 1000
		current.Status.Collectors[0].LastAnalysis = analyzed
		return k8sClient.Status().Update(t.Context(), current)
	}))

	gwB := newPolicyTestCollector("gw-b", ns, "logs")
	gwB.Labels = teamA
	createForTest(t, gwB)

	requireAdvisorStatus(t, advisor, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		if !assert.Len(c, a.Status.Collectors, 2) {
			return
		}
		kept := a.Status.Collectors[0]
		assert.Equal(c, "gw-a", kept.Name)
		assert.Equal(c, int32(3), kept.Findings)
		assert.Equal(c, int64(1000), kept.RecordsSampled)
		assert.True(c, analyzed.Equal(&kept.LastAnalysis), "lastAnalysis %v", kept.LastAnalysis)
		assert.Equal(c, v1alpha1.AdvisorCollectorStatus{Name: "gw-b"}, a.Status.Collectors[1])
	})

	// A relabelled collector leaves the advisor.
	require.NoError(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1beta1.OpenTelemetryCollector{}
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(gwA), latest); err != nil {
			return err
		}
		latest.Labels = map[string]string{"team": "b"}
		return k8sClient.Update(t.Context(), latest)
	}))

	requireAdvisorStatus(t, advisor, func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor) {
		assert.Equal(c, []v1alpha1.AdvisorCollectorStatus{{Name: "gw-b"}}, a.Status.Collectors)
	})
}

func TestTelemetryAdvisorReconciler_ModelSecretInRole(t *testing.T) {
	ns := startTelemetryAdvisorManager(t)
	advisor := newAdvisorTestAdvisor("advisor", ns, nil)
	advisor.Spec.Model = &v1alpha1.AdvisorModel{Endpoint: "https://models.example/v1", CredentialsSecret: "model-key"}
	createForTest(t, advisor)

	key := client.ObjectKey{Namespace: ns, Name: naming.TelemetryAdvisor("advisor")}
	requireRole := func(check func(c *assert.CollectT, secretRules []rbacv1.PolicyRule)) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			role := &rbacv1.Role{}
			if !assert.NoError(c, k8sClient.Get(context.Background(), key, role)) {
				return
			}
			var secretRules []rbacv1.PolicyRule
			for _, rule := range role.Rules {
				for _, resource := range rule.Resources {
					if resource == "secrets" {
						secretRules = append(secretRules, rule)
					}
				}
			}
			check(c, secretRules)
		}, policyTestTimeout, policyTestInterval)
	}
	requireRole(func(c *assert.CollectT, secretRules []rbacv1.PolicyRule) {
		if assert.Len(c, secretRules, 1) {
			assert.Equal(c, []string{"model-key"}, secretRules[0].ResourceNames)
			assert.Equal(c, []string{"get"}, secretRules[0].Verbs)
		}
	})

	require.NoError(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &v1alpha1.TelemetryAdvisor{}
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(advisor), current); err != nil {
			return err
		}
		current.Spec.Model = nil
		return k8sClient.Update(t.Context(), current)
	}))

	requireRole(func(c *assert.CollectT, secretRules []rbacv1.PolicyRule) {
		assert.Empty(c, secretRules)
	})
}

// startTelemetryAdvisorManager starts a manager that runs the TelemetryAdvisor reconciler, as the
// operator does with the operator.telemetryadvisor feature gate enabled, which only gates its
// registration. The manager only sees a new namespace, whose name it returns. It stops when the
// test ends.
func startTelemetryAdvisorManager(t *testing.T) string {
	t.Helper()
	ns, err := createRandomNamespace(t.Context(), k8sClient)
	require.NoError(t, err)

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                 testScheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		Cache:                  cache.Options{DefaultNamespaces: map[string]cache.Config{ns.Name: {}}},
		// Every test starts a manager with controllers of the same names.
		Controller: ctrlconfig.Controller{SkipNameValidation: new(true)},
	})
	require.NoError(t, err)
	cfg := config.New()
	cfg.TelemetryAdvisorImage = advisorTestImage
	require.NoError(t, controllers.NewTelemetryAdvisorReconciler(mgr.GetClient(), testScheme, cfg, logger).SetupWithManager(mgr))

	mgrCtx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- mgr.Start(mgrCtx)
	}()
	t.Cleanup(func() {
		stop()
		assert.NoError(t, <-done)
	})
	return ns.Name
}

// newAdvisorTestAdvisor returns an advisor in namespace that selects collectors with selector.
func newAdvisorTestAdvisor(name, namespace string, selector *metav1.LabelSelector) *v1alpha1.TelemetryAdvisor {
	return &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       v1alpha1.TelemetryAdvisorSpec{Selector: selector},
	}
}

// requireAdvisorStatus waits until check passes for the advisor read from the API server, and
// returns that advisor.
func requireAdvisorStatus(t *testing.T, advisor *v1alpha1.TelemetryAdvisor, check func(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor)) *v1alpha1.TelemetryAdvisor {
	t.Helper()
	got := &v1alpha1.TelemetryAdvisor{}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		current := &v1alpha1.TelemetryAdvisor{}
		if !assert.NoError(c, k8sClient.Get(context.Background(), client.ObjectKeyFromObject(advisor), current)) {
			return
		}
		check(c, current)
		got = current
	}, policyTestTimeout, policyTestInterval)
	return got
}

// assertAdvisorReady asserts that the advisor has a Ready condition with status and reason,
// observed at the advisor's generation.
func assertAdvisorReady(c *assert.CollectT, a *v1alpha1.TelemetryAdvisor, status metav1.ConditionStatus, reason string) {
	condition := meta.FindStatusCondition(a.Status.Conditions, "Ready")
	if !assert.NotNil(c, condition, "no Ready condition") {
		return
	}
	assert.Equal(c, status, condition.Status)
	assert.Equal(c, reason, condition.Reason)
	assert.Equal(c, a.Generation, condition.ObservedGeneration)
}
