// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	colfg "go.opentelemetry.io/collector/featuregate"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	"github.com/open-telemetry/opentelemetry-operator/internal/version"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

const (
	policyTestTimeout  = 30 * time.Second
	policyTestInterval = 250 * time.Millisecond
	// policyProcessorPrefix starts the ID of the processor a log policy that keeps no records renders to.
	policyProcessorPrefix = "filter/policy-"
)

func TestTelemetryPolicyReconciler_SetsAppliedTo(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))
	policy := newPolicyTestPolicy("drop-healthz", ns, "gw")
	createForTest(t, policy)

	got := requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Equal(c, []string{"gw"}, p.Status.AppliedTo)
		assertPolicyCondition(c, p, "Applied", metav1.ConditionTrue, "Applied")
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionFalse, "Applied")
	})

	// The policy's status write requeues the collector, and the collector's requeues the policy.
	// The requeues settle because an unchanged status is not written again.
	require.Never(t, func() bool {
		current := &v1alpha1.TelemetryPolicy{}
		if err := k8sClient.Get(context.Background(), client.ObjectKeyFromObject(policy), current); err != nil {
			return true
		}
		return current.ResourceVersion != got.ResourceVersion
	}, 3*time.Second, policyTestInterval, "the policy was written again")
}

func TestTelemetryPolicyReconciler_SkippedOnInvalidRegex(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))
	policy := newPolicyTestPolicy("bad-regex", ns, "gw")
	policy.Spec.Policy.Log.Match = []v1alpha1.Matcher{{LogField: "body", Regex: new("(")}}
	createForTest(t, policy)

	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Empty(c, p.Status.AppliedTo)
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionTrue, "Invalid")
		assertPolicyCondition(c, p, "Applied", metav1.ConditionFalse, "Invalid")
	})
}

func TestTelemetryPolicyReconciler_NoMatchingCollector(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))
	policy := newPolicyTestPolicy("no-collector", ns, "missing")
	createForTest(t, policy)

	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Empty(c, p.Status.AppliedTo)
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionTrue, "NoMatchingCollector")
		assertPolicyCondition(c, p, "Applied", metav1.ConditionFalse, "NoMatchingCollector")
	})
}

func TestTelemetryPolicyReconciler_Disabled(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))
	policy := newPolicyTestPolicy("disabled", ns, "gw")
	policy.Spec.Policy.Enabled = new(false)
	createForTest(t, policy)

	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Empty(c, p.Status.AppliedTo)
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionTrue, "Disabled")
		assertPolicyCondition(c, p, "Applied", metav1.ConditionFalse, "Disabled")
	})
}

func TestTelemetryPolicyReconciler_PartiallyApplied(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	team := map[string]string{"team": "a"}
	logs := newPolicyTestCollector("gw", ns, "logs")
	logs.Labels = team
	createForTest(t, logs)
	metrics := newPolicyTestCollector("metrics-only", ns, "metrics")
	metrics.Labels = team
	createForTest(t, metrics)
	policy := newPolicyTestPolicy("by-label", ns)
	policy.Spec.Selector = &metav1.LabelSelector{MatchLabels: team}
	createForTest(t, policy)

	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Equal(c, []string{"gw"}, p.Status.AppliedTo)
		applied := assertPolicyCondition(c, p, "Applied", metav1.ConditionTrue, "Applied")
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionFalse, "Applied")
		if applied != nil {
			assert.Contains(c, applied.Message, "metrics-only")
			assert.Contains(c, applied.Message, "NoMatchingPipeline")
		}
	})
}

func TestTelemetryPolicyReconciler_UnmanagedCollector(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))
	unmanaged := newPolicyTestCollector("frozen", ns, "logs")
	unmanaged.Spec.ManagementState = v1beta1.ManagementStateUnmanaged
	createForTest(t, unmanaged)
	onlyUnmanaged := newPolicyTestPolicy("only-unmanaged", ns, "frozen")
	createForTest(t, onlyUnmanaged)
	both := newPolicyTestPolicy("both", ns, "gw", "frozen")
	createForTest(t, both)

	requirePolicyStatus(t, onlyUnmanaged, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Empty(c, p.Status.AppliedTo)
		skipped := assertPolicyCondition(c, p, "Skipped", metav1.ConditionTrue, "Unmanaged")
		assertPolicyCondition(c, p, "Applied", metav1.ConditionFalse, "Unmanaged")
		if skipped != nil {
			assert.Contains(c, skipped.Message, "frozen (Unmanaged: collector is not managed by the operator)")
		}
	})
	requirePolicyStatus(t, both, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Equal(c, []string{"gw"}, p.Status.AppliedTo)
		applied := assertPolicyCondition(c, p, "Applied", metav1.ConditionTrue, "Applied")
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionFalse, "Applied")
		if applied != nil {
			assert.Contains(c, applied.Message, "frozen (Unmanaged: collector is not managed by the operator)")
		}
	})
}

func TestTelemetryPolicyReconciler_Retarget(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	a := newPolicyTestCollector("gw-a", ns, "logs")
	createForTest(t, a)
	b := newPolicyTestCollector("gw-b", ns, "logs")
	createForTest(t, b)
	policy := newPolicyTestPolicy("moving", ns, "gw-a")
	createForTest(t, policy)
	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Equal(c, []string{"gw-a"}, p.Status.AppliedTo)
		assertPolicyCondition(c, p, "Applied", metav1.ConditionTrue, "Applied")
	})
	requireCollectorConfigMap(t, a, func(c *assert.CollectT, data string) {
		assert.Contains(c, data, policyProcessorPrefix)
	})

	current := &v1alpha1.TelemetryPolicy{}
	require.NoError(t, k8sClient.Get(t.Context(), client.ObjectKeyFromObject(policy), current))
	patch := client.MergeFrom(current.DeepCopy())
	current.Spec.TargetRefs = []v1alpha1.TelemetryTargetRef{{Name: "gw-b"}}
	require.NoError(t, k8sClient.Patch(t.Context(), current, patch))

	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Equal(c, []string{"gw-b"}, p.Status.AppliedTo)
		assertPolicyCondition(c, p, "Applied", metav1.ConditionTrue, "Applied")
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionFalse, "Applied")
	})
	requireCollectorConfigMap(t, b, func(c *assert.CollectT, data string) {
		assert.Contains(c, data, policyProcessorPrefix)
	})
	requireCollectorConfigMap(t, a, func(c *assert.CollectT, data string) {
		assert.NotContains(c, data, policyProcessorPrefix)
	})
}

func TestTelemetryPolicyReconciler_AppliedWhenCollectorAppears(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	policy := newPolicyTestPolicy("before-collector", ns, "gw")
	createForTest(t, policy)
	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionTrue, "NoMatchingCollector")
	})

	createForTest(t, newPolicyTestCollector("gw", ns, "logs"))

	requirePolicyStatus(t, policy, func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy) {
		assert.Equal(c, []string{"gw"}, p.Status.AppliedTo)
		assertPolicyCondition(c, p, "Applied", metav1.ConditionTrue, "Applied")
		assertPolicyCondition(c, p, "Skipped", metav1.ConditionFalse, "Applied")
	})
}

func TestCollectorReconcile_RequeuedOnPolicyChange(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	collector := newPolicyTestCollector("gw", ns, "logs")
	createForTest(t, collector)
	initial := requireCollectorConfigMap(t, collector, func(c *assert.CollectT, data string) {
		assert.NotContains(c, data, policyProcessorPrefix)
	})
	waitForCollectorToSettle(t, collector)

	createForTest(t, newPolicyTestPolicy("drop-healthz", ns, "gw"))

	updated := requireCollectorConfigMap(t, collector, func(c *assert.CollectT, data string) {
		assert.Contains(c, data, policyProcessorPrefix)
	})
	assert.NotEqual(t, initial, updated, "the collector should use a new ConfigMap")
}

func TestCollectorReconcile_RequeuedOnPolicyDelete(t *testing.T) {
	ns := startTelemetryPolicyManager(t)
	collector := newPolicyTestCollector("gw", ns, "logs")
	createForTest(t, collector)
	policy := newPolicyTestPolicy("drop-healthz", ns, "gw")
	createForTest(t, policy)
	requireCollectorConfigMap(t, collector, func(c *assert.CollectT, data string) {
		assert.Contains(c, data, policyProcessorPrefix)
	})
	waitForCollectorToSettle(t, collector)

	require.NoError(t, k8sClient.Delete(t.Context(), policy))

	requireCollectorConfigMap(t, collector, func(c *assert.CollectT, data string) {
		assert.NotContains(c, data, policyProcessorPrefix)
	})
}

// startTelemetryPolicyManager enables the operator.telemetrypolicy feature gate and starts a
// manager that runs the collector controller and the TelemetryPolicy reconciler, as the operator
// does with the gate enabled. The manager only sees a new namespace, whose name it returns, so it
// leaves the objects of other tests alone. The manager stops, and then the gate is restored, when
// the test ends.
func startTelemetryPolicyManager(t *testing.T) string {
	t.Helper()
	previous := featuregate.EnableTelemetryPolicy.IsEnabled()
	require.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryPolicy.ID(), true))
	t.Cleanup(func() {
		assert.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryPolicy.ID(), previous))
	})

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
	require.NoError(t, controllers.NewReconciler(controllers.Params{
		Client:   mgr.GetClient(),
		Log:      logger,
		Scheme:   testScheme,
		Config:   config.New(),
		Recorder: mgr.GetEventRecorder("opentelemetry-operator"),
		Version:  version.Get(),
	}).SetupWithManager(mgr))
	require.NoError(t, controllers.NewTelemetryPolicyReconciler(mgr.GetClient(), testScheme, logger).SetupWithManager(mgr))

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

// createForTest creates obj and, at the end of the test, deletes it.
func createForTest(t *testing.T, obj client.Object) {
	t.Helper()
	require.NoError(t, k8sClient.Create(t.Context(), obj))
	t.Cleanup(func() {
		assert.NoError(t, client.IgnoreNotFound(k8sClient.Delete(context.Background(), obj)))
	})
}

// newPolicyTestCollector returns a deployment collector with one pipeline, for signal, from a nop
// receiver to a nop exporter.
func newPolicyTestCollector(name, namespace, signal string) *v1beta1.OpenTelemetryCollector {
	nop := func() v1beta1.AnyConfig {
		return v1beta1.AnyConfig{Object: map[string]any{"nop": map[string]any{}}}
	}
	return &v1beta1.OpenTelemetryCollector{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: v1beta1.OpenTelemetryCollectorSpec{
			Mode: v1beta1.ModeDeployment,
			Config: v1beta1.Config{
				Receivers: nop(),
				Exporters: nop(),
				Service: v1beta1.Service{
					Pipelines: map[string]*v1beta1.Pipeline{
						signal: {Receivers: []string{"nop"}, Exporters: []string{"nop"}},
					},
				},
			},
		},
	}
}

// newPolicyTestPolicy returns a valid log policy in namespace that names collectors and drops
// every log whose body contains "healthz". Without collectors, it names none, and the caller
// sets a selector.
func newPolicyTestPolicy(name, namespace string, collectors ...string) *v1alpha1.TelemetryPolicy {
	policy := newTestLogTelemetryPolicy(name)
	policy.Namespace = namespace
	policy.Spec.TargetRefs = nil
	for _, collector := range collectors {
		policy.Spec.TargetRefs = append(policy.Spec.TargetRefs, v1alpha1.TelemetryTargetRef{Name: collector})
	}
	return policy
}

// requirePolicyStatus waits until check passes for the policy read from the API server, and
// returns that policy.
func requirePolicyStatus(t *testing.T, policy *v1alpha1.TelemetryPolicy, check func(c *assert.CollectT, p *v1alpha1.TelemetryPolicy)) *v1alpha1.TelemetryPolicy {
	t.Helper()
	got := &v1alpha1.TelemetryPolicy{}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		current := &v1alpha1.TelemetryPolicy{}
		if !assert.NoError(c, k8sClient.Get(context.Background(), client.ObjectKeyFromObject(policy), current)) {
			return
		}
		check(c, current)
		got = current
	}, policyTestTimeout, policyTestInterval)
	return got
}

// assertPolicyCondition asserts that the policy has a condition of conditionType, with status and
// reason, observed at the policy's generation, and returns it.
func assertPolicyCondition(c *assert.CollectT, p *v1alpha1.TelemetryPolicy, conditionType string, status metav1.ConditionStatus, reason string) *metav1.Condition {
	condition := meta.FindStatusCondition(p.Status.Conditions, conditionType)
	if !assert.NotNil(c, condition, "condition %s", conditionType) {
		return nil
	}
	assert.Equal(c, status, condition.Status, "status of condition %s", conditionType)
	assert.Equal(c, reason, condition.Reason, "reason of condition %s", conditionType)
	assert.Equal(c, p.Generation, condition.ObservedGeneration, "observed generation of condition %s", conditionType)
	return condition
}

// requireCollectorConfigMap waits until check passes for the configuration in the ConfigMap that
// the collector's Deployment mounts, and returns the ConfigMap's name.
func requireCollectorConfigMap(t *testing.T, collector *v1beta1.OpenTelemetryCollector, check func(c *assert.CollectT, data string)) string {
	t.Helper()
	var name string
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		deployment := &appsv1.Deployment{}
		key := client.ObjectKey{Namespace: collector.Namespace, Name: naming.Collector(collector.Name)}
		if !assert.NoError(c, k8sClient.Get(context.Background(), key, deployment)) {
			return
		}
		var configMapName string
		for _, volume := range deployment.Spec.Template.Spec.Volumes {
			if volume.Name == naming.ConfigMapVolume() && volume.ConfigMap != nil {
				configMapName = volume.ConfigMap.Name
			}
		}
		if !assert.NotEmpty(c, configMapName, "the Deployment mounts no collector ConfigMap") {
			return
		}
		configMap := &corev1.ConfigMap{}
		key = client.ObjectKey{Namespace: collector.Namespace, Name: configMapName}
		if !assert.NoError(c, k8sClient.Get(context.Background(), key, configMap)) {
			return
		}
		check(c, configMap.Data["collector.yaml"])
		name = configMapName
	}, policyTestTimeout, policyTestInterval)
	return name
}

// waitForCollectorToSettle waits until the collector controller has stopped writing the
// collector, so that a later change to the collector's configuration comes from a new reconcile.
func waitForCollectorToSettle(t *testing.T, collector *v1beta1.OpenTelemetryCollector) {
	t.Helper()
	var last string
	require.Eventually(t, func() bool {
		current := &v1beta1.OpenTelemetryCollector{}
		if err := k8sClient.Get(context.Background(), client.ObjectKeyFromObject(collector), current); err != nil {
			return false
		}
		settled := current.ResourceVersion == last && meta.IsStatusConditionTrue(current.Status.Conditions, "Ready")
		last = current.ResourceVersion
		return settled
	}, policyTestTimeout, time.Second)
}
