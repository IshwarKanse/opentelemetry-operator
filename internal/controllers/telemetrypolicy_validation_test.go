// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// newTestLogTelemetryPolicy returns a valid log policy that targets one collector and drops
// every log whose body contains "healthz". Each test applies a single change to it.
func newTestLogTelemetryPolicy(name string) *v1alpha1.TelemetryPolicy {
	healthz := "healthz"
	return &v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "default",
		},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "my-collector"}},
			Policy: v1alpha1.PolicySpec{
				ID:   "drop-healthz-logs",
				Name: "Drop health check logs",
				Log: &v1alpha1.LogTarget{
					Match: []v1alpha1.Matcher{{LogField: "body", Contains: &healthz}},
					Keep:  "none",
				},
			},
		},
	}
}

// createTelemetryPolicy creates the policy in the envtest API server and, when that
// succeeds, deletes it again at the end of the test.
func createTelemetryPolicy(t *testing.T, policy *v1alpha1.TelemetryPolicy) error {
	t.Helper()
	err := k8sClient.Create(ctx, policy)
	if err == nil {
		t.Cleanup(func() {
			assert.NoError(t, client.IgnoreNotFound(k8sClient.Delete(ctx, policy)))
		})
	}
	return err
}

// requireInvalid asserts that err is an Invalid error from the API server that mentions want.
func requireInvalid(t *testing.T, err error, want string) {
	t.Helper()
	require.Error(t, err)
	assert.True(t, apierrors.IsInvalid(err), "expected an Invalid error, got: %v", err)
	assert.Contains(t, err.Error(), want)
}

func TestTelemetryPolicy_ValidLogPolicyIsAccepted(t *testing.T) {
	policy := newTestLogTelemetryPolicy("telemetrypolicy-valid-log")
	want := policy.Spec.DeepCopy()

	require.NoError(t, createTelemetryPolicy(t, policy))

	got := &v1alpha1.TelemetryPolicy{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), got))
	assert.Equal(t, *want, got.Spec)
}

func TestTelemetryPolicy_RejectsBothTargetRefsAndSelector(t *testing.T) {
	policy := newTestLogTelemetryPolicy("telemetrypolicy-refs-and-selector")
	policy.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"app": "collector"}}

	requireInvalid(t, createTelemetryPolicy(t, policy), "exactly one of targetRefs or selector must be set")
}

func TestTelemetryPolicy_RejectsLogAndTraceTogether(t *testing.T) {
	policy := newTestLogTelemetryPolicy("telemetrypolicy-log-and-trace")
	spanName := "GET /healthz"
	policy.Spec.Policy.Trace = &v1alpha1.TraceTarget{
		Match: []v1alpha1.Matcher{{TraceField: "name", Exact: &spanName}},
	}

	requireInvalid(t, createTelemetryPolicy(t, policy), "exactly one of log or trace must be set")
}

func TestTelemetryPolicy_RejectsMatcherWithTwoMatchKeys(t *testing.T) {
	policy := newTestLogTelemetryPolicy("telemetrypolicy-two-match-keys")
	exact := "GET /healthz"
	regex := ".*healthz.*"
	policy.Spec.Policy.Log.Match[0] = v1alpha1.Matcher{LogField: "body", Exact: &exact, Regex: &regex}

	requireInvalid(t, createTelemetryPolicy(t, policy),
		"exactly one of exact, regex, startsWith, endsWith, contains or exists must be set")
}

func TestTelemetryPolicy_RejectsMatcherWithTwoFieldKeys(t *testing.T) {
	policy := newTestLogTelemetryPolicy("telemetrypolicy-two-field-keys")
	policy.Spec.Policy.Log.Match[0].LogAttribute = "http.route"

	requireInvalid(t, createTelemetryPolicy(t, policy),
		"exactly one of logField, logAttribute, resourceAttribute, scopeAttribute, traceField or spanAttribute must be set")
}

func TestTelemetryPolicy_AcceptsStandardKeepForms(t *testing.T) {
	for i, keep := range []string{"all", "none", "0%", "10%", "100%", "5/s", "100/m"} {
		t.Run(keep, func(t *testing.T) {
			policy := newTestLogTelemetryPolicy(fmt.Sprintf("telemetrypolicy-keep-%d", i))
			policy.Spec.Policy.Log.Keep = keep

			require.NoError(t, createTelemetryPolicy(t, policy))
		})
	}
}

func TestTelemetryPolicy_RejectsBadKeep(t *testing.T) {
	policy := newTestLogTelemetryPolicy("telemetrypolicy-bad-keep")
	policy.Spec.Policy.Log.Keep = "sometimes"

	requireInvalid(t, createTelemetryPolicy(t, policy), "spec.policy.log.keep")
}
