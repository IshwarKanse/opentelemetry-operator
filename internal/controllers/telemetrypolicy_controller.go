// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/go-logr/logr"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/collector"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

// Condition types and policy-level reasons of the TelemetryPolicy status. The reasons a policy is
// not applied to one collector are those of telemetrypolicy.Outcome.
const (
	// telemetryPolicyConditionApplied is True when the policy is applied to at least one collector.
	telemetryPolicyConditionApplied = "Applied"
	// telemetryPolicyConditionSkipped is True when the policy is applied to no collector.
	telemetryPolicyConditionSkipped = "Skipped"

	// telemetryPolicyReasonApplied is the reason of both conditions when the policy is applied to
	// at least one collector.
	telemetryPolicyReasonApplied = "Applied"
	// telemetryPolicyReasonNoMatchingCollector means that the policy names or selects no existing
	// collector in its namespace.
	telemetryPolicyReasonNoMatchingCollector = "NoMatchingCollector"
	// telemetryPolicyReasonDisabled means that spec.policy.enabled is false.
	telemetryPolicyReasonDisabled = "Disabled"
	// telemetryPolicyReasonUnmanaged is the reason a policy is not applied to a collector whose
	// spec.managementState is unmanaged: the operator does not render such a collector.
	telemetryPolicyReasonUnmanaged = "Unmanaged"
)

// TelemetryPolicyReconciler reports, in the status of each TelemetryPolicy, the collectors the
// policy is applied to. The collector controller applies the policies; this reconciler only reads
// collectors and writes the status of policies.
type TelemetryPolicyReconciler struct {
	client.Client
	scheme *runtime.Scheme
	log    logr.Logger
}

// collectorOutcome is what became of a policy in the configuration of one collector.
type collectorOutcome struct {
	collector string
	outcome   telemetrypolicy.Outcome
}

// NewTelemetryPolicyReconciler creates a new reconciler for TelemetryPolicy objects.
func NewTelemetryPolicyReconciler(c client.Client, scheme *runtime.Scheme, log logr.Logger) *TelemetryPolicyReconciler {
	return &TelemetryPolicyReconciler{
		Client: c,
		scheme: scheme,
		log:    log,
	}
}

// +kubebuilder:rbac:groups=opentelemetry.io,resources=telemetrypolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=opentelemetry.io,resources=telemetrypolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=opentelemetry.io,resources=opentelemetrycollectors,verbs=get;list;watch

// Reconcile writes the status of a TelemetryPolicy: the collectors it is applied to, and the
// Applied and Skipped conditions.
func (r *TelemetryPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := r.log.WithValues("telemetrypolicy", req.NamespacedName)

	var policy v1alpha1.TelemetryPolicy
	if err := r.Get(ctx, req.NamespacedName, &policy); err != nil {
		if !apierrors.IsNotFound(err) {
			log.Error(err, "unable to fetch TelemetryPolicy")
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if policy.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}

	var outcomes []collectorOutcome
	if telemetrypolicy.Enabled(policy) {
		var err error
		if outcomes, err = r.collectorOutcomes(ctx, policy); err != nil {
			return ctrl.Result{}, err
		}
	}

	status := telemetryPolicyStatus(policy, outcomes)
	if apiequality.Semantic.DeepEqual(policy.Status, status) {
		return ctrl.Result{}, nil
	}
	patch := client.MergeFrom(policy.DeepCopy())
	policy.Status = status
	if err := r.Status().Patch(ctx, &policy, patch); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update the TelemetryPolicy status: %w", err)
	}
	log.V(2).Info("updated the TelemetryPolicy status", "appliedTo", status.AppliedTo)
	return ctrl.Result{}, nil
}

// collectorOutcomes returns, sorted by collector name, what became of policy in each collector of
// its namespace that it names or selects. It computes the configuration of each collector as the
// collector controller does, with all the policies of the namespace, so that the status agrees
// with what the collector gets. Collectors being deleted get no policies and are left out, and
// unmanaged collectors, which the collector controller does not render, are reported Unmanaged.
func (r *TelemetryPolicyReconciler) collectorOutcomes(ctx context.Context, policy v1alpha1.TelemetryPolicy) ([]collectorOutcome, error) {
	collectors := &v1beta1.OpenTelemetryCollectorList{}
	if err := r.List(ctx, collectors, client.InNamespace(policy.Namespace)); err != nil {
		return nil, fmt.Errorf("failed to list collectors: %w", err)
	}
	policies := &v1alpha1.TelemetryPolicyList{}
	if err := r.List(ctx, policies, client.InNamespace(policy.Namespace)); err != nil {
		return nil, fmt.Errorf("failed to list telemetry policies: %w", err)
	}

	slices.SortFunc(collectors.Items, func(a, b v1beta1.OpenTelemetryCollector) int {
		return strings.Compare(a.Name, b.Name)
	})
	var outcomes []collectorOutcome
	for _, col := range collectors.Items {
		if col.DeletionTimestamp != nil {
			continue
		}
		_, colOutcomes, err := collector.EffectiveConfig(manifests.Params{
			OtelCol:           col,
			TelemetryPolicies: policies.Items,
			Log:               r.log,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to compute the configuration of collector %s: %w", col.Name, err)
		}
		for _, outcome := range colOutcomes {
			if outcome.Policy != policy.Name {
				continue
			}
			// The collector controller skips an unmanaged collector, so the policy is not in
			// effect there whatever EffectiveConfig would give it.
			if col.Spec.ManagementState == v1beta1.ManagementStateUnmanaged {
				outcome = telemetrypolicy.Outcome{
					Policy:  policy.Name,
					Reason:  telemetryPolicyReasonUnmanaged,
					Message: "collector is not managed by the operator",
				}
			}
			outcomes = append(outcomes, collectorOutcome{collector: col.Name, outcome: outcome})
			break
		}
	}
	return outcomes, nil
}

// telemetryPolicyStatus returns the status of policy given what became of it in the collectors it
// names or selects. It keeps the transition time of a condition whose status is unchanged.
func telemetryPolicyStatus(policy v1alpha1.TelemetryPolicy, outcomes []collectorOutcome) v1alpha1.TelemetryPolicyStatus {
	status := *policy.Status.DeepCopy()
	status.AppliedTo = nil

	var skipped []string
	skipReason := ""
	for _, o := range outcomes {
		if o.outcome.Applied {
			status.AppliedTo = append(status.AppliedTo, o.collector)
			continue
		}
		if skipReason == "" {
			skipReason = o.outcome.Reason
		}
		skipped = append(skipped, fmt.Sprintf("%s (%s: %s)", o.collector, o.outcome.Reason, o.outcome.Message))
	}

	applied := metav1.ConditionFalse
	var reason, message string
	switch {
	case !telemetrypolicy.Enabled(policy):
		reason = telemetryPolicyReasonDisabled
		message = "the policy is disabled"
	case len(outcomes) == 0:
		reason = telemetryPolicyReasonNoMatchingCollector
		message = fmt.Sprintf("the policy names or selects no OpenTelemetryCollector in namespace %s", policy.Namespace)
	case len(status.AppliedTo) > 0:
		applied = metav1.ConditionTrue
		reason = telemetryPolicyReasonApplied
		message = "applied to " + strings.Join(status.AppliedTo, ", ")
		if len(skipped) > 0 {
			message += "; skipped " + strings.Join(skipped, "; ")
		}
	default:
		// The reason of the first collector by name stands for all; the message names each.
		reason = skipReason
		message = "skipped " + strings.Join(skipped, "; ")
	}

	skippedStatus := metav1.ConditionTrue
	if applied == metav1.ConditionTrue {
		skippedStatus = metav1.ConditionFalse
	}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               telemetryPolicyConditionApplied,
		Status:             applied,
		ObservedGeneration: policy.Generation,
		Reason:             reason,
		Message:            message,
	})
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               telemetryPolicyConditionSkipped,
		Status:             skippedStatus,
		ObservedGeneration: policy.Generation,
		Reason:             reason,
		Message:            message,
	})
	return status
}

// SetupWithManager tells the manager what our controller is interested in.
func (r *TelemetryPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.TelemetryPolicy{}).
		// A collector that is created, changed or deleted may change what became of every policy
		// in its namespace, including a policy written before the collector existed.
		Watches(
			&v1beta1.OpenTelemetryCollector{},
			handler.EnqueueRequestsFromMapFunc(r.policiesInNamespace),
		).
		Complete(r)
}

// policiesInNamespace returns a request for every TelemetryPolicy in the namespace of obj.
func (r *TelemetryPolicyReconciler) policiesInNamespace(ctx context.Context, obj client.Object) []reconcile.Request {
	policies := &v1alpha1.TelemetryPolicyList{}
	if err := r.List(ctx, policies, client.InNamespace(obj.GetNamespace())); err != nil {
		r.log.Error(err, "failed to list telemetry policies", "namespace", obj.GetNamespace())
		return nil
	}
	requests := make([]reconcile.Request, 0, len(policies.Items))
	for _, policy := range policies.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&policy)})
	}
	return requests
}
