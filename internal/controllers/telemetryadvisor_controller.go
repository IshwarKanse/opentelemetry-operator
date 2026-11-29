// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	autodetectcollector "github.com/open-telemetry/opentelemetry-operator/internal/autodetect/collector"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/rbac"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/telemetryadvisor"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

const telemetryAdvisorOwnerKind = "TelemetryAdvisor"

// Condition type and reasons of the TelemetryAdvisor status.
const (
	// telemetryAdvisorConditionReady is True when the advisor's Deployment is available.
	telemetryAdvisorConditionReady = "Ready"

	// telemetryAdvisorReasonDeploymentAvailable means that the advisor's Deployment is available.
	telemetryAdvisorReasonDeploymentAvailable = "DeploymentAvailable"
	// telemetryAdvisorReasonDeploymentUnavailable means that the advisor's Deployment does not
	// exist yet or is not available.
	telemetryAdvisorReasonDeploymentUnavailable = "DeploymentUnavailable"
	// telemetryAdvisorReasonReconcileFailed means that the operator failed to create or update the
	// advisor's workload.
	telemetryAdvisorReasonReconcileFailed = "ReconcileFailed"

	// telemetryAdvisorConditionModelReady is True when the advisor may read the model API key: the
	// Secret named by spec.model.credentialsSecret exists and is labeled for the advisor. The
	// advisor has no such condition when it names no Secret.
	telemetryAdvisorConditionModelReady = "ModelReady"
	// telemetryAdvisorReasonCredentialsLabeled means that the Secret is labeled for the advisor,
	// so its Role allows reading it.
	telemetryAdvisorReasonCredentialsLabelled = "CredentialsLabelled"
	// telemetryAdvisorReasonCredentialsNotLabeled means that the Secret does not exist or is not
	// labeled for the advisor, so its Role does not allow reading it.
	telemetryAdvisorReasonCredentialsNotLabelled = "CredentialsNotLabelled"
)

// TelemetryAdvisorControllerEnabled reports whether the operator, configured with cfg, starts the
// TelemetryAdvisor controller, and the reason to log. The controller needs the
// operator.telemetryadvisor feature gate, the OpenTelemetryCollector CRDs, which it watches, and
// permission to manage Roles and RoleBindings: it owns the advisor's Role and RoleBinding, and
// without list and watch on them its informers never sync, so the manager, and with it the
// operator, would exit.
func TelemetryAdvisorControllerEnabled(cfg config.Config) (enabled bool, reason string) {
	switch {
	case !featuregate.EnableTelemetryAdvisor.IsEnabled():
		return false, "TelemetryAdvisor feature is disabled"
	case cfg.CollectorAvailability != autodetectcollector.Available:
		return false, "TelemetryAdvisor feature is enabled, but the OpenTelemetryCollector CRDs are not available; not starting the TelemetryAdvisor controller"
	case cfg.Internal.CreateNamespacedRBACPermissions != rbac.Available:
		return false, "TelemetryAdvisor feature is enabled, but the operator cannot manage Roles and RoleBindings; not starting the TelemetryAdvisor controller"
	default:
		return true, "TelemetryAdvisor feature is enabled"
	}
}

// TelemetryAdvisorReconciler runs the workload of each TelemetryAdvisor and keeps the membership
// of its status.collectors: the collectors it selects and, for each, whether another advisor
// selects it too. The advisor workload writes the other fields of each entry.
type TelemetryAdvisorReconciler struct {
	client.Client
	scheme *runtime.Scheme
	log    logr.Logger
	config config.Config
}

// NewTelemetryAdvisorReconciler creates a new reconciler for TelemetryAdvisor objects.
func NewTelemetryAdvisorReconciler(c client.Client, scheme *runtime.Scheme, cfg config.Config, log logr.Logger) *TelemetryAdvisorReconciler {
	return &TelemetryAdvisorReconciler{
		Client: c,
		scheme: scheme,
		log:    log,
		config: cfg,
	}
}

// The operator needs every permission of the advisor's Role (see
// internal/manifests/telemetryadvisor/role.go) to create that Role and bind it.
// +kubebuilder:rbac:groups=opentelemetry.io,resources=telemetryadvisors,verbs=get;list;watch
// +kubebuilder:rbac:groups=opentelemetry.io,resources=telemetryadvisors/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=opentelemetry.io,resources=telemetryadvisors/finalizers,verbs=update
// +kubebuilder:rbac:groups=opentelemetry.io,resources=opentelemetrycollectors;telemetrypolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=opentelemetry.io,resources=telemetryrecommendations;telemetryrecommendations/status,verbs=create;delete;deletecollection;get;list;patch;update;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=serviceaccounts;services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles;rolebindings,verbs=get;list;watch;create;update;patch;delete

// Reconcile creates or updates the workload of a TelemetryAdvisor and writes its status: the
// collectors it selects and the Ready condition.
func (r *TelemetryAdvisorReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := r.log.WithValues("telemetryadvisor", req.NamespacedName)

	var advisor v1alpha1.TelemetryAdvisor
	if err := r.Get(ctx, req.NamespacedName, &advisor); err != nil {
		if !apierrors.IsNotFound(err) {
			log.Error(err, "unable to fetch TelemetryAdvisor")
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if advisor.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}

	conditions := []metav1.Condition{}
	var removeConditions []string
	credentialsAllowed, modelReady, applyErr := r.modelCredentials(ctx, advisor)
	if applyErr == nil {
		applyErr = r.applyWorkload(ctx, log, &advisor, credentialsAllowed)
		if modelReady != nil {
			conditions = append(conditions, *modelReady)
		} else {
			removeConditions = append(removeConditions, telemetryAdvisorConditionModelReady)
		}
	}

	members, err := r.collectorMembers(ctx, advisor)
	if err != nil {
		return ctrl.Result{}, errors.Join(applyErr, err)
	}
	deployment := &appsv1.Deployment{}
	key := client.ObjectKey{Namespace: advisor.Namespace, Name: naming.TelemetryAdvisor(advisor.Name)}
	if err = r.Get(ctx, key, deployment); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, errors.Join(applyErr, err)
		}
		deployment = nil
	}
	conditions = append(conditions, advisorReadyCondition(deployment, applyErr))
	if err = r.updateStatus(ctx, client.ObjectKeyFromObject(&advisor), members, conditions, removeConditions); err != nil {
		return ctrl.Result{}, errors.Join(applyErr, fmt.Errorf("failed to update the TelemetryAdvisor status: %w", err))
	}
	return ctrl.Result{}, applyErr
}

// modelCredentials returns whether the advisor's Role may allow reading the Secret named by
// spec.model.credentialsSecret, and the advisor's ModelReady condition, which is nil when the
// advisor names no Secret. It reads only the Secret's metadata.
func (r *TelemetryAdvisorReconciler) modelCredentials(ctx context.Context, advisor v1alpha1.TelemetryAdvisor) (bool, *metav1.Condition, error) {
	if advisor.Spec.Model == nil || advisor.Spec.Model.CredentialsSecret == "" {
		return false, nil, nil
	}
	secret := &metav1.PartialObjectMetadata{}
	secret.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	key := client.ObjectKey{Namespace: advisor.Namespace, Name: advisor.Spec.Model.CredentialsSecret}
	if err := r.Get(ctx, key, secret); err != nil {
		if !apierrors.IsNotFound(err) {
			return false, nil, fmt.Errorf("failed to get the model credentials Secret %s: %w", key.Name, err)
		}
		secret = nil
	}
	allowed, condition := modelReadyCondition(advisor, secret)
	return allowed, &condition, nil
}

// modelReadyCondition returns whether advisor may read its model credentials Secret, whose
// metadata is secret (nil when it does not exist), and the advisor's ModelReady condition. The
// advisor names the Secret, but whoever writes the advisor also chooses the endpoint the key is
// sent to, so the advisor may only read a Secret that its owner labeled for this advisor.
func modelReadyCondition(advisor v1alpha1.TelemetryAdvisor, secret *metav1.PartialObjectMetadata) (bool, metav1.Condition) {
	name := advisor.Spec.Model.CredentialsSecret
	label := fmt.Sprintf("%s=%s", telemetryadvisor.ModelCredentialsLabel, advisor.Name)
	condition := metav1.Condition{
		Type:   telemetryAdvisorConditionModelReady,
		Status: metav1.ConditionFalse,
		Reason: telemetryAdvisorReasonCredentialsNotLabelled,
	}
	switch {
	case secret == nil:
		condition.Message = fmt.Sprintf("the model credentials Secret %s does not exist; create it with the label %s to let the advisor read it", name, label)
	case secret.GetLabels()[telemetryadvisor.ModelCredentialsLabel] != advisor.Name:
		condition.Message = fmt.Sprintf("the model credentials Secret %s does not have the label %s; add it to let the advisor read the Secret", name, label)
	default:
		condition.Status = metav1.ConditionTrue
		condition.Reason = telemetryAdvisorReasonCredentialsLabelled
		condition.Message = fmt.Sprintf("the advisor may read the model credentials Secret %s", name)
		return true, condition
	}
	return false, condition
}

// applyWorkload creates or updates the objects of the advisor's workload, and deletes those it
// owns that are no longer wanted. credentialsAllowed says whether the advisor's Role allows
// reading its model credentials Secret.
func (r *TelemetryAdvisorReconciler) applyWorkload(ctx context.Context, log logr.Logger, advisor *v1alpha1.TelemetryAdvisor, credentialsAllowed bool) error {
	params := telemetryadvisor.Params{
		Params: manifests.Params{
			Client:           r.Client,
			Scheme:           r.scheme,
			Log:              log,
			Config:           r.config,
			TelemetryAdvisor: advisor,
		},
		ModelCredentialsAllowed: credentialsAllowed,
	}
	desired, err := telemetryadvisor.Build(params)
	if err != nil {
		return err
	}
	owned, err := findOwnedObjects(ctx, r.Client, telemetryAdvisorOwnerKind, r.GetOwnedResourceTypes(), advisor.Namespace, advisor.Name)
	if err != nil {
		return err
	}
	return reconcileDesiredObjects(ctx, r.Client, log, advisor, r.scheme, desired, owned)
}

// collectorMembers returns the entries of status.collectors that the operator owns for advisor:
// one per collector in its namespace that it selects, with name and conflict set.
func (r *TelemetryAdvisorReconciler) collectorMembers(ctx context.Context, advisor v1alpha1.TelemetryAdvisor) ([]v1alpha1.AdvisorCollectorStatus, error) {
	collectors := &v1beta1.OpenTelemetryCollectorList{}
	if err := r.List(ctx, collectors, client.InNamespace(advisor.Namespace)); err != nil {
		return nil, fmt.Errorf("failed to list collectors: %w", err)
	}
	advisors := &v1alpha1.TelemetryAdvisorList{}
	if err := r.List(ctx, advisors, client.InNamespace(advisor.Namespace)); err != nil {
		return nil, fmt.Errorf("failed to list telemetry advisors: %w", err)
	}
	return advisorCollectorMembers(advisor, advisors.Items, collectors.Items), nil
}

// advisorCollectorMembers returns, sorted by name, an entry for each collector that advisor
// selects, leaving out collectors being deleted. When other advisors select a collector too,
// its entry's conflict lists their names, sorted and joined with ",". Such a collector is
// tapped by none of them (telemetrypolicy.AdvisorFor).
func advisorCollectorMembers(advisor v1alpha1.TelemetryAdvisor, advisors []v1alpha1.TelemetryAdvisor, collectors []v1beta1.OpenTelemetryCollector) []v1alpha1.AdvisorCollectorStatus {
	var members []v1alpha1.AdvisorCollectorStatus
	for _, col := range collectors {
		if col.DeletionTimestamp != nil || !telemetrypolicy.AdvisorSelects(advisor, col) {
			continue
		}
		member := v1alpha1.AdvisorCollectorStatus{Name: col.Name}
		if _, conflict := telemetrypolicy.AdvisorFor(advisors, col); conflict != "" {
			others := slices.DeleteFunc(strings.Split(conflict, ","), func(name string) bool {
				return name == advisor.Name
			})
			member.Conflict = strings.Join(others, ",")
		}
		members = append(members, member)
	}
	slices.SortFunc(members, func(a, b v1alpha1.AdvisorCollectorStatus) int {
		return strings.Compare(a.Name, b.Name)
	})
	return members
}

// mergeAdvisorCollectors returns the new status.collectors: the entries of members, in order,
// each with the fields the advisor workload writes (findings, recordsSampled, lastAnalysis) kept
// from the existing entry of the same name. Existing entries that are not members are dropped.
func mergeAdvisorCollectors(existing, members []v1alpha1.AdvisorCollectorStatus) []v1alpha1.AdvisorCollectorStatus {
	if len(members) == 0 {
		return nil
	}
	merged := make([]v1alpha1.AdvisorCollectorStatus, 0, len(members))
	for _, member := range members {
		entry := member
		if i := slices.IndexFunc(existing, func(e v1alpha1.AdvisorCollectorStatus) bool { return e.Name == member.Name }); i >= 0 {
			entry = *existing[i].DeepCopy()
			entry.Conflict = member.Conflict
		}
		merged = append(merged, entry)
	}
	return merged
}

// advisorReadyCondition returns the Ready condition of an advisor whose workload was applied with
// applyErr and whose Deployment is deployment (nil when it does not exist).
func advisorReadyCondition(deployment *appsv1.Deployment, applyErr error) metav1.Condition {
	condition := metav1.Condition{Type: telemetryAdvisorConditionReady, Status: metav1.ConditionFalse}
	switch {
	case applyErr != nil:
		condition.Reason = telemetryAdvisorReasonReconcileFailed
		condition.Message = fmt.Sprintf("failed to create or update the advisor's workload: %s", applyErr)
	case deployment != nil && deploymentAvailable(deployment):
		condition.Status = metav1.ConditionTrue
		condition.Reason = telemetryAdvisorReasonDeploymentAvailable
		condition.Message = "the advisor's Deployment is available"
	default:
		condition.Reason = telemetryAdvisorReasonDeploymentUnavailable
		condition.Message = "the advisor's Deployment is not available yet"
	}
	return condition
}

// deploymentAvailable reports whether deployment has the Available condition with status True.
func deploymentAvailable(deployment *appsv1.Deployment) bool {
	for _, condition := range deployment.Status.Conditions {
		if condition.Type == appsv1.DeploymentAvailable {
			return condition.Status == corev1.ConditionTrue
		}
	}
	return false
}

// updateStatus writes members and conditions into the status of the advisor named by key, and
// removes the conditions of the types in removeConditions. It reads the advisor again on each
// attempt, so that the fields the advisor workload writes come from the latest version, and
// writes nothing when the status is unchanged.
func (r *TelemetryAdvisorReconciler) updateStatus(ctx context.Context, key client.ObjectKey, members []v1alpha1.AdvisorCollectorStatus, conditions []metav1.Condition, removeConditions []string) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		advisor := &v1alpha1.TelemetryAdvisor{}
		if err := r.Get(ctx, key, advisor); err != nil {
			return client.IgnoreNotFound(err)
		}
		status := advisor.Status.DeepCopy()
		status.Collectors = mergeAdvisorCollectors(advisor.Status.Collectors, members)
		for _, condition := range conditions {
			condition.ObservedGeneration = advisor.Generation
			meta.SetStatusCondition(&status.Conditions, condition)
		}
		for _, conditionType := range removeConditions {
			meta.RemoveStatusCondition(&status.Conditions, conditionType)
		}
		if apiequality.Semantic.DeepEqual(advisor.Status, *status) {
			return nil
		}
		advisor.Status = *status
		return r.Status().Update(ctx, advisor)
	})
}

// SetupWithManager tells the manager what our controller is interested in.
func (r *TelemetryAdvisorReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := r.SetupCaches(mgr); err != nil {
		return err
	}
	ctrlBuilder := ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.TelemetryAdvisor{})
	ownAll(ctrlBuilder, r.GetOwnedResourceTypes())
	// The membership of every advisor in a namespace depends on the collectors there: a collector
	// that is created, relabeled or deleted may join or leave an advisor.
	ctrlBuilder.Watches(
		&v1beta1.OpenTelemetryCollector{},
		handler.EnqueueRequestsFromMapFunc(r.advisorsInNamespace),
	)
	// An advisor's conflicts depend on the other advisors in its namespace: one that is created,
	// deleted or whose selector changes may start or stop selecting the same collectors. Status
	// writes do not change what an advisor selects.
	ctrlBuilder.Watches(
		&v1alpha1.TelemetryAdvisor{},
		handler.EnqueueRequestsFromMapFunc(r.advisorsInNamespace),
		builder.WithPredicates(predicate.GenerationChangedPredicate{}),
	)
	// Whether an advisor may read its model credentials depends on the Secret's labels. Only the
	// metadata of Secrets is watched, so the operator caches no Secret data for this.
	ctrlBuilder.Watches(
		&corev1.Secret{},
		handler.EnqueueRequestsFromMapFunc(r.advisorsUsingSecret),
		builder.OnlyMetadata,
	)
	return ctrlBuilder.Complete(r)
}

// SetupCaches indexes the objects of the advisors' workloads by the advisor that owns them.
func (r *TelemetryAdvisorReconciler) SetupCaches(cluster cluster.Cluster) error {
	return indexOwnedResources(context.Background(), cluster, telemetryAdvisorOwnerKind, r.GetOwnedResourceTypes())
}

// GetOwnedResourceTypes returns the types of the objects of an advisor's workload.
func (*TelemetryAdvisorReconciler) GetOwnedResourceTypes() []client.Object {
	return []client.Object{
		&appsv1.Deployment{},
		&corev1.Service{},
		&corev1.ServiceAccount{},
		&rbacv1.Role{},
		&rbacv1.RoleBinding{},
	}
}

// advisorsInNamespace returns a request for every TelemetryAdvisor in the namespace of obj.
func (r *TelemetryAdvisorReconciler) advisorsInNamespace(ctx context.Context, obj client.Object) []reconcile.Request {
	advisors := &v1alpha1.TelemetryAdvisorList{}
	if err := r.List(ctx, advisors, client.InNamespace(obj.GetNamespace())); err != nil {
		r.log.Error(err, "failed to list telemetry advisors", "namespace", obj.GetNamespace())
		return nil
	}
	requests := make([]reconcile.Request, 0, len(advisors.Items))
	for _, advisor := range advisors.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&advisor)})
	}
	return requests
}

// advisorsUsingSecret returns a request for every TelemetryAdvisor in the namespace of obj, a
// Secret, whose spec.model.credentialsSecret names it.
func (r *TelemetryAdvisorReconciler) advisorsUsingSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	advisors := &v1alpha1.TelemetryAdvisorList{}
	if err := r.List(ctx, advisors, client.InNamespace(obj.GetNamespace())); err != nil {
		r.log.Error(err, "failed to list telemetry advisors", "namespace", obj.GetNamespace())
		return nil
	}
	var requests []reconcile.Request
	for _, advisor := range advisors.Items {
		if advisor.Spec.Model != nil && advisor.Spec.Model.CredentialsSecret == obj.GetName() {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&advisor)})
		}
	}
	return requests
}
