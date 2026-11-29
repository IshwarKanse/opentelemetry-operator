// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package telemetryadvisor builds the workload of a TelemetryAdvisor: the Deployment that runs the
// advisor, the Service on which the collectors' tap reaches it, and the ServiceAccount, Role and
// RoleBinding that let it read the collectors and policies and write its recommendations.
package telemetryadvisor

import (
	"errors"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/manifestutils"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

const (
	// ComponentTelemetryAdvisor is the app.kubernetes.io/component label of the advisor's objects.
	ComponentTelemetryAdvisor = "opentelemetry-telemetry-advisor"
	// ContainerName is the name of the advisor's container.
	ContainerName = "telemetry-advisor"
	// PortName is the name of the port on which the advisor receives OTLP over gRPC.
	PortName = "otlp-grpc"
	// Port is the port on which the advisor receives OTLP over gRPC. The collectors' tap sends to it.
	Port = telemetrypolicy.AdvisorPort
	// ModelCredentialsLabel is the label that a Secret named by spec.model.credentialsSecret must
	// carry, set to the advisor's name, for the advisor to be allowed to read it. The label shows
	// that the Secret's owner meant it for that advisor: whoever writes a TelemetryAdvisor also
	// chooses the model endpoint the key is sent to.
	ModelCredentialsLabel = "opentelemetry.io/telemetry-advisor"
)

// Params holds what the objects of an advisor's workload are built from.
type Params struct {
	manifests.Params
	// ModelCredentialsAllowed is true when the Secret named by spec.model.credentialsSecret exists
	// and carries ModelCredentialsLabel set to the advisor's name. Only then does the advisor's
	// Role allow reading that Secret. The controller resolves it.
	ModelCredentialsAllowed bool
}

// Build returns the objects of the workload of params.TelemetryAdvisor, each controlled by it.
func Build(params Params) ([]client.Object, error) {
	if params.TelemetryAdvisor == nil {
		return nil, errors.New("no TelemetryAdvisor to build the workload of")
	}
	factories := []manifests.K8sManifestFactory[Params]{
		manifests.FactoryWithoutError(ServiceAccount),
		manifests.FactoryWithoutError(Role),
		manifests.FactoryWithoutError(RoleBinding),
		manifests.FactoryWithoutError(Service),
		manifests.FactoryWithoutError(Deployment),
	}
	owner := metav1.NewControllerRef(params.TelemetryAdvisor, v1alpha1.GroupVersion.WithKind("TelemetryAdvisor"))
	var objects []client.Object
	for _, factory := range factories {
		obj, err := factory(params)
		if err != nil {
			return nil, err
		}
		if !manifests.ObjectIsNotNil(obj) {
			continue
		}
		obj.SetOwnerReferences([]metav1.OwnerReference{*owner})
		objects = append(objects, obj)
	}
	return objects, nil
}

// image returns the advisor's image: spec.image, or the operator's default.
func image(params Params) string {
	if params.TelemetryAdvisor.Spec.Image != "" {
		return params.TelemetryAdvisor.Spec.Image
	}
	return params.Config.TelemetryAdvisorImage
}

// objectMeta returns the name, namespace and labels shared by the advisor's objects.
func objectMeta(params Params) metav1.ObjectMeta {
	advisor := params.TelemetryAdvisor
	name := naming.TelemetryAdvisor(advisor.Name)
	return metav1.ObjectMeta{
		Name:      name,
		Namespace: advisor.Namespace,
		Labels:    manifestutils.Labels(advisor.ObjectMeta, name, image(params), ComponentTelemetryAdvisor, params.Config.LabelsFilter),
	}
}

// selectorLabels returns the labels that select the advisor's pods.
func selectorLabels(params Params) map[string]string {
	return manifestutils.SelectorLabels(params.TelemetryAdvisor.ObjectMeta, ComponentTelemetryAdvisor)
}
