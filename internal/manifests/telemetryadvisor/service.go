// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetryadvisor

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Service returns the ClusterIP Service on which the collectors' tap sends OTLP over gRPC to the
// advisor. Its name is the one in the tap's endpoint (telemetrypolicy.AdvisorEndpoint).
func Service(params Params) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: objectMeta(params),
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: selectorLabels(params),
			Ports: []corev1.ServicePort{{
				Name:       PortName,
				Port:       Port,
				TargetPort: intstr.FromString(PortName),
				Protocol:   corev1.ProtocolTCP,
			}},
		},
	}
}
