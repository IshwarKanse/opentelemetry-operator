// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetryadvisor

import (
	corev1 "k8s.io/api/core/v1"
)

// ServiceAccount returns the ServiceAccount the advisor runs as.
func ServiceAccount(params Params) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{ObjectMeta: objectMeta(params)}
}
