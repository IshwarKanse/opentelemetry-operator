// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetryadvisor

import (
	autodetectcollector "github.com/open-telemetry/opentelemetry-operator/internal/autodetect/collector"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/rbac"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

// Enabled reports whether the operator, configured with cfg, runs TelemetryAdvisors, and the
// reason to log. Only then does it start the TelemetryAdvisor controller, which creates each
// advisor's workload and the Service that the tap sends to, and only then does it tap the
// collectors that an advisor selects: a tap toward a Service that is never created would only
// fail to export.
//
// It needs the operator.telemetryadvisor feature gate, the OpenTelemetryCollector CRDs, which the
// controller watches, and permission to manage Roles and RoleBindings: the controller owns the
// advisor's Role and RoleBinding, and without list and watch on them its informers never sync,
// so the manager, and with it the operator, would exit.
func Enabled(cfg config.Config) (enabled bool, reason string) {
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
