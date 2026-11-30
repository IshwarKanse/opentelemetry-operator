// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/components"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/telemetryadvisor"
	"github.com/open-telemetry/opentelemetry-operator/internal/otelconfig"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

// EffectiveConfig returns the configuration the operator gives the collector of params: a copy of
// its spec.config with the operand TLS defaults applied, when a TLS profile is configured; when
// the operator.telemetrypolicy feature gate is enabled, the processors of the telemetry policies
// that select the collector; and, when the operator runs the TelemetryAdvisor controller
// (telemetryadvisor.Enabled) and params.TelemetryAdvisor is set, the tap that sends a sample of
// the collector's logs and traces to that advisor. The tap is added after the policy processors,
// so the advisor sees what the policies let through. The outcomes report what happened to each
// selected policy. A sidecar collector gets no policy processors and no tap: every selected
// policy is reported unsupported.
//
// It is the one place the operator changes a collector's configuration. The ConfigMap and the
// volume that mounts it both use it, so that their ConfigMap names agree. params.OtelCol is not
// modified.
func EffectiveConfig(params manifests.Params) (v1beta1.Config, []telemetrypolicy.Outcome, error) {
	cfg := params.OtelCol.Spec.Config.DeepCopy()

	// Apply TLS defaults at reconciliation time if configured.
	// This ensures collectors get updated TLS settings when the operator restarts
	// after a cluster TLS profile change, without requiring CR updates.
	if params.Config.Internal.OperandTLSProfile != nil {
		if _, err := otelconfig.ApplyDefaults(cfg, params.Log, components.WithTLSProfile(params.Config.Internal.OperandTLSProfile)); err != nil {
			params.Log.Error(err, "failed to apply TLS defaults to collector config")
			return v1beta1.Config{}, nil, err
		}
	}

	var outcomes []telemetrypolicy.Outcome
	if featuregate.EnableTelemetryPolicy.IsEnabled() {
		selected := telemetrypolicy.Select(params.TelemetryPolicies, params.OtelCol)
		if params.OtelCol.Spec.Mode == v1beta1.ModeSidecar {
			outcomes = sidecarOutcomes(selected)
		} else {
			outcomes = telemetrypolicy.Apply(cfg, selected)
		}
	}

	// Without the TelemetryAdvisor controller, no advisor Service exists for the tap to send to.
	advisorsEnabled, _ := telemetryadvisor.Enabled(params.Config)
	if advisor := params.TelemetryAdvisor; advisor != nil && advisorsEnabled && params.OtelCol.Spec.Mode != v1beta1.ModeSidecar {
		if signals := telemetrypolicy.AdvisorSignals(*advisor); len(signals) > 0 {
			telemetrypolicy.ApplyTap(cfg, params.OtelCol.Name, advisor.Spec.Sampling.EffectivePercent(),
				telemetrypolicy.AdvisorEndpoint(*advisor), signals...)
		}
	}
	return *cfg, outcomes, nil
}

// sidecarOutcomes reports every policy as unsupported. Sidecars are injected from the collector's
// own spec (pkg/sidecar), not from its ConfigMap, so a policy processor would never reach them.
func sidecarOutcomes(policies []v1alpha1.TelemetryPolicy) []telemetrypolicy.Outcome {
	outcomes := make([]telemetrypolicy.Outcome, 0, len(policies))
	for _, p := range policies {
		outcomes = append(outcomes, telemetrypolicy.Outcome{
			Policy:  p.Name,
			Applied: false,
			Reason:  telemetrypolicy.ReasonUnsupported,
			Message: "sidecar collectors are not supported",
		})
	}
	return outcomes
}
