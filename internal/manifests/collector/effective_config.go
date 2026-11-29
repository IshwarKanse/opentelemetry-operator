// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	"github.com/open-telemetry/opentelemetry-operator/internal/components"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/otelconfig"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

// EffectiveConfig returns the configuration the operator gives the collector of params: a copy of
// its spec.config with the operand TLS defaults applied, when a TLS profile is configured, and,
// when the operator.telemetrypolicy feature gate is enabled, the processors of the telemetry
// policies that select the collector. The outcomes report what happened to each selected policy.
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
		outcomes = telemetrypolicy.Apply(cfg, telemetrypolicy.Select(params.TelemetryPolicies, params.OtelCol))
	}
	return *cfg, outcomes, nil
}
