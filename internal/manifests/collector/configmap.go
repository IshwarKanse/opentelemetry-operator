// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/manifestutils"
	ta "github.com/open-telemetry/opentelemetry-operator/internal/manifests/targetallocator/adapters"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
	"github.com/open-telemetry/opentelemetry-operator/pkg/constants"
)

func ConfigMap(params manifests.Params) (*corev1.ConfigMap, error) {
	// Create a deep copy of the collector to avoid modifying the original
	otelCol := params.OtelCol.DeepCopy()

	effectiveConfig, outcomes, err := EffectiveConfig(params)
	if err != nil {
		return nil, err
	}
	otelCol.Spec.Config = effectiveConfig

	hash, err := manifestutils.GetConfigMapSHA(otelCol.Spec.Config)
	if err != nil {
		return nil, err
	}
	name := naming.ConfigMap(otelCol.Name, hash)
	collectorName := naming.Collector(otelCol.Name)
	labels := manifestutils.Labels(otelCol.ObjectMeta, collectorName, otelCol.Spec.Image, ComponentOpenTelemetryCollector, []string{})

	annotations, err := manifestutils.Annotations(*otelCol, params.Config.AnnotationsFilter)
	if err != nil {
		return nil, err
	}
	if applied := appliedPolicies(outcomes); len(applied) > 0 {
		annotations[telemetrypolicy.AnnotationAppliedPolicies] = strings.Join(applied, ",")
	}

	replaceCfgOpts := []ta.TAOption{}

	if params.TargetAllocator != nil && manifestutils.IsTAMTLSEnabled(params.TargetAllocator.Spec.Mtls) {
		replaceCfgOpts = append(replaceCfgOpts, ta.WithTLSConfig(
			filepath.Join(constants.TACollectorTLSDirPath, constants.TACollectorCAFileName),
			filepath.Join(constants.TACollectorTLSDirPath, constants.TACollectorTLSCertFileName),
			filepath.Join(constants.TACollectorTLSDirPath, constants.TACollectorTLSKeyFileName),
			naming.TAServiceFQDN(params.TargetAllocator.Name, params.TargetAllocator.Namespace)),
		)
	}

	replacedConf, err := ReplaceConfig(*otelCol, params.TargetAllocator, replaceCfgOpts...)
	if err != nil {
		params.Log.V(2).Info("failed to update prometheus config to use sharded targets: ", "err", err)
		return nil, err
	}

	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   otelCol.Namespace,
			Labels:      labels,
			Annotations: annotations,
		},
		Data: map[string]string{
			"collector.yaml": replacedConf,
		},
	}, nil
}

// appliedPolicies returns the names of the applied policies, in apply order.
func appliedPolicies(outcomes []telemetrypolicy.Outcome) []string {
	var names []string
	for _, o := range outcomes {
		if o.Applied {
			names = append(names, o.Policy)
		}
	}
	return names
}
