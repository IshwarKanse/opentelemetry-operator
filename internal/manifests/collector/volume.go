// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package collector handles the OpenTelemetry Collector.
package collector

import (
	corev1 "k8s.io/api/core/v1"

	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/manifestutils"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
)

// Volumes builds the volumes for the given instance, including the config map volume. The config
// map volume names the ConfigMap that ConfigMap builds, so both hash the same effective config.
func Volumes(params manifests.Params) ([]corev1.Volume, error) {
	cfg := params.Config
	otelcol := params.OtelCol
	ta := params.TargetAllocator
	collectorCfg, _, err := EffectiveConfig(params)
	if err != nil {
		return nil, err
	}
	hash, err := manifestutils.GetConfigMapSHA(collectorCfg)
	if err != nil {
		return nil, err
	}
	configMapName := naming.ConfigMap(otelcol.Name, hash)
	volumes := []corev1.Volume{{
		Name: naming.ConfigMapVolume(),
		VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: configMapName},
				Items: []corev1.KeyToPath{{
					Key:  cfg.CollectorConfigMapEntry,
					Path: cfg.CollectorConfigMapEntry,
				}},
			},
		},
	}}

	if ta != nil && manifestutils.IsTAMTLSEnabled(ta.Spec.Mtls) {
		clientVolumes, _ := manifestutils.TAClientCertificateVolumes(ta, otelcol.Name)
		volumes = append(volumes, clientVolumes...)
	}

	if len(otelcol.Spec.Volumes) > 0 {
		volumes = append(volumes, otelcol.Spec.Volumes...)
	}

	if len(otelcol.Spec.ConfigMaps) > 0 {
		for keyCfgMap := range otelcol.Spec.ConfigMaps {
			volumes = append(volumes, corev1.Volume{
				Name: naming.ConfigMapExtra(otelcol.Spec.ConfigMaps[keyCfgMap].Name),
				VolumeSource: corev1.VolumeSource{
					ConfigMap: &corev1.ConfigMapVolumeSource{
						LocalObjectReference: corev1.LocalObjectReference{
							Name: otelcol.Spec.ConfigMaps[keyCfgMap].Name,
						},
					},
				},
			})
		}
	}

	return volumes, nil
}
