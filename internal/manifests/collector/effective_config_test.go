// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"testing"

	go_yaml "github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	colfg "go.opentelemetry.io/collector/featuregate"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
	autodetectcollector "github.com/open-telemetry/opentelemetry-operator/internal/autodetect/collector"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/rbac"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/manifestutils"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

// setTelemetryAdvisorGate sets the operator.telemetryadvisor feature gate for the test and
// restores its previous value afterwards.
func setTelemetryAdvisorGate(t *testing.T, enabled bool) {
	t.Helper()
	previous := featuregate.EnableTelemetryAdvisor.IsEnabled()
	require.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryAdvisor.ID(), enabled))
	t.Cleanup(func() {
		assert.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryAdvisor.ID(), previous))
	})
}

// testAdvisor returns an advisor in the namespace of logsPipelineParams' collector that selects
// every collector there and samples 50 percent.
func testAdvisor() *v1alpha1.TelemetryAdvisor {
	return &v1alpha1.TelemetryAdvisor{
		ObjectMeta: metav1.ObjectMeta{Name: "advisor", Namespace: "default"},
		Spec: v1alpha1.TelemetryAdvisorSpec{
			Sampling: v1alpha1.AdvisorSampling{Percent: 50},
		},
	}
}

// withAdvisorController returns params with the operator able to run the TelemetryAdvisor
// controller: the collector CRDs are available and it can manage Roles and RoleBindings.
func withAdvisorController(params manifests.Params) manifests.Params {
	params.Config.CollectorAvailability = autodetectcollector.Available
	params.Config.Internal.CreateNamespacedRBACPermissions = rbac.Available
	return params
}

// configMapVolumeName returns the name of the ConfigMap that the collector's config volume mounts.
func configMapVolumeName(t *testing.T, params manifests.Params) string {
	t.Helper()
	volumes, err := Volumes(params)
	require.NoError(t, err)
	for _, v := range volumes {
		if v.Name == naming.ConfigMapVolume() {
			require.NotNil(t, v.ConfigMap)
			return v.ConfigMap.Name
		}
	}
	require.Fail(t, "no config map volume")
	return ""
}

func TestEffectiveConfig_TapAfterPolicy(t *testing.T) {
	setTelemetryPolicyGate(t, true)
	setTelemetryAdvisorGate(t, true)
	params := withAdvisorController(logsPipelineParams(t))
	params.TelemetryPolicies = []v1alpha1.TelemetryPolicy{dropLogsPolicyFor("drop-debug", "^DEBUG")}
	params.TelemetryAdvisor = testAdvisor()
	specHash, err := manifestutils.GetConfigMapSHA(params.OtelCol.Spec.Config)
	require.NoError(t, err)
	policyOnly := withAdvisorController(logsPipelineParams(t))
	policyOnly.TelemetryPolicies = params.TelemetryPolicies
	withoutTap, err := ConfigMap(policyOnly)
	require.NoError(t, err)

	cfg, outcomes, err := EffectiveConfig(params)

	require.NoError(t, err)
	require.Len(t, outcomes, 1)
	assert.True(t, outcomes[0].Applied)
	policyProcessor := "filter/policy-" + telemetrypolicy.ProcessorSuffix("drop-debug")
	logs := cfg.Service.Pipelines["logs"]
	require.NotNil(t, logs)
	assert.Equal(t, []string{policyProcessor, "batch"}, logs.Processors, "the policy processor is in the user pipeline")
	assert.Equal(t, []string{"debug", "forward/telemetryadvisor-logs"}, logs.Exporters, "the tap is the last exporter of the user pipeline")
	tap := cfg.Service.Pipelines["logs/telemetryadvisor"]
	require.NotNil(t, tap)
	assert.NotContains(t, tap.Processors, policyProcessor, "no policy in the advisor pipeline")
	assert.NotContains(t, cfg.Service.Pipelines, "traces/telemetryadvisor")
	assert.Equal(t, map[string]any{
		"endpoint":         "advisor-telemetry-advisor.default.svc:4317",
		"tls":              map[string]any{"insecure": true},
		"headers":          map[string]any{"x-telemetry-collector": "test"},
		"retry_on_failure": map[string]any{"enabled": false},
	}, cfg.Exporters.Object["otlp/telemetryadvisor"])
	sampler, ok := cfg.Processors.Object["probabilistic_sampler/telemetryadvisor-logs"].(map[string]any)
	require.True(t, ok)
	assert.EqualValues(t, 50, sampler["sampling_percentage"])

	actual, err := ConfigMap(params)
	require.NoError(t, err)
	assert.Equal(t, actual.Name, configMapVolumeName(t, params), "the volume mounts the ConfigMap")
	assert.NotEqual(t, withoutTap.Name, actual.Name, "the tap changes the ConfigMap name")
	assert.Equal(t, "drop-debug", actual.Annotations[telemetrypolicy.AnnotationAppliedPolicies])
	rendered := v1beta1.Config{}
	require.NoError(t, go_yaml.Unmarshal([]byte(actual.Data["collector.yaml"]), &rendered))
	assert.Equal(t, []string{"debug", "forward/telemetryadvisor-logs"}, rendered.Service.Pipelines["logs"].Exporters)
	t.Logf("collector.yaml with a policy and a tap:\n%s", actual.Data["collector.yaml"])

	afterHash, err := manifestutils.GetConfigMapSHA(params.OtelCol.Spec.Config)
	require.NoError(t, err)
	assert.Equal(t, specHash, afterHash, "EffectiveConfig must not modify the collector")
}

func TestEffectiveConfig_DefaultSamplingPercent(t *testing.T) {
	setTelemetryAdvisorGate(t, true)
	params := withAdvisorController(logsPipelineParams(t))
	params.TelemetryAdvisor = testAdvisor()
	params.TelemetryAdvisor.Spec.Sampling.Percent = 0

	cfg, _, err := EffectiveConfig(params)

	require.NoError(t, err)
	sampler, ok := cfg.Processors.Object["probabilistic_sampler/telemetryadvisor-logs"].(map[string]any)
	require.True(t, ok)
	assert.EqualValues(t, v1alpha1.DefaultAdvisorSamplingPercent, sampler["sampling_percentage"])
}

func TestEffectiveConfig_NoTapForSidecar(t *testing.T) {
	setTelemetryAdvisorGate(t, true)
	sidecarParams := func(t *testing.T) manifests.Params {
		params := withAdvisorController(logsPipelineParams(t))
		params.OtelCol.Spec.Mode = v1beta1.ModeSidecar
		return params
	}
	noAdvisor, err := ConfigMap(sidecarParams(t))
	require.NoError(t, err)
	params := sidecarParams(t)
	params.TelemetryAdvisor = testAdvisor()

	cfg, _, err := EffectiveConfig(params)

	require.NoError(t, err)
	assert.NotContains(t, cfg.Service.Pipelines, "logs/telemetryadvisor")
	assert.NotContains(t, cfg.Exporters.Object, "otlp/telemetryadvisor")
	actual, err := ConfigMap(params)
	require.NoError(t, err)
	assert.Equal(t, noAdvisor, actual)
}

func TestConfigMap_NoTapWithoutAdvisor(t *testing.T) {
	setTelemetryAdvisorGate(t, false)
	baseline, err := ConfigMap(logsPipelineParams(t))
	require.NoError(t, err)

	t.Run("gate disabled with an advisor", func(t *testing.T) {
		setTelemetryAdvisorGate(t, false)
		params := logsPipelineParams(t)
		params.TelemetryAdvisor = testAdvisor()

		actual, err := ConfigMap(params)

		require.NoError(t, err)
		assert.Equal(t, baseline, actual)
		assert.Equal(t, baseline.Name, configMapVolumeName(t, params))
	})

	t.Run("gate enabled without an advisor", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)

		actual, err := ConfigMap(withAdvisorController(logsPipelineParams(t)))

		require.NoError(t, err)
		assert.Equal(t, baseline, actual)
	})

	t.Run("gate enabled with an advisor and no logs or traces pipeline", func(t *testing.T) {
		setTelemetryAdvisorGate(t, true)
		params := withAdvisorController(logsPipelineParams(t))
		params.TelemetryAdvisor = testAdvisor()
		params.TelemetryAdvisor.Spec.Signals = []string{"traces"}

		actual, err := ConfigMap(params)

		require.NoError(t, err)
		assert.Equal(t, baseline, actual)
	})
}

// TestConfigMap_NoTapWithoutAdvisorController checks that the operator taps a collector only when
// it runs the TelemetryAdvisor controller, which creates the Service the tap sends to (R47).
func TestConfigMap_NoTapWithoutAdvisorController(t *testing.T) {
	setTelemetryAdvisorGate(t, true)
	baseline, err := ConfigMap(logsPipelineParams(t))
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		modify func(*manifests.Params)
	}{
		{"the operator cannot manage Roles", func(p *manifests.Params) {
			p.Config.Internal.CreateNamespacedRBACPermissions = rbac.NotAvailable
		}},
		{"no collector CRDs", func(p *manifests.Params) {
			p.Config.CollectorAvailability = autodetectcollector.NotAvailable
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := withAdvisorController(logsPipelineParams(t))
			params.TelemetryAdvisor = testAdvisor()
			tc.modify(&params)

			cfg, _, err := EffectiveConfig(params)

			require.NoError(t, err)
			assert.NotContains(t, cfg.Service.Pipelines, "logs/telemetryadvisor")
			assert.NotContains(t, cfg.Exporters.Object, "otlp/telemetryadvisor")
			actual, err := ConfigMap(params)
			require.NoError(t, err)
			assert.Equal(t, baseline, actual)
			assert.Equal(t, baseline.Name, configMapVolumeName(t, params))
		})
	}

	t.Run("the operator runs the controller", func(t *testing.T) {
		params := withAdvisorController(logsPipelineParams(t))
		params.TelemetryAdvisor = testAdvisor()

		cfg, _, err := EffectiveConfig(params)

		require.NoError(t, err)
		assert.Contains(t, cfg.Service.Pipelines, "logs/telemetryadvisor")
	})
}
