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
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/certmanager"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/openshift"
	"github.com/open-telemetry/opentelemetry-operator/internal/autodetect/prometheus"
	"github.com/open-telemetry/opentelemetry-operator/internal/config"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests"
	"github.com/open-telemetry/opentelemetry-operator/internal/manifests/manifestutils"
	"github.com/open-telemetry/opentelemetry-operator/internal/naming"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
	"github.com/open-telemetry/opentelemetry-operator/pkg/featuregate"
)

func TestDesiredConfigMap(t *testing.T) {
	expectedLables := map[string]string{
		"app.kubernetes.io/managed-by": "opentelemetry-operator",
		"app.kubernetes.io/instance":   "default.test",
		"app.kubernetes.io/part-of":    "opentelemetry",
		"app.kubernetes.io/version":    "0.47.0",
	}

	t.Run("should return expected collector config map", func(t *testing.T) {
		expectedData := map[string]string{
			"collector.yaml": `receivers:
  jaeger:
    protocols:
      grpc:
  prometheus:
    config:
      scrape_configs:
      - job_name: otel-collector
        scrape_interval: 10s
        static_configs:
          - targets: [ '0.0.0.0:8888', '0.0.0.0:9999' ]

exporters:
  debug:

service:
  pipelines:
    metrics:
      receivers: [prometheus, jaeger]
      exporters: [debug]`,
		}

		param := deploymentParams()
		hash, _ := manifestutils.GetConfigMapSHA(param.OtelCol.Spec.Config)
		expectedName := naming.ConfigMap("test", hash)

		expectedLables["app.kubernetes.io/component"] = "opentelemetry-collector"
		expectedLables["app.kubernetes.io/name"] = "test-collector"
		expectedLables["app.kubernetes.io/version"] = "0.47.0"

		actual, err := ConfigMap(param)

		assert.NoError(t, err)
		assert.Equal(t, expectedName, actual.Name)
		assert.Equal(t, expectedLables, actual.Labels)
		assert.Equal(t, len(expectedData), len(actual.Data))
		for k, expected := range expectedData {
			assert.YAMLEq(t, expected, actual.Data[k])
		}
	})

	t.Run("should return expected escaped collector config map with target_allocator config block", func(t *testing.T) {
		expectedData := map[string]string{
			"collector.yaml": `exporters:
  debug:
receivers:
  prometheus:
    config: {}
    target_allocator:
      collector_id: ${POD_NAME}
      endpoint: http://test-targetallocator.default.svc:80
      interval: 30s
service:
  pipelines:
    metrics:
      exporters:
      - debug
      receivers:
      - prometheus
`,
		}

		param, err := newParams("test/test-img", "testdata/http_sd_config_servicemonitor_test.yaml", nil)
		assert.NoError(t, err)

		hash, _ := manifestutils.GetConfigMapSHA(param.OtelCol.Spec.Config)
		expectedName := naming.ConfigMap("test", hash)

		expectedLables["app.kubernetes.io/component"] = "opentelemetry-collector"
		expectedLables["app.kubernetes.io/name"] = "test-collector"
		expectedLables["app.kubernetes.io/version"] = "latest"

		param.OtelCol.Spec.TargetAllocator.Enabled = true
		actual, err := ConfigMap(param)

		assert.NoError(t, err)
		assert.Equal(t, expectedName, actual.Name)
		assert.Equal(t, expectedLables, actual.Labels)
		assert.Equal(t, len(expectedData), len(actual.Data))
		for k, expected := range expectedData {
			assert.YAMLEq(t, expected, actual.Data[k])
		}

		// Reset the value
		expectedLables["app.kubernetes.io/version"] = "0.47.0"
		assert.NoError(t, err)
	})

	t.Run("should return expected escaped collector config map with target_allocator and https config block", func(t *testing.T) {
		expectedData := map[string]string{
			"collector.yaml": `exporters:
  debug:
receivers:
  prometheus:
    config: {}
    target_allocator:
      collector_id: ${POD_NAME}
      endpoint: https://test-targetallocator.default.svc:443
      interval: 30s
      tls:
        ca_file: /tls/ca.crt
        cert_file: /tls/tls.crt
        key_file: /tls/tls.key
        reload_interval: 5m
service:
  pipelines:
    metrics:
      exporters:
      - debug
      receivers:
      - prometheus
`,
		}
		param, err := newParams("test/test-img", "testdata/http_sd_config_servicemonitor_test.yaml", &config.Config{
			CollectorImage:              defaultCollectorImage,
			TargetAllocatorImage:        defaultTaAllocationImage,
			OpenShiftRoutesAvailability: openshift.RoutesAvailable,
			PrometheusCRAvailability:    prometheus.Available,
			CertManagerAvailability:     certmanager.Available,
		})
		require.NoError(t, err)

		hash, _ := manifestutils.GetConfigMapSHA(param.OtelCol.Spec.Config)
		expectedName := naming.ConfigMap("test", hash)

		expectedLables["app.kubernetes.io/component"] = "opentelemetry-collector"
		expectedLables["app.kubernetes.io/name"] = "test-collector"
		expectedLables["app.kubernetes.io/version"] = "latest"

		param.OtelCol.Spec.TargetAllocator.Enabled = true
		param.TargetAllocator = &v1alpha1.TargetAllocator{}
		param.TargetAllocator.Name = param.OtelCol.Name
		param.TargetAllocator.Namespace = param.OtelCol.Namespace
		param.TargetAllocator.Spec.Mtls = &v1beta1.TargetAllocatorMTLS{Enabled: true}
		actual, err := ConfigMap(param)

		assert.NoError(t, err)
		assert.Equal(t, expectedName, actual.Name)
		assert.Equal(t, expectedLables, actual.Labels)
		assert.Equal(t, len(expectedData), len(actual.Data))
		for k, expected := range expectedData {
			assert.YAMLEq(t, expected, actual.Data[k])
		}

		// Reset the value
		expectedLables["app.kubernetes.io/version"] = "0.47.0"
		assert.NoError(t, err)
	})

	t.Run("should use the standalone TargetAllocator's own name for the https endpoint", func(t *testing.T) {
		// Guards against https://github.com/open-telemetry/opentelemetry-operator/issues/4297:
		// a collector associated with a standalone TargetAllocator CR (e.g. via the
		// opentelemetry.io/target-allocator label) must address the TA by its own name,
		// not the collector's, since the two commonly differ in that scenario.
		expectedData := map[string]string{
			"collector.yaml": `exporters:
  debug:
receivers:
  prometheus:
    config: {}
    target_allocator:
      collector_id: ${POD_NAME}
      endpoint: https://standalone-ta-targetallocator.default.svc:443
      interval: 30s
      tls:
        ca_file: /tls/ca.crt
        cert_file: /tls/tls.crt
        key_file: /tls/tls.key
        reload_interval: 5m
service:
  pipelines:
    metrics:
      exporters:
      - debug
      receivers:
      - prometheus
`,
		}
		param, err := newParams("test/test-img", "testdata/http_sd_config_servicemonitor_test.yaml", &config.Config{
			CollectorImage:              defaultCollectorImage,
			TargetAllocatorImage:        defaultTaAllocationImage,
			OpenShiftRoutesAvailability: openshift.RoutesAvailable,
			PrometheusCRAvailability:    prometheus.Available,
			CertManagerAvailability:     certmanager.Available,
		})
		require.NoError(t, err)

		param.OtelCol.Spec.TargetAllocator.Enabled = true
		param.TargetAllocator = &v1alpha1.TargetAllocator{}
		param.TargetAllocator.Name = "standalone-ta"
		param.TargetAllocator.Namespace = param.OtelCol.Namespace
		param.TargetAllocator.Spec.Mtls = &v1beta1.TargetAllocatorMTLS{Enabled: true}
		actual, err := ConfigMap(param)

		assert.NoError(t, err)
		assert.Equal(t, len(expectedData), len(actual.Data))
		for k, expected := range expectedData {
			assert.YAMLEq(t, expected, actual.Data[k])
		}
	})

	t.Run("Should return expected collector config map without mTLS config", func(t *testing.T) {
		expectedData := map[string]string{
			"collector.yaml": `exporters:
  debug:
receivers:
  prometheus:
    config:
      scrape_configs:
      - job_name: serviceMonitor/test/test/0
        static_configs:
        - targets: ["prom.domain:1001", "prom.domain:1002", "prom.domain:1003"]
          labels:
            my: label
        file_sd_configs:
        - files:
          - file2.json
service:
  pipelines:
    metrics:
      exporters:
      - debug
      receivers:
      - prometheus
`,
		}
		param, err := newParams("test/test-img", "testdata/http_sd_config_servicemonitor_test.yaml", &config.Config{
			CollectorImage:              defaultCollectorImage,
			TargetAllocatorImage:        defaultTaAllocationImage,
			OpenShiftRoutesAvailability: openshift.RoutesAvailable,
			PrometheusCRAvailability:    prometheus.Available,
			CertManagerAvailability:     certmanager.Available,
		})
		require.NoError(t, err)
		param.TargetAllocator = nil

		hash, _ := manifestutils.GetConfigMapSHA(param.OtelCol.Spec.Config)
		expectedName := naming.ConfigMap("test", hash)

		expectedLables["app.kubernetes.io/component"] = "opentelemetry-collector"
		expectedLables["app.kubernetes.io/name"] = "test-collector"
		expectedLables["app.kubernetes.io/version"] = "latest"

		actual, err := ConfigMap(param)

		assert.NoError(t, err)
		assert.Equal(t, expectedName, actual.Name)
		assert.Equal(t, expectedLables, actual.Labels)
		assert.Equal(t, len(expectedData), len(actual.Data))
		for k, expected := range expectedData {
			assert.YAMLEq(t, expected, actual.Data[k])
		}

		// Reset the value
		expectedLables["app.kubernetes.io/version"] = "0.47.0"
		assert.NoError(t, err)
	})
}

// setTelemetryPolicyGate sets the operator.telemetrypolicy feature gate for the test and
// restores its previous value afterwards.
func setTelemetryPolicyGate(t *testing.T, enabled bool) {
	t.Helper()
	previous := featuregate.EnableTelemetryPolicy.IsEnabled()
	require.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryPolicy.ID(), enabled))
	t.Cleanup(func() {
		assert.NoError(t, colfg.GlobalRegistry().Set(featuregate.EnableTelemetryPolicy.ID(), previous))
	})
}

// logsPipelineParams returns deploymentParams with a collector config that has a logs pipeline.
func logsPipelineParams(t *testing.T) manifests.Params {
	t.Helper()
	params := deploymentParams()
	cfg := v1beta1.Config{}
	require.NoError(t, go_yaml.Unmarshal([]byte(`receivers:
  otlp:
    protocols:
      grpc: {}
processors:
  batch: {}
exporters:
  debug: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [debug]
`), &cfg))
	params.OtelCol.Spec.Config = cfg
	return params
}

// dropLogsPolicyFor returns a policy that names the collector of logsPipelineParams and drops
// the log records whose body matches regex.
func dropLogsPolicyFor(name, regex string) v1alpha1.TelemetryPolicy {
	return v1alpha1.TelemetryPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: "test"}},
			Policy: v1alpha1.PolicySpec{
				ID:   name,
				Name: name,
				Log: &v1alpha1.LogTarget{
					Match: []v1alpha1.Matcher{{LogField: "body", Regex: &regex}},
					Keep:  "none",
				},
			},
		},
	}
}

func TestConfigMap_WithTelemetryPolicy(t *testing.T) {
	setTelemetryPolicyGate(t, true)
	noPolicy, err := ConfigMap(logsPipelineParams(t))
	require.NoError(t, err)
	require.NotContains(t, noPolicy.Annotations, telemetrypolicy.AnnotationAppliedPolicies)

	t.Run("a valid policy adds its processor", func(t *testing.T) {
		params := logsPipelineParams(t)
		params.TelemetryPolicies = []v1alpha1.TelemetryPolicy{dropLogsPolicyFor("drop-debug", "^DEBUG")}
		specHash, err := manifestutils.GetConfigMapSHA(params.OtelCol.Spec.Config)
		require.NoError(t, err)

		actual, err := ConfigMap(params)

		require.NoError(t, err)
		processorID := "filter/policy-" + telemetrypolicy.ProcessorSuffix("drop-debug")
		assert.Contains(t, actual.Data["collector.yaml"], processorID)
		rendered := v1beta1.Config{}
		require.NoError(t, go_yaml.Unmarshal([]byte(actual.Data["collector.yaml"]), &rendered))
		assert.Equal(t, []string{processorID, "batch"}, rendered.Service.Pipelines["logs"].Processors)
		assert.Contains(t, rendered.Processors.Object, processorID)
		assert.NotEqual(t, noPolicy.Name, actual.Name)
		assert.Equal(t, "drop-debug", actual.Annotations[telemetrypolicy.AnnotationAppliedPolicies])

		afterHash, err := manifestutils.GetConfigMapSHA(params.OtelCol.Spec.Config)
		require.NoError(t, err)
		assert.Equal(t, specHash, afterHash, "ConfigMap must not modify the collector")
	})

	t.Run("the annotation lists applied policies in apply order", func(t *testing.T) {
		params := logsPipelineParams(t)
		params.TelemetryPolicies = []v1alpha1.TelemetryPolicy{
			dropLogsPolicyFor("b-second", "^TRACE"),
			dropLogsPolicyFor("c-invalid", "("),
			dropLogsPolicyFor("a-first", "^DEBUG"),
		}

		actual, err := ConfigMap(params)

		require.NoError(t, err)
		assert.Equal(t, "a-first,b-second", actual.Annotations[telemetrypolicy.AnnotationAppliedPolicies])
	})

	t.Run("only an invalid policy changes nothing", func(t *testing.T) {
		params := logsPipelineParams(t)
		params.TelemetryPolicies = []v1alpha1.TelemetryPolicy{dropLogsPolicyFor("bad-regex", "(")}

		actual, err := ConfigMap(params)

		require.NoError(t, err)
		assert.Equal(t, noPolicy.Name, actual.Name)
		assert.Equal(t, noPolicy.Data, actual.Data)
		assert.Equal(t, noPolicy, actual)
	})

	t.Run("a policy for another collector changes nothing", func(t *testing.T) {
		params := logsPipelineParams(t)
		policy := dropLogsPolicyFor("drop-debug", "^DEBUG")
		policy.Spec.TargetRefs = []v1alpha1.TelemetryTargetRef{{Name: "other"}}
		params.TelemetryPolicies = []v1alpha1.TelemetryPolicy{policy}

		actual, err := ConfigMap(params)

		require.NoError(t, err)
		assert.Equal(t, noPolicy, actual)
	})
}

func TestConfigMap_TelemetryPolicyGateDisabled(t *testing.T) {
	setTelemetryPolicyGate(t, false)
	noPolicy, err := ConfigMap(logsPipelineParams(t))
	require.NoError(t, err)
	params := logsPipelineParams(t)
	params.TelemetryPolicies = []v1alpha1.TelemetryPolicy{dropLogsPolicyFor("drop-debug", "^DEBUG")}

	actual, err := ConfigMap(params)

	require.NoError(t, err)
	assert.Equal(t, noPolicy, actual)
}

func TestConfigMap_TelemetryPolicySidecarMode(t *testing.T) {
	setTelemetryPolicyGate(t, true)
	sidecarParams := func(t *testing.T) manifests.Params {
		params := logsPipelineParams(t)
		params.OtelCol.Spec.Mode = v1beta1.ModeSidecar
		return params
	}
	noPolicy, err := ConfigMap(sidecarParams(t))
	require.NoError(t, err)
	params := sidecarParams(t)
	otherCollector := dropLogsPolicyFor("c-other-collector", "^DEBUG")
	otherCollector.Spec.TargetRefs = []v1alpha1.TelemetryTargetRef{{Name: "other"}}
	params.TelemetryPolicies = []v1alpha1.TelemetryPolicy{
		dropLogsPolicyFor("b-drop-trace", "^TRACE"),
		otherCollector,
		dropLogsPolicyFor("a-drop-debug", "^DEBUG"),
	}

	actual, err := ConfigMap(params)

	require.NoError(t, err)
	assert.Equal(t, noPolicy, actual)
	assert.NotContains(t, actual.Annotations, telemetrypolicy.AnnotationAppliedPolicies)

	_, outcomes, err := EffectiveConfig(params)
	require.NoError(t, err)
	unsupported := func(name string) telemetrypolicy.Outcome {
		return telemetrypolicy.Outcome{
			Policy:  name,
			Applied: false,
			Reason:  telemetrypolicy.ReasonUnsupported,
			Message: "sidecar collectors are not supported",
		}
	}
	assert.Equal(t, []telemetrypolicy.Outcome{unsupported("a-drop-debug"), unsupported("b-drop-trace")}, outcomes)
}
