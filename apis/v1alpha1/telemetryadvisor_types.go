// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// DefaultAdvisorSamplingPercent is the percent of the telemetry the advisor samples when
	// spec.sampling.percent is unset. It matches the CRD default.
	DefaultAdvisorSamplingPercent int32 = 1
	// DefaultAdvisorSamplingWindow is the window each analysis covers when
	// spec.sampling.window is unset. It matches the CRD default.
	DefaultAdvisorSamplingWindow = 6 * time.Hour
)

// TelemetryAdvisorSpec defines the desired state of TelemetryAdvisor.
// It turns on telemetry analysis for the OpenTelemetry collectors it selects in its
// namespace. The advisor samples their telemetry, finds what could be dropped safely, and
// publishes each finding as a TelemetryRecommendation.
type TelemetryAdvisorSpec struct {
	// Selector selects, by label, the OpenTelemetry collectors in the advisor's namespace
	// to analyze. When unset or empty, every collector in the namespace is selected.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`

	// Signals lists the signals to analyze: "logs", "traces" or both.
	// When unset or empty, both are analyzed.
	// +optional
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum=logs;traces
	// +listType=set
	Signals []string `json:"signals,omitempty"`

	// Sampling says how much of the telemetry the advisor samples, and over what window.
	// +optional
	// +kubebuilder:default={}
	Sampling AdvisorSampling `json:"sampling,omitempty"`

	// Protect says which telemetry the advisor must never recommend dropping.
	// +optional
	// +kubebuilder:default={}
	Protect AdvisorProtect `json:"protect,omitempty"`

	// Ignore lists the fingerprints of findings that the advisor must not recommend again.
	// +optional
	// +listType=set
	Ignore []string `json:"ignore,omitempty"`

	// Evidence says what the advisor puts in the evidence of its recommendations.
	// +optional
	Evidence AdvisorEvidence `json:"evidence,omitempty"`

	// Model is the language model that the advisor uses to describe its findings.
	// +optional
	Model *AdvisorModel `json:"model,omitempty"`

	// Image is the container image of the advisor. When unset, the operator's default
	// advisor image is used.
	// +optional
	Image string `json:"image,omitempty"`
}

// AdvisorSampling says how much of the telemetry the advisor samples.
type AdvisorSampling struct {
	// Percent of the telemetry to sample, from 1 to 100. Defaults to 1.
	// Read it through EffectivePercent.
	// +optional
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Percent int32 `json:"percent,omitempty"`

	// Window is how much recent telemetry each analysis covers. Defaults to 6h.
	// A typed Go client sends an unset window as "0s", which the CRD default does not
	// replace, so read it through EffectiveWindow.
	// +optional
	// +kubebuilder:default="6h"
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Format=duration
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	Window metav1.Duration `json:"window,omitempty"`
}

// EffectivePercent returns the percent of the telemetry to sample:
// DefaultAdvisorSamplingPercent when Percent is zero or negative, otherwise Percent.
func (s AdvisorSampling) EffectivePercent() int32 {
	if s.Percent <= 0 {
		return DefaultAdvisorSamplingPercent
	}
	return s.Percent
}

// EffectiveWindow returns the window each analysis covers:
// DefaultAdvisorSamplingWindow when Window is zero or negative, otherwise Window.
func (s AdvisorSampling) EffectiveWindow() time.Duration {
	if s.Window.Duration <= 0 {
		return DefaultAdvisorSamplingWindow
	}
	return s.Window.Duration
}

// AdvisorProtect says which telemetry the advisor must never recommend dropping.
type AdvisorProtect struct {
	// MinSeverity protects log records at this severity and above. Defaults to WARN.
	// +optional
	// +kubebuilder:default=WARN
	// +kubebuilder:validation:Enum=TRACE;DEBUG;INFO;WARN;ERROR;FATAL
	MinSeverity string `json:"minSeverity,omitempty"`

	// LogTypes protects log records whose openshift.log.type is one of these values.
	// Defaults to ["audit"]. An empty list protects no log type.
	// +optional
	// +kubebuilder:default={"audit"}
	// +listType=set
	LogTypes []string `json:"logTypes,omitempty"`

	// BodyPatterns protects log records whose body matches one of these regular expressions.
	// Defaults to ["(?i)(error|fail|panic|exception|fatal|warn)"].
	// +optional
	// +kubebuilder:default={"(?i)(error|fail|panic|exception|fatal|warn)"}
	// +listType=atomic
	BodyPatterns []string `json:"bodyPatterns,omitempty"`

	// Namespaces protects the telemetry of workloads in these namespaces.
	// +optional
	// +listType=set
	Namespaces []string `json:"namespaces,omitempty"`

	// TracesWithErrors protects every span of a trace that has a span with an error status.
	// Unset means true.
	// +optional
	TracesWithErrors *bool `json:"tracesWithErrors,omitempty"`
}

// AdvisorEvidence says what the advisor puts in the evidence of its recommendations.
type AdvisorEvidence struct {
	// IncludeSamples puts up to three sample records in each recommendation's evidence.
	// Unset means true.
	// +optional
	IncludeSamples *bool `json:"includeSamples,omitempty"`
}

// AdvisorModel is the language model that the advisor calls.
type AdvisorModel struct {
	// Protocol is the API the model endpoint speaks: "openai" or "anthropic".
	// Defaults to anthropic.
	// +optional
	// +kubebuilder:default=anthropic
	// +kubebuilder:validation:Enum=openai;anthropic
	Protocol string `json:"protocol,omitempty"`

	// Endpoint is the base URL of the model API, such as https://models.example/v1.
	// +required
	// +kubebuilder:validation:MinLength=1
	Endpoint string `json:"endpoint"`

	// Name of the model. Defaults to claude-sonnet-5-5.
	// +optional
	// +kubebuilder:default=claude-sonnet-5-5
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name,omitempty"`

	// CredentialsSecret is the name of a Secret in the advisor's namespace that holds the
	// model API key under the key "api-key".
	// +required
	// +kubebuilder:validation:MinLength=1
	CredentialsSecret string `json:"credentialsSecret"`
}

// TelemetryAdvisorStatus defines the observed state of TelemetryAdvisor.
type TelemetryAdvisorStatus struct {
	// Conditions represent the latest available observations of the TelemetryAdvisor state.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Collectors lists the collectors the advisor selects and the state of their analysis.
	// The operator owns the membership of this list and each entry's name and conflict;
	// the advisor updates findings, recordsSampled and lastAnalysis.
	// +optional
	// +listType=map
	// +listMapKey=name
	Collectors []AdvisorCollectorStatus `json:"collectors,omitempty"`
}

// AdvisorCollectorStatus is the state of the analysis of one collector.
type AdvisorCollectorStatus struct {
	// Name of the OpenTelemetryCollector.
	// +required
	Name string `json:"name"`

	// Conflict is the name of another TelemetryAdvisor that also selects this collector.
	// +optional
	Conflict string `json:"conflict,omitempty"`

	// Findings is the number of recommendations published for this collector.
	// +optional
	Findings int32 `json:"findings"`

	// LastAnalysis is when the advisor last finished analyzing this collector.
	// +optional
	LastAnalysis metav1.Time `json:"lastAnalysis,omitempty"`

	// RecordsSampled is the number of records the last analysis sampled.
	// +optional
	RecordsSampled int64 `json:"recordsSampled"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
// +operator-sdk:csv:customresourcedefinitions:displayName="Telemetry Advisor"

// TelemetryAdvisor is the Schema for the telemetryadvisors API.
type TelemetryAdvisor struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   TelemetryAdvisorSpec   `json:"spec,omitempty"`
	Status TelemetryAdvisorStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// TelemetryAdvisorList contains a list of TelemetryAdvisor.
type TelemetryAdvisorList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TelemetryAdvisor `json:"items"`
}
