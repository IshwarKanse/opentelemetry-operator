// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TelemetryPolicySpec defines the desired state of TelemetryPolicy.
// It selects OpenTelemetry collectors in the policy's namespace and holds one telemetry
// policy, following the shape of the OpenTelemetry Telemetry Policy proposal (OTEP 4738).
// +kubebuilder:validation:XValidation:rule="(has(self.targetRefs) && size(self.targetRefs) > 0) != has(self.selector)",message="exactly one of targetRefs or selector must be set"
type TelemetryPolicySpec struct {
	// TargetRefs lists the OpenTelemetry collectors, in the policy's namespace, that the
	// policy applies to. Exactly one of targetRefs or selector must be set.
	// +optional
	// +listType=atomic
	TargetRefs []TelemetryTargetRef `json:"targetRefs,omitempty"`

	// Selector selects, by label, the OpenTelemetry collectors in the policy's namespace
	// that the policy applies to. An empty selector selects every collector in the namespace.
	// Exactly one of targetRefs or selector must be set.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`

	// Policy is the telemetry policy to apply to the selected collectors.
	// +required
	Policy PolicySpec `json:"policy"`
}

// TelemetryTargetRef references an OpenTelemetry collector in the policy's namespace.
type TelemetryTargetRef struct {
	// Name of the OpenTelemetryCollector.
	// +required
	Name string `json:"name"`
}

// PolicySpec is a single telemetry policy. It targets exactly one signal.
// +kubebuilder:validation:XValidation:rule="has(self.log) != has(self.trace)",message="exactly one of log or trace must be set"
type PolicySpec struct {
	// ID is the unique identifier of the policy.
	// +required
	ID string `json:"id"`

	// Name is the human-readable name of the policy.
	// +required
	Name string `json:"name"`

	// Description of the policy.
	// +optional
	Description string `json:"description,omitempty"`

	// Enabled turns the policy on or off. The policy is enabled when this is unset.
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// Log is the policy for log records. Exactly one of log or trace must be set.
	// +optional
	Log *LogTarget `json:"log,omitempty"`

	// Trace is the policy for spans. Exactly one of log or trace must be set.
	// +optional
	Trace *TraceTarget `json:"trace,omitempty"`
}

// LogTarget selects log records and says what to do with them.
type LogTarget struct {
	// Match lists the matchers that select log records.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	Match []Matcher `json:"match"`

	// Keep says how many of the selected log records to keep: "all", "none", a percentage
	// such as "10%", or a rate such as "100/s" or "1000/m". Unset means "all".
	// +optional
	// +kubebuilder:validation:Pattern=`^(all|none|(100|[1-9]?[0-9])%|[0-9]+/(s|m))$`
	Keep string `json:"keep,omitempty"`

	// Transform changes the selected log records that are kept.
	// +optional
	Transform *LogTransform `json:"transform,omitempty"`
}

// LogTransform describes changes to log records.
type LogTransform struct {
	// Remove lists the attributes to remove.
	// +optional
	// +listType=atomic
	Remove []FieldRef `json:"remove,omitempty"`
}

// FieldRef references an attribute of a log record or of its resource.
type FieldRef struct {
	// LogAttribute is the name of a log record attribute.
	// +optional
	LogAttribute string `json:"logAttribute,omitempty"`

	// ResourceAttribute is the name of a resource attribute.
	// +optional
	ResourceAttribute string `json:"resourceAttribute,omitempty"`
}

// TraceTarget selects spans and says what to do with them.
type TraceTarget struct {
	// Match lists the matchers that select spans.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	Match []Matcher `json:"match"`

	// Keep says how many of the selected spans to keep. Unset means all of them.
	// +optional
	Keep *TraceKeep `json:"keep,omitempty"`
}

// TraceKeep says how many of the selected spans to keep.
type TraceKeep struct {
	// Percentage of the selected spans to keep, from 0 to 100.
	// +required
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	Percentage int32 `json:"percentage"`
}

// Matcher compares one field of the telemetry with a value.
// Exactly one field key (logField, logAttribute, resourceAttribute, scopeAttribute,
// traceField, spanAttribute) and exactly one match key (exact, regex, startsWith,
// endsWith, contains, exists) must be set.
// +kubebuilder:validation:XValidation:rule="(has(self.logField) ? 1 : 0) + (has(self.logAttribute) ? 1 : 0) + (has(self.resourceAttribute) ? 1 : 0) + (has(self.scopeAttribute) ? 1 : 0) + (has(self.traceField) ? 1 : 0) + (has(self.spanAttribute) ? 1 : 0) == 1",message="exactly one of logField, logAttribute, resourceAttribute, scopeAttribute, traceField or spanAttribute must be set"
// +kubebuilder:validation:XValidation:rule="(has(self.exact) ? 1 : 0) + (has(self.regex) ? 1 : 0) + (has(self.startsWith) ? 1 : 0) + (has(self.endsWith) ? 1 : 0) + (has(self.contains) ? 1 : 0) + (has(self.exists) ? 1 : 0) == 1",message="exactly one of exact, regex, startsWith, endsWith, contains or exists must be set"
type Matcher struct {
	// LogField is a field of the log record: "body" or "severity_text".
	// +optional
	// +kubebuilder:validation:Enum=body;severity_text
	LogField string `json:"logField,omitempty"`

	// LogAttribute is the name of a log record attribute.
	// +optional
	LogAttribute string `json:"logAttribute,omitempty"`

	// ResourceAttribute is the name of a resource attribute.
	// +optional
	ResourceAttribute string `json:"resourceAttribute,omitempty"`

	// ScopeAttribute is the name of an instrumentation scope attribute.
	// +optional
	ScopeAttribute string `json:"scopeAttribute,omitempty"`

	// TraceField is a field of the span: "name".
	// +optional
	// +kubebuilder:validation:Enum=name
	TraceField string `json:"traceField,omitempty"`

	// SpanAttribute is the name of a span attribute.
	// +optional
	SpanAttribute string `json:"spanAttribute,omitempty"`

	// Exact matches when the field equals this value.
	// +optional
	Exact *string `json:"exact,omitempty"`

	// Regex matches when the field matches this regular expression.
	// +optional
	Regex *string `json:"regex,omitempty"`

	// StartsWith matches when the field starts with this value.
	// +optional
	StartsWith *string `json:"startsWith,omitempty"`

	// EndsWith matches when the field ends with this value.
	// +optional
	EndsWith *string `json:"endsWith,omitempty"`

	// Contains matches when the field contains this value.
	// +optional
	Contains *string `json:"contains,omitempty"`

	// Exists matches when the field is present (true) or absent (false).
	// +optional
	Exists *bool `json:"exists,omitempty"`

	// Negate inverts the result of the match.
	// +optional
	Negate bool `json:"negate,omitempty"`

	// CaseInsensitive makes exact, startsWith, endsWith, contains and regex ignore case.
	// +optional
	CaseInsensitive bool `json:"caseInsensitive,omitempty"`
}

// TelemetryPolicyStatus defines the observed state of TelemetryPolicy.
type TelemetryPolicyStatus struct {
	// Conditions represent the latest available observations of the TelemetryPolicy state.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// AppliedTo lists the names of the OpenTelemetry collectors the policy is applied to.
	// +optional
	// +listType=atomic
	AppliedTo []string `json:"appliedTo,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Applied",type="string",JSONPath=".status.conditions[?(@.type==\"Applied\")].status",description="Whether the policy is applied"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
// +operator-sdk:csv:customresourcedefinitions:displayName="Telemetry Policy"

// TelemetryPolicy is the Schema for the telemetrypolicies API.
type TelemetryPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   TelemetryPolicySpec   `json:"spec,omitempty"`
	Status TelemetryPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// TelemetryPolicyList contains a list of TelemetryPolicy.
type TelemetryPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TelemetryPolicy `json:"items"`
}
