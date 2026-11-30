// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// AdvisorLabelAdvisor is the label on a TelemetryRecommendation that names the
	// TelemetryAdvisor that published it.
	AdvisorLabelAdvisor = "advisor.opentelemetry.io/advisor"
	// AdvisorLabelCollector is the label on a TelemetryRecommendation that names the
	// OpenTelemetryCollector it is for.
	AdvisorLabelCollector = "advisor.opentelemetry.io/collector"
	// AdvisorLabelFingerprint is the label on a TelemetryRecommendation that holds the
	// fingerprint of its finding.
	AdvisorLabelFingerprint = "advisor.opentelemetry.io/fingerprint"
	// AdvisorAnnotationRecommendation is the annotation on a TelemetryPolicy that names the
	// TelemetryRecommendation the policy was created from.
	AdvisorAnnotationRecommendation = "advisor.opentelemetry.io/recommendation"
	// AdvisorAnnotationDescribedFingerprint is the annotation on a TelemetryRecommendation
	// that holds the fingerprint the model has described.
	AdvisorAnnotationDescribedFingerprint = "advisor.opentelemetry.io/described-fingerprint"

	// RecommendationStateProposed means the advisor has published the recommendation and
	// no TelemetryPolicy applies it.
	RecommendationStateProposed = "Proposed"
	// RecommendationStateApplied means a TelemetryPolicy applies the recommendation.
	RecommendationStateApplied = "Applied"
	// RecommendationStateStale means the recommendation is out of date.
	RecommendationStateStale = "Stale"

	// RecommendationRiskLow is the low risk value of a recommendation.
	RecommendationRiskLow = "Low"
	// RecommendationRiskMedium is the medium risk value of a recommendation.
	RecommendationRiskMedium = "Medium"
)

// TelemetryRecommendationSpec defines the desired state of TelemetryRecommendation.
// Only the advisor writes recommendations. Each one carries a finding, its evidence, a
// TelemetryPolicy that acts on the finding, and the result of replaying that policy over
// the sampled telemetry.
type TelemetryRecommendationSpec struct {
	// CollectorRef is the name of the OpenTelemetryCollector, in the recommendation's
	// namespace, that the finding is about.
	// +required
	CollectorRef string `json:"collectorRef"`

	// Signal is the signal of the finding: "logs" or "traces".
	// +required
	// +kubebuilder:validation:Enum=logs;traces
	Signal string `json:"signal"`

	// Title is a short, single-line description of the finding, at most 120 characters.
	// +required
	// +kubebuilder:validation:MaxLength=120
	// +kubebuilder:validation:Pattern=`^[^\r\n]*$`
	Title string `json:"title"`

	// Explanation says, in plain words, what the finding is.
	// +optional
	Explanation string `json:"explanation,omitempty"`

	// Risk of applying the recommendation: "Low" or "Medium".
	// +required
	// +kubebuilder:validation:Enum=Low;Medium
	Risk string `json:"risk"`

	// Fingerprint identifies the finding across analyses.
	// +required
	Fingerprint string `json:"fingerprint"`

	// Evidence is what the advisor measured.
	// +required
	Evidence RecEvidence `json:"evidence"`

	// UsedBy lists the known users of the telemetry, such as dashboards or alerts.
	// +optional
	// +listType=atomic
	UsedBy []string `json:"usedBy,omitempty"`

	// Policy is the telemetry policy that acts on the finding.
	// +required
	Policy PolicySpec `json:"policy"`

	// Manifest is a complete TelemetryPolicy, as YAML, ready to copy.
	// +required
	Manifest string `json:"manifest"`

	// RenderedConfig is the collector processor configuration that the policy renders to,
	// as YAML.
	// +required
	RenderedConfig string `json:"renderedConfig"`

	// Replay is the result of replaying the policy over the sampled telemetry.
	// +required
	Replay RecReplay `json:"replay"`
}

// RecEvidence is what the advisor measured for a finding.
type RecEvidence struct {
	// SharePercent is the finding's share of the sampled bytes of its signal, from 0 to 100:
	// the OTLP size of the finding's sampled records over that of all the sampled records of the
	// signal, protected ones included, rounded down.
	// +required
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	SharePercent int32 `json:"sharePercent"`

	// EstimatedBytesPerMonth is the estimated volume of the finding's records per month.
	// +required
	EstimatedBytesPerMonth int64 `json:"estimatedBytesPerMonth"`

	// RecordsSampled is the number of records of the signal that the analysis sampled.
	// +required
	RecordsSampled int64 `json:"recordsSampled"`

	// Window is the time window the analysis covered, such as "6h".
	// +required
	Window string `json:"window"`

	// SamplePercent is the percent of the telemetry that the analysis sampled.
	// +required
	SamplePercent int32 `json:"samplePercent"`

	// Samples lists up to three sample records of the finding, each at most 300 characters.
	// +optional
	// +kubebuilder:validation:MaxItems=3
	// +kubebuilder:validation:items:MaxLength=300
	// +listType=atomic
	Samples []string `json:"samples,omitempty"`
}

// RecReplay is the result of replaying a policy over the sampled telemetry.
type RecReplay struct {
	// RecordsIn is the number of sampled records the replay read.
	// +required
	RecordsIn int64 `json:"recordsIn"`

	// RecordsDropped is the number of records the policy dropped.
	// +required
	RecordsDropped int64 `json:"recordsDropped"`

	// RecordsKept is the number of records the policy kept.
	// +required
	RecordsKept int64 `json:"recordsKept"`

	// ProtectedDropped is the number of protected records the policy dropped.
	// +required
	ProtectedDropped int64 `json:"protectedDropped"`

	// OrphanedSpans is the number of kept spans whose parent span the policy dropped.
	// +required
	OrphanedSpans int64 `json:"orphanedSpans"`

	// EngineVersion is the version of the engine that ran the replay.
	// +required
	EngineVersion string `json:"engineVersion"`
}

// TelemetryRecommendationStatus defines the observed state of TelemetryRecommendation.
type TelemetryRecommendationStatus struct {
	// State of the recommendation: "Proposed", "Applied" or "Stale".
	// +optional
	// +kubebuilder:validation:Enum=Proposed;Applied;Stale
	State string `json:"state,omitempty"`

	// AppliedBy is the name of the TelemetryPolicy that applies the recommendation.
	// +optional
	AppliedBy string `json:"appliedBy,omitempty"`

	// MeasuredDropped is the filter processor's dropped-record counter of the policy in one
	// collector pod, read through the collector's monitoring Service. It restarts from zero when
	// that pod restarts, and with several pods it is the count of whichever pod answered.
	// +optional
	MeasuredDropped int64 `json:"measuredDropped,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Collector",type="string",JSONPath=".spec.collectorRef",description="The collector the finding is about"
// +kubebuilder:printcolumn:name="Signal",type="string",JSONPath=".spec.signal",description="The signal of the finding"
// +kubebuilder:printcolumn:name="Finding",type="string",JSONPath=".spec.title",description="The finding"
// +kubebuilder:printcolumn:name="Share",type="integer",JSONPath=".spec.evidence.sharePercent",description="The finding's percent of the sampled bytes"
// +kubebuilder:printcolumn:name="Risk",type="string",JSONPath=".spec.risk",description="The risk of applying the recommendation"
// +kubebuilder:printcolumn:name="State",type="string",JSONPath=".status.state",description="Proposed, Applied or Stale"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
// +operator-sdk:csv:customresourcedefinitions:displayName="Telemetry Recommendation"

// TelemetryRecommendation is the Schema for the telemetryrecommendations API.
type TelemetryRecommendation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   TelemetryRecommendationSpec   `json:"spec,omitempty"`
	Status TelemetryRecommendationStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// TelemetryRecommendationList contains a list of TelemetryRecommendation.
type TelemetryRecommendationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TelemetryRecommendation `json:"items"`
}
