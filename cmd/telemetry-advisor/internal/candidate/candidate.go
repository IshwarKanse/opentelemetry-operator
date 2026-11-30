// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package candidate builds the TelemetryPolicy that the telemetry advisor proposes for a finding,
// and the manifest that a recommendation shows for it.
package candidate

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

const (
	// kind is the kind of a TelemetryPolicy.
	kind = "TelemetryPolicy"
	// namePrefix starts the name of every policy the advisor proposes.
	namePrefix = "advisor-"
	// fallbackCollectorPart stands for a collector name of which no character is usable in a
	// policy name, so that the policy name never becomes advisor-<fingerprint>, the name of the
	// console's policy for all collectors.
	fallbackCollectorPart = "collector"
	// maxMatchers is the most matchers the TelemetryPolicy CRD allows in a log target.
	maxMatchers = 32
)

// Policy returns the policy that drops the records of a log finding from a collector in a
// namespace, and keeps the records that the protection rules protect. It is named
// advisor-<collector>-<fingerprint> (see policyName), targets the collector by name, and
// matches the finding's matchers followed by the exclusions of the rules.
//
// For a trace finding, the policy drops the spans that the finding's matchers select (keep
// percentage 0), except those of the protected namespaces. It carries no other exclusions: no
// matcher can tell the spans of a trace with an error from the others, so the replay rejects a
// policy that would drop them. When its spans carry their HTTP status code, the finding's own
// matchers select only successful ones, so a failing probe outside the sample is kept.
func Policy(f analyze.Finding, collector, namespace string, r protect.Rules) v1alpha1.TelemetryPolicy {
	if f.Signal == analyze.SignalTraces {
		return tracePolicy(f, collector, namespace, r)
	}
	name := policyName(collector, f.Fingerprint)
	exclusions := r.Exclusions(f.HasSeverity)
	match := make([]v1alpha1.Matcher, 0, len(f.Match)+len(exclusions))
	for i := range f.Match {
		match = append(match, *f.Match[i].DeepCopy())
	}
	match = append(match, exclusions...)

	return v1alpha1.TelemetryPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: kind},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: collector}},
			Policy: v1alpha1.PolicySpec{
				ID:   name,
				Name: f.Title,
				Log:  &v1alpha1.LogTarget{Match: match, Keep: "none"},
			},
		},
	}
}

// tracePolicy returns the policy of a trace finding: named as policyName says, targeting the
// collector by name, matching the finding's matchers followed by one negated exact matcher on the
// resource attribute k8s.namespace.name per protected namespace, and keeping none of the spans
// they select.
func tracePolicy(f analyze.Finding, collector, namespace string, r protect.Rules) v1alpha1.TelemetryPolicy {
	name := policyName(collector, f.Fingerprint)
	match := make([]v1alpha1.Matcher, 0, len(f.Match)+len(r.Namespaces))
	for i := range f.Match {
		match = append(match, *f.Match[i].DeepCopy())
	}
	for _, protected := range r.Namespaces {
		match = append(match, v1alpha1.Matcher{ResourceAttribute: protect.NamespaceAttribute, Exact: new(protected), Negate: true})
	}

	return v1alpha1.TelemetryPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: kind},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: v1alpha1.TelemetryPolicySpec{
			TargetRefs: []v1alpha1.TelemetryTargetRef{{Name: collector}},
			Policy: v1alpha1.PolicySpec{
				ID:    name,
				Name:  f.Title,
				Trace: &v1alpha1.TraceTarget{Match: match, Keep: &v1alpha1.TraceKeep{Percentage: 0}},
			},
		},
	}
}

// policyName returns the name, and policy ID, of the policy of a finding of a collector:
// advisor-<collector>-<fingerprint>, so that two collectors in one namespace with the same finding
// get distinct policies. When that is not a valid object name, because it is longer than 253
// characters or the collector name does not fit in it, the collector part is lower-cased, every
// character other than a-z, 0-9 and "-" becomes "-", and it is cut and trimmed of dashes, so that
// the name keeps -<fingerprint> whole.
func policyName(collector, fingerprint string) string {
	name := namePrefix + collector + "-" + fingerprint
	if len(validation.IsDNS1123Subdomain(name)) == 0 {
		return name
	}
	part := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(collector))
	if keep := validation.DNS1123SubdomainMaxLength - len(namePrefix) - len(fingerprint) - 1; len(part) > keep {
		part = part[:max(keep, 0)]
	}
	part = strings.Trim(part, "-")
	if part == "" {
		part = fallbackCollectorPart
	}
	return namePrefix + part + "-" + fingerprint
}

// manifest is the YAML shape of a TelemetryPolicy that a recommendation shows: no status and no
// metadata that the API server sets.
type manifest struct {
	APIVersion string                       `json:"apiVersion"`
	Kind       string                       `json:"kind"`
	Metadata   manifestMetadata             `json:"metadata"`
	Spec       v1alpha1.TelemetryPolicySpec `json:"spec"`
}

type manifestMetadata struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations"`
}

// Manifest returns the YAML of a policy to show in the recommendation named recommendation, with
// the annotation that links the policy to that recommendation. It keeps the policy's name,
// namespace, labels, annotations and spec, and nothing else. It returns an error when the policy
// has no name, the recommendation name is empty, or a match list is longer than the CRD allows.
func Manifest(p v1alpha1.TelemetryPolicy, recommendation string) (string, error) {
	if p.Name == "" {
		return "", errors.New("the policy has no name")
	}
	if recommendation == "" {
		return "", errors.New("the recommendation name is empty")
	}
	if err := checkMatchers(p.Spec.Policy); err != nil {
		return "", err
	}

	annotations := maps.Clone(p.Annotations)
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[v1alpha1.AdvisorAnnotationRecommendation] = recommendation

	out, err := yaml.Marshal(manifest{
		APIVersion: v1alpha1.GroupVersion.String(),
		Kind:       kind,
		Metadata: manifestMetadata{
			Name:        p.Name,
			Namespace:   p.Namespace,
			Labels:      p.Labels,
			Annotations: annotations,
		},
		Spec: p.Spec,
	})
	if err != nil {
		return "", fmt.Errorf("marshal policy %s: %w", p.Name, err)
	}
	return string(out), nil
}

// CheckMatchers returns an error when a target of the policy has more matchers than the CRD
// allows, as Manifest does.
func CheckMatchers(p v1alpha1.TelemetryPolicy) error {
	return checkMatchers(p.Spec.Policy)
}

// checkMatchers returns an error when a target of the policy has more matchers than the CRD
// allows, which exclusions for many protected log types or body patterns can cause.
func checkMatchers(policy v1alpha1.PolicySpec) error {
	if policy.Log != nil && len(policy.Log.Match) > maxMatchers {
		return fmt.Errorf("the log policy has %d matchers; the CRD allows at most %d", len(policy.Log.Match), maxMatchers)
	}
	if policy.Trace != nil && len(policy.Trace.Match) > maxMatchers {
		return fmt.Errorf("the trace policy has %d matchers; the CRD allows at most %d", len(policy.Trace.Match), maxMatchers)
	}
	return nil
}
