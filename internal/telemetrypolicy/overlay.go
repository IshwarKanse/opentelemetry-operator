// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package telemetrypolicy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/apis/v1beta1"
)

// AnnotationAppliedPolicies is the annotation of a collector ConfigMap that lists, comma-separated
// and in apply order, the telemetry policies applied to the configuration it holds.
const AnnotationAppliedPolicies = "opentelemetry.io/telemetry-policies"

// Reasons a policy is not applied to a collector configuration.
const (
	ReasonUnsupported        = "Unsupported"
	ReasonInvalid            = "Invalid"
	ReasonNoMatchingPipeline = "NoMatchingPipeline"
)

// advisorPipelineSuffix ends the names of the pipelines the telemetry advisor adds to a collector.
// Policies are never placed in them.
const advisorPipelineSuffix = "/telemetryadvisor"

// Outcome reports what Apply did with one policy.
type Outcome struct {
	// Policy is the name of the TelemetryPolicy.
	Policy string
	// Applied is true when the policy's processor is in at least one pipeline.
	Applied bool
	// Reason is empty when the policy is applied, otherwise ReasonUnsupported, ReasonInvalid
	// or ReasonNoMatchingPipeline.
	Reason string
	// Message describes the outcome.
	Message string
}

// Enabled reports whether p is enabled. A policy is enabled unless spec.policy.enabled is false.
func Enabled(p v1alpha1.TelemetryPolicy) bool {
	return p.Spec.Policy.Enabled == nil || *p.Spec.Policy.Enabled
}

// Targets reports whether p names or selects col, whether or not p is enabled. A policy only
// targets collectors in its own namespace. An empty selector selects every collector and an
// invalid selector selects none.
func Targets(p v1alpha1.TelemetryPolicy, col v1beta1.OpenTelemetryCollector) bool {
	if p.Namespace != col.Namespace {
		return false
	}
	for _, ref := range p.Spec.TargetRefs {
		if ref.Name == col.Name {
			return true
		}
	}
	if p.Spec.Selector == nil {
		return false
	}
	selector, err := metav1.LabelSelectorAsSelector(p.Spec.Selector)
	if err != nil {
		return false
	}
	return selector.Matches(labels.Set(col.Labels))
}

// Select returns the enabled policies that name or select col, sorted by name.
func Select(policies []v1alpha1.TelemetryPolicy, col v1beta1.OpenTelemetryCollector) []v1alpha1.TelemetryPolicy {
	var selected []v1alpha1.TelemetryPolicy
	for _, p := range policies {
		if Enabled(p) && Targets(p, col) {
			selected = append(selected, p)
		}
	}
	sortByName(selected)
	return selected
}

// Apply mutates cfg in place and reports what happened to each policy.
//
// Policies are applied in name order, and the outcomes are in the same order. Each policy is
// rendered to one processor, which is added to cfg.processors and placed in every pipeline of
// the policy's signal ("logs", "logs/...", "traces", "traces/...") except those of the telemetry
// advisor ("<signal>/telemetryadvisor"). In each pipeline the processor goes immediately before
// the first "batch" or "batch/..." processor, or at the end when there is none. A policy that
// cannot be rendered, or that has no pipeline to go in, leaves cfg unchanged.
func Apply(cfg *v1beta1.Config, policies []v1alpha1.TelemetryPolicy) []Outcome {
	ordered := slices.Clone(policies)
	sortByName(ordered)
	outcomes := make([]Outcome, 0, len(ordered))
	for _, p := range ordered {
		outcomes = append(outcomes, apply(cfg, p))
	}
	return outcomes
}

func apply(cfg *v1beta1.Config, p v1alpha1.TelemetryPolicy) Outcome {
	r, err := Render(p)
	if err != nil {
		reason := ReasonInvalid
		if errors.Is(err, ErrUnsupported) {
			reason = ReasonUnsupported
		}
		return Outcome{Policy: p.Name, Reason: reason, Message: err.Error()}
	}

	pipelines := signalPipelines(cfg, r.Signal)
	if len(pipelines) == 0 {
		return Outcome{
			Policy:  p.Name,
			Reason:  ReasonNoMatchingPipeline,
			Message: fmt.Sprintf("the collector has no %s pipeline", r.Signal),
		}
	}

	if cfg.Processors == nil {
		cfg.Processors = &v1beta1.AnyConfig{}
	}
	if cfg.Processors.Object == nil {
		cfg.Processors.Object = map[string]any{}
	}
	cfg.Processors.Object[r.ProcessorID] = escapeDollars(r.Config)
	for _, name := range pipelines {
		pipeline := cfg.Service.Pipelines[name]
		pipeline.Processors = insertProcessor(pipeline.Processors, r.ProcessorID)
	}
	return Outcome{
		Policy:  p.Name,
		Applied: true,
		Message: fmt.Sprintf("added processor %s to pipelines %s", r.ProcessorID, strings.Join(pipelines, ", ")),
	}
}

// signalPipelines returns, sorted, the names of the pipelines of cfg that a processor for signal
// goes in.
func signalPipelines(cfg *v1beta1.Config, signal Signal) []string {
	var names []string
	for name, pipeline := range cfg.Service.Pipelines {
		if pipeline == nil || strings.HasSuffix(name, advisorPipelineSuffix) {
			continue
		}
		if name == string(signal) || strings.HasPrefix(name, string(signal)+"/") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// insertProcessor returns a new slice of processors with id placed before the first batch
// processor, or at the end when there is none. It returns processors unchanged when they already
// hold id.
func insertProcessor(processors []string, id string) []string {
	if slices.Contains(processors, id) {
		return processors
	}
	i := slices.IndexFunc(processors, func(name string) bool {
		return name == "batch" || strings.HasPrefix(name, "batch/")
	})
	if i < 0 {
		i = len(processors)
	}
	return slices.Concat(processors[:i], []string{id}, processors[i:])
}

// EscapeDollars returns a copy of v in which every "$" of a string value is doubled, exactly as
// Apply writes a rendered processor configuration into the collector configuration.
func EscapeDollars(v any) any {
	return escapeDollars(v)
}

// escapeDollars returns a copy of v in which every "$" of a string value is doubled, so that the
// collector's confmap, which expands "${...}" and turns "$$" into "$", reads the original value.
func escapeDollars(v any) any {
	switch value := v.(type) {
	case string:
		return strings.ReplaceAll(value, "$", "$$")
	case map[string]any:
		escaped := make(map[string]any, len(value))
		for k, item := range value {
			escaped[k] = escapeDollars(item)
		}
		return escaped
	case []any:
		escaped := make([]any, len(value))
		for i, item := range value {
			escaped[i] = escapeDollars(item)
		}
		return escaped
	default:
		return v
	}
}

func sortByName(policies []v1alpha1.TelemetryPolicy) {
	slices.SortFunc(policies, func(a, b v1alpha1.TelemetryPolicy) int {
		return strings.Compare(a.Name, b.Name)
	})
}
