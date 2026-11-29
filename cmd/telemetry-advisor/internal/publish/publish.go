// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package publish writes the telemetry advisor's findings as TelemetryRecommendations and keeps
// their state: Proposed when published, Applied while a TelemetryPolicy created from one is
// applied, and Stale when its finding is no longer found.
package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/yaml"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/candidate"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/model"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/replay"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

const (
	// MaxRecommendations is the most recommendations that a pass publishes for a collector: those
	// of the largest findings by bytes.
	MaxRecommendations = 20
	// AnnotationStalePasses is the annotation on a TelemetryRecommendation that counts the
	// consecutive passes that did not find its finding.
	AnnotationStalePasses = "advisor.opentelemetry.io/stale-passes"
	// StalePassesToDelete is the number of consecutive passes without its finding after which a
	// recommendation is deleted.
	StalePassesToDelete = 2
	// MinStaleCoverage is how long the advisor must have been receiving from a collector, or the
	// whole window when that is shorter, for a pass to make a recommendation stale: a shorter
	// sample may simply not hold its finding yet, as after the advisor restarts.
	MinStaleCoverage = 15 * time.Minute
	// ReasonProtectedSkipped is the reason a replay that left protected records out is not
	// published: the replay cannot prove that the policy keeps them.
	ReasonProtectedSkipped = "ProtectedSkipped"

	// policyConditionApplied is the condition of a TelemetryPolicy that is True when the policy is
	// applied to a collector.
	policyConditionApplied = "Applied"
	advisorKind            = "TelemetryAdvisor"
	// maxTitleRunes is the most characters of a title (TelemetryRecommendationSpec.Title).
	maxTitleRunes = 120
	// maxSamples and maxSampleRunes bound the samples of the evidence (RecEvidence.Samples).
	maxSamples     = 3
	maxSampleRunes = 300
	// month is the period of RecEvidence.EstimatedBytesPerMonth.
	month = 30 * 24 * time.Hour
)

// Item is a finding to publish, with the policy proposed for it and the replay of that policy.
type Item struct {
	Finding analyze.Finding
	// Policy is the policy the recommendation proposes; Replay is the result of replaying it.
	Policy v1alpha1.TelemetryPolicy
	Replay replay.Result
	// Describe is the model's description of the finding: the zero value when no model described
	// it in this pass.
	Describe model.Response
}

// Scale is what the evidence of a pass scales its sample by.
type Scale struct {
	// SamplePercent is the percent of the telemetry that the collectors' tap samples.
	SamplePercent int32
	// LogsWindow and SpansWindow are the times that the log and span samples cover: at most the
	// advisor's window, less until the advisor has received for that long, or when the store's
	// caps evicted older records of the signal. The estimates of a finding scale by the window of
	// its signal, which its evidence shows.
	LogsWindow  time.Duration
	SpansWindow time.Duration
	// Receiving is how long the advisor has been receiving from the collector, which no cap
	// shortens. Below MinStaleCoverage (or the window), the pass makes nothing stale; zero, as
	// when it is unknown, makes nothing stale either.
	Receiving time.Duration
	// LogRecords and Spans are the numbers of log records and spans of the collector that the
	// pass analyzed.
	LogRecords int64
	Spans      int64
}

// percent returns SamplePercent, or the advisor's default when it is zero or negative.
func (s Scale) percent() int32 {
	return v1alpha1.AdvisorSampling{Percent: s.SamplePercent}.EffectivePercent()
}

// window returns the window of signal, or the advisor's default when it is zero or negative.
func (s Scale) window(signal string) time.Duration {
	window := s.LogsWindow
	if signal == analyze.SignalTraces {
		window = s.SpansWindow
	}
	return v1alpha1.AdvisorSampling{Window: metav1.Duration{Duration: window}}.EffectiveWindow()
}

// records returns the number of records of signal that the pass analyzed.
func (s Scale) records(signal string) int64 {
	if signal == analyze.SignalTraces {
		return s.Spans
	}
	return s.LogRecords
}

// Publisher publishes recommendations.
type Publisher struct {
	// Client reads and writes the advisor's objects. It reads from the API server, not a cache:
	// every write is a read-modify-write retried on conflict.
	Client client.Client
	// HTTP reads the collectors' own metrics.
	HTTP *http.Client
	// MetricsURL returns the URL of the own metrics of a collector in a namespace.
	MetricsURL func(collector, namespace string) string
	Logger     logr.Logger
	// Now returns the time of an analysis.
	Now func() time.Time
}

// New returns a publisher that writes through c and reads each collector's metrics at MetricsURL.
func New(c client.Client, logger logr.Logger) *Publisher {
	return &Publisher{
		Client:     c,
		HTTP:       &http.Client{Timeout: MetricsTimeout},
		MetricsURL: MetricsURL,
		Logger:     logger,
		Now:        time.Now,
	}
}

// Sync publishes the recommendations of a pass for a collector, with a new Publisher. See
// Publisher.Sync.
func Sync(ctx context.Context, c client.Client, adv v1alpha1.TelemetryAdvisor, collector string, items []Item, scale Scale) error {
	return New(c, ctrllog.FromContext(ctx).WithName("publish")).Sync(ctx, adv, collector, items, scale)
}

// Sync publishes the recommendations of the items of a pass for a collector, and updates the
// state of the advisor's other recommendations for that collector:
//
//   - It publishes the MaxRecommendations largest items by bytes whose fingerprint adv does not
//     ignore and whose replay is Publishable, each as the recommendation Name(collector,
//     fingerprint), owned by adv. It writes the state with a separate status update.
//   - A recommendation is Applied while a TelemetryPolicy in its namespace names it in the
//     v1alpha1.AdvisorAnnotationRecommendation annotation and has the condition Applied=True;
//     its measuredDropped is then read from the collector's metrics. When that policy goes, the
//     recommendation returns to Proposed.
//   - A recommendation whose finding is not published in this pass becomes Stale, unless it is
//     Applied or was Applied until this pass, and is deleted after StalePassesToDelete
//     consecutive such passes. A pass of a collector that the advisor has been receiving from
//     for less than MinStaleCoverage (or the advisor's window, when shorter) makes nothing
//     stale, and neither does an item whose replay ended in replay.ReasonEngineError for its own
//     recommendation: those are left untouched.
//   - It updates the findings, recordsSampled and lastAnalysis of the collector's entry in the
//     advisor's status.collectors, when there is one.
//
// Sync goes on after a failed write and returns the errors of all of them.
func (p *Publisher) Sync(ctx context.Context, adv v1alpha1.TelemetryAdvisor, collector string, items []Item, scale Scale) error {
	log := p.Logger.WithValues("collector", collector)
	for _, item := range items {
		if !Publishable(item.Replay) {
			log.V(1).Info("not publishing a finding whose replay was rejected", "fingerprint", item.Finding.Fingerprint, "reason", RejectReason(item.Replay), "skipped", item.Replay.Skipped)
		}
	}
	recs, err := list(ctx, p.Client, adv, collector)
	if err != nil {
		return err
	}
	byName := make(map[string]v1alpha1.TelemetryRecommendation, len(recs))
	for _, rec := range recs {
		byName[rec.Name] = rec
	}
	links, err := p.appliedPolicies(ctx, adv.Namespace)
	if err != nil {
		return err
	}
	m := &measurer{p: p, ctx: ctx, collector: collector, namespace: adv.Namespace, log: log}

	var errs []error
	exists := map[string]bool{}
	for name := range byName {
		exists[name] = true
	}
	// held are the recommendations that this pass must not make stale: those of the findings
	// whose replay failed in the engine, or all of them when the advisor has not been receiving
	// from the collector for long. The sample's own span is no guide: under load, the store's
	// caps keep it short however long the advisor has been receiving.
	short := scale.Receiving < min(MinStaleCoverage, adv.Spec.Sampling.EffectiveWindow())
	held := map[string]bool{}
	for _, item := range items {
		if item.Replay.Reason == replay.ReasonEngineError {
			held[Name(collector, item.Finding.Fingerprint)] = true
		}
	}
	if short {
		log.V(1).Info("receiving for too short a time to make recommendations stale", "receiving", scale.Receiving.String())
	}
	published := map[string]bool{}
	for _, item := range Select(adv, items) {
		fp := item.Finding.Fingerprint
		name := Name(collector, fp)
		var existing *v1alpha1.TelemetryRecommendation
		if rec, ok := byName[name]; ok {
			existing = &rec
		}
		spec, described, err := desiredSpec(adv, collector, item, scale, name, existing)
		if err != nil {
			log.Info("not publishing a finding without a candidate", "fingerprint", fp, "reason", err.Error())
			continue
		}
		published[name] = true
		if err = p.write(ctx, adv, collector, name, spec, described, existing); err != nil {
			errs = append(errs, fmt.Errorf("write recommendation %s: %w", name, err))
			continue
		}
		exists[name] = true
		appliedBy := links[name]
		err = p.updateStatus(ctx, adv.Namespace, name, func(st *v1alpha1.TelemetryRecommendationStatus) {
			setState(st, appliedBy, m)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("write the status of recommendation %s: %w", name, err))
		}
	}

	for _, name := range slices.Sorted(maps.Keys(byName)) {
		if published[name] {
			continue
		}
		deleted, err := p.unpublished(ctx, byName[name], links[name], short || held[name], m, log)
		if err != nil {
			errs = append(errs, fmt.Errorf("update recommendation %s: %w", name, err))
		}
		if deleted {
			delete(exists, name)
		}
	}

	if err := p.updateCollector(ctx, adv, collector, len(exists), scale.LogRecords+scale.Spans); err != nil {
		errs = append(errs, fmt.Errorf("update the status of advisor %s: %w", adv.Name, err))
	}
	return errors.Join(errs...)
}

// Publishable reports whether a replay allows publishing its policy: the replay accepted it, and
// none of the records that it left out is protected.
func Publishable(r replay.Result) bool {
	return r.Accepted && r.SkippedProtected == 0
}

// RejectReason returns why a replay that is not Publishable does not allow publishing its
// policy: ReasonProtectedSkipped or the replay's reason.
func RejectReason(r replay.Result) string {
	if r.SkippedProtected > 0 {
		return ReasonProtectedSkipped
	}
	return r.Reason
}

// Select returns, largest first by bytes, the MaxRecommendations largest items whose fingerprint
// adv does not ignore and whose replay is Publishable; of two items with one fingerprint, only
// the larger.
func Select(adv v1alpha1.TelemetryAdvisor, items []Item) []Item {
	ignored := map[string]bool{}
	for _, fp := range adv.Spec.Ignore {
		ignored[fp] = true
	}
	candidates := make([]Item, 0, len(items))
	for _, item := range items {
		if !ignored[item.Finding.Fingerprint] && Publishable(item.Replay) {
			candidates = append(candidates, item)
		}
	}
	slices.SortStableFunc(candidates, func(a, b Item) int {
		return cmp.Or(cmp.Compare(b.Finding.Bytes, a.Finding.Bytes), strings.Compare(a.Finding.Fingerprint, b.Finding.Fingerprint))
	})
	selected := make([]Item, 0, min(len(candidates), MaxRecommendations))
	seen := map[string]bool{}
	for _, item := range candidates {
		if len(selected) == MaxRecommendations {
			break
		}
		if !seen[item.Finding.Fingerprint] {
			seen[item.Finding.Fingerprint] = true
			selected = append(selected, item)
		}
	}
	return selected
}

// Name returns the name of the recommendation of a finding of a collector:
// <collector>-<fingerprint>. When that is not a valid object name, the collector part is made
// valid and cut so that the name keeps the fingerprint.
func Name(collector, fingerprint string) string {
	name := collector + "-" + fingerprint
	if len(validation.IsDNS1123Subdomain(name)) == 0 {
		return name
	}
	prefix := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(collector))
	if keep := validation.DNS1123SubdomainMaxLength - len(fingerprint) - 1; len(prefix) > keep {
		prefix = prefix[:max(keep, 0)]
	}
	prefix = strings.Trim(prefix, "-")
	if prefix == "" {
		return fingerprint
	}
	return prefix + "-" + fingerprint
}

// Existing returns the recommendations of adv for collector by fingerprint.
func Existing(ctx context.Context, c client.Reader, adv v1alpha1.TelemetryAdvisor, collector string) (map[string]v1alpha1.TelemetryRecommendation, error) {
	recs, err := list(ctx, c, adv, collector)
	if err != nil {
		return nil, err
	}
	byFingerprint := make(map[string]v1alpha1.TelemetryRecommendation, len(recs))
	for _, rec := range recs {
		byFingerprint[rec.Spec.Fingerprint] = rec
	}
	return byFingerprint, nil
}

// list returns the recommendations of adv for collector: those in adv's namespace with its
// advisor and collector labels.
func list(ctx context.Context, c client.Reader, adv v1alpha1.TelemetryAdvisor, collector string) ([]v1alpha1.TelemetryRecommendation, error) {
	var recs v1alpha1.TelemetryRecommendationList
	labels := client.MatchingLabels{
		v1alpha1.AdvisorLabelAdvisor:   adv.Name,
		v1alpha1.AdvisorLabelCollector: collector,
	}
	if err := c.List(ctx, &recs, client.InNamespace(adv.Namespace), labels); err != nil {
		return nil, fmt.Errorf("list the recommendations for collector %s: %w", collector, err)
	}
	return recs.Items, nil
}

// appliedPolicies returns, by recommendation name, the name of the TelemetryPolicy in namespace
// that applies the recommendation: the first by name that names it in the recommendation
// annotation, has the condition Applied=True and is not being deleted.
func (p *Publisher) appliedPolicies(ctx context.Context, namespace string) (map[string]string, error) {
	var policies v1alpha1.TelemetryPolicyList
	if err := p.Client.List(ctx, &policies, client.InNamespace(namespace)); err != nil {
		return nil, fmt.Errorf("list the telemetry policies: %w", err)
	}
	slices.SortFunc(policies.Items, func(a, b v1alpha1.TelemetryPolicy) int { return strings.Compare(a.Name, b.Name) })
	links := map[string]string{}
	for _, policy := range policies.Items {
		rec := policy.Annotations[v1alpha1.AdvisorAnnotationRecommendation]
		if rec == "" || policy.DeletionTimestamp != nil || !meta.IsStatusConditionTrue(policy.Status.Conditions, policyConditionApplied) {
			continue
		}
		if _, ok := links[rec]; !ok {
			links[rec] = policy.Name
		}
	}
	return links, nil
}

// desiredSpec returns the spec of the recommendation name of item, and whether its title,
// explanation and risk are a model's description. These are item's description when it has
// one, else the existing recommendation's when the model described its fingerprint, else the
// rule-based text of the finding. It returns an error when the policy has no manifest or does
// not render.
func desiredSpec(adv v1alpha1.TelemetryAdvisor, collector string, item Item, scale Scale, name string, existing *v1alpha1.TelemetryRecommendation) (v1alpha1.TelemetryRecommendationSpec, bool, error) {
	f := item.Finding
	manifest, err := candidate.Manifest(item.Policy, name)
	if err != nil {
		return v1alpha1.TelemetryRecommendationSpec{}, false, err
	}
	rendered, err := renderedConfig(item.Policy)
	if err != nil {
		return v1alpha1.TelemetryRecommendationSpec{}, false, err
	}

	title, explanation, risk := f.Title, "", ruleRisk(f.Kind)
	described := false
	switch {
	case item.Describe.Title != "":
		title, explanation = item.Describe.Title, item.Describe.Explanation
		if validRisk(item.Describe.Risk) {
			risk = item.Describe.Risk
		}
		described = true
	case existing != nil && existing.Annotations[v1alpha1.AdvisorAnnotationDescribedFingerprint] == f.Fingerprint:
		title, explanation = existing.Spec.Title, existing.Spec.Explanation
		if validRisk(existing.Spec.Risk) {
			risk = existing.Spec.Risk
		}
		described = true
	}
	if title = sanitizeTitle(title); title == "" {
		title = sanitizeTitle(f.Title)
	}

	return v1alpha1.TelemetryRecommendationSpec{
		CollectorRef:   collector,
		Signal:         f.Signal,
		Title:          title,
		Explanation:    explanation,
		Risk:           risk,
		Fingerprint:    f.Fingerprint,
		Evidence:       evidence(adv, f, scale),
		Policy:         *item.Policy.Spec.Policy.DeepCopy(),
		Manifest:       manifest,
		RenderedConfig: rendered,
		Replay: v1alpha1.RecReplay{
			RecordsIn:        item.Replay.RecordsIn,
			RecordsDropped:   item.Replay.Dropped,
			RecordsKept:      item.Replay.Kept,
			ProtectedDropped: item.Replay.ProtectedDropped,
			OrphanedSpans:    item.Replay.OrphanedSpans,
			EngineVersion:    item.Replay.EngineVersion,
		},
	}, described, nil
}

// evidence returns what the pass measured for f, scaled to a month of all the telemetry.
func evidence(adv v1alpha1.TelemetryAdvisor, f analyze.Finding, scale Scale) v1alpha1.RecEvidence {
	percent, window := scale.percent(), scale.window(f.Signal)
	ev := v1alpha1.RecEvidence{
		SharePercent:           int32(min(max(f.SharePercent, 0), 100)),
		EstimatedBytesPerMonth: estimate(f.Bytes, percent, window),
		RecordsSampled:         scale.records(f.Signal),
		Window:                 displayWindow(window),
		SamplePercent:          percent,
	}
	if include := adv.Spec.Evidence.IncludeSamples; include == nil || *include {
		for _, sample := range f.Samples {
			if len(ev.Samples) == maxSamples {
				break
			}
			ev.Samples = append(ev.Samples, truncate(sample, maxSampleRunes))
		}
	}
	return ev
}

// displayWindow returns window rounded to the minute as a Go duration string, or window itself
// when it is shorter than half a minute.
func displayWindow(window time.Duration) string {
	if rounded := window.Round(time.Minute); rounded > 0 {
		return rounded.String()
	}
	return window.String()
}

// estimate returns bytes × (100 / percent) × (month / window), rounded, at most math.MaxInt64.
func estimate(bytes int64, percent int32, window time.Duration) int64 {
	v := float64(bytes) * 100 / float64(percent) * (float64(month) / float64(window))
	switch {
	case v >= math.MaxInt64:
		return math.MaxInt64
	case v <= 0:
		return 0
	default:
		return int64(math.Round(v))
	}
}

// renderedConfig returns the YAML of the processor that policy renders to, keyed by its ID, with
// the dollar signs doubled as the overlay writes it into the collector configuration.
func renderedConfig(policy v1alpha1.TelemetryPolicy) (string, error) {
	r, err := telemetrypolicy.Render(policy)
	if err != nil {
		return "", fmt.Errorf("render the policy: %w", err)
	}
	out, err := yaml.Marshal(map[string]any{r.ProcessorID: telemetrypolicy.EscapeDollars(r.Config)})
	if err != nil {
		return "", fmt.Errorf("marshal the rendered processor: %w", err)
	}
	return string(out), nil
}

// ruleRisk is the risk of a finding that no model described: Low for health probes and metrics
// scrapes, Medium otherwise.
func ruleRisk(kind string) string {
	if kind == analyze.KindProbe || kind == analyze.KindScrape {
		return v1alpha1.RecommendationRiskLow
	}
	return v1alpha1.RecommendationRiskMedium
}

func validRisk(risk string) bool {
	return risk == v1alpha1.RecommendationRiskLow || risk == v1alpha1.RecommendationRiskMedium
}

// sanitizeTitle returns title on one line, of at most maxTitleRunes characters: control
// characters, CR and LF among them, become spaces, and runs of white space one space.
func sanitizeTitle(title string) string {
	title = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, title)
	return strings.TrimSpace(truncate(strings.Join(strings.Fields(title), " "), maxTitleRunes))
}

// truncate returns s cut to at most n characters.
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := 0
	for i := range s {
		if runes == n {
			return s[:i]
		}
		runes++
	}
	return s
}

// write creates the recommendation name with spec, or updates the existing one: its labels, its
// owner, the described-fingerprint annotation, and its spec. A published recommendation is not
// stale, so the update removes the stale-passes annotation.
func (p *Publisher) write(ctx context.Context, adv v1alpha1.TelemetryAdvisor, collector, name string, spec v1alpha1.TelemetryRecommendationSpec, described bool, existing *v1alpha1.TelemetryRecommendation) error {
	labels := map[string]string{
		v1alpha1.AdvisorLabelAdvisor:     adv.Name,
		v1alpha1.AdvisorLabelCollector:   collector,
		v1alpha1.AdvisorLabelFingerprint: spec.Fingerprint,
	}
	if existing == nil {
		rec := &v1alpha1.TelemetryRecommendation{
			ObjectMeta: metav1.ObjectMeta{
				Name:            name,
				Namespace:       adv.Namespace,
				Labels:          labels,
				OwnerReferences: []metav1.OwnerReference{ownerReference(adv)},
			},
			Spec: spec,
		}
		if described {
			rec.Annotations = map[string]string{v1alpha1.AdvisorAnnotationDescribedFingerprint: spec.Fingerprint}
		}
		return p.Client.Create(ctx, rec)
	}
	return p.update(ctx, adv.Namespace, name, func(rec *v1alpha1.TelemetryRecommendation) {
		if rec.Labels == nil {
			rec.Labels = map[string]string{}
		}
		maps.Copy(rec.Labels, labels)
		if described {
			setAnnotation(rec, v1alpha1.AdvisorAnnotationDescribedFingerprint, spec.Fingerprint)
		} else {
			delete(rec.Annotations, v1alpha1.AdvisorAnnotationDescribedFingerprint)
		}
		delete(rec.Annotations, AnnotationStalePasses)
		rec.OwnerReferences = withOwner(rec.OwnerReferences, ownerReference(adv))
		rec.Spec = spec
	})
}

// unpublished updates a recommendation whose finding this pass did not publish, and reports
// whether it deleted it:
//   - applied by a policy (appliedBy is not empty), it stays Applied and is never made stale;
//   - Applied until this pass, its policy is gone: it returns to Proposed. Its records were
//     dropped before the tap, so this pass does not count as one without its finding;
//   - otherwise it becomes Stale, and is deleted at the StalePassesToDelete-th consecutive pass
//     without its finding; unless hold, when the pass cannot tell that its finding is gone: then
//     it is left untouched.
func (p *Publisher) unpublished(ctx context.Context, rec v1alpha1.TelemetryRecommendation, appliedBy string, hold bool, m *measurer, log logr.Logger) (bool, error) {
	if appliedBy != "" || rec.Status.State == v1alpha1.RecommendationStateApplied {
		if _, ok := rec.Annotations[AnnotationStalePasses]; ok {
			err := p.update(ctx, rec.Namespace, rec.Name, func(r *v1alpha1.TelemetryRecommendation) {
				delete(r.Annotations, AnnotationStalePasses)
			})
			if err != nil {
				return false, err
			}
		}
		return false, p.updateStatus(ctx, rec.Namespace, rec.Name, func(st *v1alpha1.TelemetryRecommendationStatus) {
			setState(st, appliedBy, m)
		})
	}

	if hold {
		log.V(1).Info("not making a recommendation stale in this pass", "recommendation", rec.Name, "fingerprint", rec.Spec.Fingerprint)
		return false, nil
	}
	passes := stalePasses(rec) + 1
	if passes >= StalePassesToDelete {
		log.Info("deleting a stale recommendation", "recommendation", rec.Name, "fingerprint", rec.Spec.Fingerprint, "stalePasses", passes)
		if err := p.Client.Delete(ctx, &rec); err != nil && !apierrors.IsNotFound(err) {
			return false, err
		}
		return true, nil
	}
	err := p.update(ctx, rec.Namespace, rec.Name, func(r *v1alpha1.TelemetryRecommendation) {
		setAnnotation(r, AnnotationStalePasses, strconv.Itoa(passes))
	})
	if err != nil {
		return false, err
	}
	return false, p.updateStatus(ctx, rec.Namespace, rec.Name, func(st *v1alpha1.TelemetryRecommendationStatus) {
		st.State = v1alpha1.RecommendationStateStale
		st.AppliedBy = ""
		st.MeasuredDropped = 0
	})
}

// stalePasses returns the count of the stale-passes annotation of rec, or 0.
func stalePasses(rec v1alpha1.TelemetryRecommendation) int {
	n, err := strconv.Atoi(rec.Annotations[AnnotationStalePasses])
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// setState sets a recommendation's state: Applied by the policy appliedBy, with the records
// measured as dropped by that policy's processor, or Proposed when appliedBy is empty. A failed
// measurement leaves measuredDropped as it is.
func setState(st *v1alpha1.TelemetryRecommendationStatus, appliedBy string, m *measurer) {
	if appliedBy == "" {
		st.State = v1alpha1.RecommendationStateProposed
		st.AppliedBy = ""
		st.MeasuredDropped = 0
		return
	}
	st.State = v1alpha1.RecommendationStateApplied
	st.AppliedBy = appliedBy
	if dropped, ok := m.dropped(appliedBy); ok {
		st.MeasuredDropped = dropped
	}
}

// update reads the recommendation name, applies mutate and writes it when it changed, retrying
// on a conflict.
func (p *Publisher) update(ctx context.Context, namespace, name string, mutate func(*v1alpha1.TelemetryRecommendation)) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var rec v1alpha1.TelemetryRecommendation
		if err := p.Client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &rec); err != nil {
			return err
		}
		before := rec.DeepCopy()
		mutate(&rec)
		if equality.Semantic.DeepEqual(before, &rec) {
			return nil
		}
		return p.Client.Update(ctx, &rec)
	})
}

// updateStatus reads the recommendation name, applies mutate to its status and writes the status
// when it changed, retrying on a conflict. The API server ignores the status of a create, so a
// new recommendation gets its state here.
func (p *Publisher) updateStatus(ctx context.Context, namespace, name string, mutate func(*v1alpha1.TelemetryRecommendationStatus)) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var rec v1alpha1.TelemetryRecommendation
		if err := p.Client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &rec); err != nil {
			return err
		}
		before := rec.Status
		mutate(&rec.Status)
		if before == rec.Status {
			return nil
		}
		return p.Client.Status().Update(ctx, &rec)
	})
}

// updateCollector sets the findings, recordsSampled and lastAnalysis of collector's entry in the
// status of adv. It never adds or removes an entry: the operator owns the list.
func (p *Publisher) updateCollector(ctx context.Context, adv v1alpha1.TelemetryAdvisor, collector string, findings int, records int64) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var current v1alpha1.TelemetryAdvisor
		if err := p.Client.Get(ctx, client.ObjectKeyFromObject(&adv), &current); err != nil {
			return err
		}
		i := slices.IndexFunc(current.Status.Collectors, func(c v1alpha1.AdvisorCollectorStatus) bool { return c.Name == collector })
		if i < 0 {
			p.Logger.V(1).Info("the advisor's status does not list the collector; not recording its analysis there", "collector", collector)
			return nil
		}
		entry := &current.Status.Collectors[i]
		entry.Findings = int32(min(findings, math.MaxInt32)) //nolint:gosec // clamped to the int32 range
		entry.RecordsSampled = records
		entry.LastAnalysis = metav1.NewTime(p.Now())
		return p.Client.Status().Update(ctx, &current)
	})
}

// ownerReference returns the owner reference of adv's recommendations. It does not block the
// deletion of the advisor: blockOwnerDeletion needs the right to update the advisor's
// finalizers, which the advisor does not have.
func ownerReference(adv v1alpha1.TelemetryAdvisor) metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion: v1alpha1.GroupVersion.String(),
		Kind:       advisorKind,
		Name:       adv.Name,
		UID:        adv.UID,
		Controller: new(true),
	}
}

// withOwner returns refs with owner in place of any reference to a TelemetryAdvisor.
func withOwner(refs []metav1.OwnerReference, owner metav1.OwnerReference) []metav1.OwnerReference {
	out := slices.DeleteFunc(slices.Clone(refs), func(ref metav1.OwnerReference) bool {
		return ref.Kind == advisorKind && strings.HasPrefix(ref.APIVersion, v1alpha1.GroupVersion.Group+"/")
	})
	return append(out, owner)
}

func setAnnotation(rec *v1alpha1.TelemetryRecommendation, key, value string) {
	if rec.Annotations == nil {
		rec.Annotations = map[string]string{}
	}
	rec.Annotations[key] = value
}
