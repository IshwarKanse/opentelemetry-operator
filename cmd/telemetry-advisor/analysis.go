// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/analyze"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/candidate"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/intake"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/model"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/publish"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/replay"
	"github.com/open-telemetry/opentelemetry-operator/internal/telemetrypolicy"
)

const (
	// modelKeySecretKey is the key of the model API key in the Secret that
	// spec.model.credentialsSecret names.
	modelKeySecretKey = "api-key"
	// describeTimeout bounds one model call.
	describeTimeout = 30 * time.Second
	// maxModelRegexRunes is the longest regex of a model's description that the advisor tries.
	maxModelRegexRunes = 1000
	// minCoveredWindow is the least time that the estimates take a sample to cover.
	minCoveredWindow = time.Minute
	// describeBackoffPasses is how many passes skip the model for a finding after its description
	// failed: a failing call is retried at most once every describeBackoffPasses+1 passes.
	describeBackoffPasses = 6

	// The resource attributes that name a finding's workload in its matchers.
	containerAttribute = "k8s.container.name"
	serviceAttribute   = "service.name"
)

// newScheme returns the scheme of the advisor's client: the Kubernetes types, for the model
// Secret, and the operator's v1alpha1 types.
func newScheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, err
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		return nil, err
	}
	return s, nil
}

// kubeConfig returns the configuration of the advisor's Kubernetes client: from the kubeconfig
// file at path when it is set, else the pod's in-cluster configuration. It never falls back to
// the KUBECONFIG environment variable or the user's default kubeconfig.
func kubeConfig(path string) (*rest.Config, error) {
	if path != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", path)
		if err != nil {
			return nil, fmt.Errorf("read the kubeconfig %s: %w", path, err)
		}
		return cfg, nil
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("no in-cluster configuration, and no --kubeconfig: %w", err)
	}
	return cfg, nil
}

// newKubeClient returns a client that reads from the API server directly. The advisor may only
// get its model Secret, not list or watch Secrets, so a cache cannot serve it, and status writes
// are read-modify-write.
func newKubeClient(path string) (client.Client, error) {
	cfg, err := kubeConfig(path)
	if err != nil {
		return nil, err
	}
	scheme, err := newScheme()
	if err != nil {
		return nil, err
	}
	return client.New(cfg, client.Options{Scheme: scheme})
}

// runLoop calls pass first after first, then every interval after the end of the previous
// pass, until ctx is done.
func runLoop(ctx context.Context, first, interval time.Duration, pass func(context.Context)) {
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			pass(ctx)
			timer.Reset(interval)
		}
	}
}

// analyzer runs the advisor's analysis passes.
type analyzer struct {
	client    client.Client
	store     *intake.Store
	namespace string
	name      string
	keyFile   string
	publisher *publish.Publisher
	logger    logr.Logger
	newModel  func(spec *v1alpha1.AdvisorModel, apiKey string) (model.Client, error)
	// now is the time of a pass, to compute how long its sample covers.
	now func() time.Time
	// runReplay replays a candidate policy: replay.Run.
	runReplay func(ctx context.Context, p v1alpha1.TelemetryPolicy, s intake.Sample, r protect.Rules) replay.Result
	// started is when the analyzer started: the advisor has been receiving from a collector at
	// most since then.
	started time.Time

	// passes counts the passes, the current one included.
	passes int
	// describeRetry holds, by recommendation name, the first pass that may ask the model again
	// about a finding whose description failed. It lives in memory: a restart resets it.
	describeRetry map[string]int
	// modelUnavailable is set for the rest of a pass once the model refused the key or could not
	// be reached.
	modelUnavailable bool

	// replayMu runs one replay at a time: the engine runs one pass at a time, and a caller waits
	// only a few seconds for its turn.
	replayMu sync.Mutex
	// noModelLogged holds the reasons for running without the model that were logged at info.
	noModelLogged map[string]bool
}

func newAnalyzer(c client.Client, store *intake.Store, opts options, logger logr.Logger) *analyzer {
	return &analyzer{
		client:        c,
		store:         store,
		namespace:     opts.namespace,
		name:          opts.advisor,
		keyFile:       opts.modelKeyFile,
		publisher:     publish.New(c, logger.WithName("publish")),
		logger:        logger.WithName("analysis"),
		newModel:      model.New,
		now:           time.Now,
		runReplay:     replay.Run,
		started:       time.Now(),
		describeRetry: map[string]int{},
		noModelLogged: map[string]bool{},
	}
}

// pass analyzes the telemetry of each collector that the store holds and publishes the
// recommendations. A collector whose analysis fails or panics is logged, and the pass goes on
// with the next one.
func (a *analyzer) pass(ctx context.Context) {
	a.passes++
	a.modelUnavailable = false
	for key, retry := range a.describeRetry {
		if retry <= a.passes {
			delete(a.describeRetry, key)
		}
	}
	var adv v1alpha1.TelemetryAdvisor
	if err := a.client.Get(ctx, client.ObjectKey{Namespace: a.namespace, Name: a.name}, &adv); err != nil {
		a.logger.Error(err, "could not read the TelemetryAdvisor; skipping this analysis pass")
		return
	}
	a.store.SetWindow(adv.Spec.Sampling.EffectiveWindow())
	rules, err := protect.FromSpec(adv.Spec.Protect)
	if err != nil {
		a.logger.Error(err, "the protection rules are not valid; skipping this analysis pass")
		return
	}
	describer := a.modelClient(ctx, adv)

	for _, collector := range a.store.Collectors() {
		if ctx.Err() != nil {
			return
		}
		if err := a.analyzeCollector(ctx, adv, rules, describer, collector); err != nil {
			a.logger.Error(err, "the analysis of a collector failed", "collector", collector)
		}
	}
}

// passStats are the counts of a collector's analysis, for its log line.
type passStats struct {
	findings, accepted, rejected, engineErrors, noCandidate, modelCalls int
	skipped                                                             int64
}

// coveredWindow returns how long a sample that started elapsed ago covers, for the estimates:
// elapsed, at least minCoveredWindow and at most the advisor's window.
func coveredWindow(elapsed, window time.Duration) time.Duration {
	return min(max(elapsed, minCoveredWindow), window)
}

// analyzeCollector analyzes the sample of one collector and publishes its recommendations.
func (a *analyzer) analyzeCollector(ctx context.Context, adv v1alpha1.TelemetryAdvisor, rules protect.Rules, describer model.Client, collector string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	log := a.logger.WithValues("collector", collector)
	sample := a.store.Snapshot(collector)
	now := a.now()
	receivingSince := sample.FirstReceived
	if a.started.After(receivingSince) {
		receivingSince = a.started
	}
	scale := publish.Scale{
		SamplePercent: adv.Spec.Sampling.EffectivePercent(),
		// The estimates of each signal scale by what its sample covers, which the store's caps
		// may shorten; whether the pass may make recommendations stale depends on how long the
		// advisor has been receiving from the collector.
		LogsWindow:  coveredWindow(now.Sub(sample.LogsSince), adv.Spec.Sampling.EffectiveWindow()),
		SpansWindow: coveredWindow(now.Sub(sample.SpansSince), adv.Spec.Sampling.EffectiveWindow()),
		Receiving:   max(now.Sub(receivingSince), 0),
	}
	var findings []analyze.Finding
	for _, signal := range telemetrypolicy.AdvisorSignals(adv) {
		switch signal {
		case telemetrypolicy.SignalLogs:
			scale.LogRecords = int64(sample.Logs.LogRecordCount())
			findings = append(findings, analyze.Logs(sample.Logs, rules)...)
		case telemetrypolicy.SignalTraces:
			scale.Spans = int64(sample.Traces.SpanCount())
			findings = append(findings, analyze.Traces(sample.Traces, rules)...)
		}
	}
	slices.SortStableFunc(findings, func(x, y analyze.Finding) int {
		return cmp.Or(cmp.Compare(y.Bytes, x.Bytes), strings.Compare(x.Fingerprint, y.Fingerprint))
	})

	stats := passStats{findings: len(findings)}
	items, failed := a.candidates(ctx, adv, rules, collector, sample, findings, &stats, log)
	existing, err := publish.Existing(ctx, a.client, adv, collector)
	if err != nil {
		return err
	}
	stats.modelCalls = a.describe(ctx, adv, rules, collector, sample, items, existing, describer)
	log.Info("analyzed the sampled telemetry",
		"logRecords", scale.LogRecords,
		"spans", scale.Spans,
		"coveredLogs", scale.LogsWindow.String(),
		"coveredSpans", scale.SpansWindow.String(),
		"receiving", scale.Receiving.String(),
		"findings", stats.findings,
		"accepted", stats.accepted,
		"rejected", stats.rejected,
		"engineErrors", stats.engineErrors,
		"noCandidate", stats.noCandidate,
		"skipped", stats.skipped,
		"modelCalls", stats.modelCalls,
	)
	// The items whose replay failed in the engine are never published; Sync leaves their
	// recommendations untouched rather than making them stale.
	return a.publisher.Sync(ctx, adv, collector, append(items, failed...), scale)
}

// candidates builds and replays the policy of each finding, largest first, until
// publish.MaxRecommendations are publishable, and returns those, and the items whose replay
// failed in the engine. It leaves out the findings that adv ignores.
func (a *analyzer) candidates(ctx context.Context, adv v1alpha1.TelemetryAdvisor, rules protect.Rules, collector string, sample intake.Sample, findings []analyze.Finding, stats *passStats, log logr.Logger) (items, failed []publish.Item) {
	for _, f := range findings {
		if len(items) == publish.MaxRecommendations || ctx.Err() != nil {
			break
		}
		if slices.Contains(adv.Spec.Ignore, f.Fingerprint) {
			continue
		}
		policy := candidate.Policy(f, collector, adv.Namespace, rules)
		if !policyOfSignal(policy, f.Signal) {
			stats.noCandidate++
			log.V(1).Info("no candidate for a finding: its policy is not of its signal", "fingerprint", f.Fingerprint, "signal", f.Signal)
			continue
		}
		if _, err := candidate.Manifest(policy, publish.Name(collector, f.Fingerprint)); err != nil {
			stats.noCandidate++
			log.Info("no candidate for a finding", "fingerprint", f.Fingerprint, "reason", err.Error())
			continue
		}
		res := a.replay(ctx, policy, sample, rules)
		stats.skipped += res.Skipped
		if res.Reason == replay.ReasonEngineError {
			stats.engineErrors++
			log.Info("the replay of a candidate failed in the engine", "fingerprint", f.Fingerprint, "message", res.Message)
			failed = append(failed, publish.Item{Finding: f, Policy: policy, Replay: res})
			continue
		}
		if !publish.Publishable(res) {
			stats.rejected++
			log.V(1).Info("the replay rejected a candidate", "fingerprint", f.Fingerprint, "reason", publish.RejectReason(res), "message", res.Message,
				"recordsIn", res.RecordsIn, "dropped", res.Dropped, "protectedDropped", res.ProtectedDropped, "orphanedSpans", res.OrphanedSpans,
				"skipped", res.Skipped, "skippedProtected", res.SkippedProtected)
			continue
		}
		stats.accepted++
		log.V(1).Info("the replay accepted a candidate", "fingerprint", f.Fingerprint, "recordsIn", res.RecordsIn, "dropped", res.Dropped, "skipped", res.Skipped)
		items = append(items, publish.Item{Finding: f, Policy: policy, Replay: res})
	}
	return items, failed
}

// policyOfSignal reports whether policy targets signal, so that a trace finding never becomes a
// log policy.
func policyOfSignal(policy v1alpha1.TelemetryPolicy, signal string) bool {
	switch signal {
	case analyze.SignalLogs:
		return policy.Spec.Policy.Log != nil && policy.Spec.Policy.Trace == nil
	case analyze.SignalTraces:
		return policy.Spec.Policy.Trace != nil && policy.Spec.Policy.Log == nil
	default:
		return false
	}
}

// replay runs one replay at a time.
func (a *analyzer) replay(ctx context.Context, p v1alpha1.TelemetryPolicy, s intake.Sample, r protect.Rules) replay.Result {
	a.replayMu.Lock()
	defer a.replayMu.Unlock()
	return a.runReplay(ctx, p, s, r)
}

// describe sets the description of each item, and returns the number of model calls it made. An
// item whose existing recommendation the model described already keeps that description, and a
// tighter regex that the recommendation's policy holds is tried again on this sample; no model
// call is made for it. Otherwise, with a model, describe asks the model, at most once per item
// with describeTimeout. An item whose description fails keeps the zero description, so that
// Sync writes the rule-based text, and the model is not asked about it again for the next
// describeBackoffPasses passes. Once the model refuses the key or cannot be reached, no call is
// made for the rest of the pass.
func (a *analyzer) describe(ctx context.Context, adv v1alpha1.TelemetryAdvisor, rules protect.Rules, collector string, sample intake.Sample, items []publish.Item, existing map[string]v1alpha1.TelemetryRecommendation, describer model.Client) int {
	log := a.logger.WithValues("collector", collector)
	includeSamples := adv.Spec.Evidence.IncludeSamples == nil || *adv.Spec.Evidence.IncludeSamples
	calls := 0
	for i := range items {
		item := &items[i]
		fp := item.Finding.Fingerprint
		if rec, ok := existing[fp]; ok && rec.Annotations[v1alpha1.AdvisorAnnotationDescribedFingerprint] == fp {
			item.Describe = model.Response{
				Title:       rec.Spec.Title,
				Explanation: rec.Spec.Explanation,
				Risk:        rec.Spec.Risk,
				Regex:       carriedRegex(rec, item.Finding),
			}
			a.tighten(ctx, item, sample, rules)
			continue
		}
		key := publish.Name(collector, fp)
		if describer == nil || a.modelUnavailable || calls == publish.MaxRecommendations || ctx.Err() != nil {
			continue
		}
		if retry, ok := a.describeRetry[key]; ok && a.passes < retry {
			log.V(1).Info("not asking the model again yet about a finding whose description failed", "fingerprint", fp, "retryPass", retry, "pass", a.passes)
			continue
		}
		calls++
		callCtx, cancel := context.WithTimeout(ctx, describeTimeout)
		resp, err := describer.Describe(callCtx, modelRequest(item.Finding, includeSamples))
		cancel()
		if err != nil {
			// The model client's errors hold neither the key nor the endpoint.
			a.describeRetry[key] = a.passes + describeBackoffPasses + 1
			if model.IsUnavailable(err) {
				a.modelUnavailable = true
				log.Info("the model is unavailable; describing the remaining findings by rule in this pass", "fingerprint", fp, "error", err.Error())
				continue
			}
			log.Info("the model could not describe a finding; using the rule-based text", "fingerprint", fp, "error", err.Error())
			continue
		}
		delete(a.describeRetry, key)
		item.Describe = resp
		a.tighten(ctx, item, sample, rules)
	}
	return calls
}

// tighten tries the regex of an item's description as a second body regex matcher, right after
// its finding's body regex: the policy then selects only the records that both match, so it is
// never broader than the finding's template, whatever regex the model returns. It adopts the
// tighter policy only when it stays within the matchers the CRD allows, its replay is
// publishable, and it drops no more records than the item's policy; the replay, not the model,
// decides. Only log findings have a body regex.
func (a *analyzer) tighten(ctx context.Context, item *publish.Item, sample intake.Sample, rules protect.Rules) {
	regex := item.Describe.Regex
	if regex == "" {
		return
	}
	log := a.logger.WithValues("fingerprint", item.Finding.Fingerprint)
	switch {
	case item.Finding.Signal != analyze.SignalLogs:
		log.V(1).Info("ignoring the model's regex for a finding that is not of logs")
		return
	case utf8.RuneCountInString(regex) > maxModelRegexRunes:
		log.V(1).Info("ignoring the model's regex: it is too long", "runes", utf8.RuneCountInString(regex))
		return
	}
	if _, err := regexp.Compile(regex); err != nil {
		log.V(1).Info("ignoring the model's regex: it is not RE2", "error", err.Error())
		return
	}
	if template, ok := findingBodyRegex(item.Finding); ok && template == regex {
		return
	}
	tighter, ok := withBodyRegex(item.Policy, len(item.Finding.Match), regex)
	if !ok {
		log.V(1).Info("ignoring the model's regex: the policy has no body regex to narrow")
		return
	}
	if err := candidate.CheckMatchers(tighter); err != nil {
		log.V(1).Info("ignoring the model's regex: the policy has no room for another matcher", "reason", err.Error())
		return
	}
	res := a.replay(ctx, tighter, sample, rules)
	if !publish.Publishable(res) || res.Dropped > item.Replay.Dropped {
		log.V(1).Info("keeping the finding's regex alone", "reason", publish.RejectReason(res), "dropped", res.Dropped, "originalDropped", item.Replay.Dropped)
		return
	}
	log.V(1).Info("adopting the model's tighter regex", "dropped", res.Dropped, "originalDropped", item.Replay.Dropped)
	item.Policy = tighter
	item.Replay = res
}

// withBodyRegex returns a copy of policy with a body regex matcher of regex inserted at index,
// right after the finding's body regex at index-1, which must be a body regex matcher. The
// finding's matchers come first in a log policy, its body regex last among them, so index is
// len(finding.Match): the exclusions after it may also match the body.
func withBodyRegex(policy v1alpha1.TelemetryPolicy, index int, regex string) (v1alpha1.TelemetryPolicy, bool) {
	if policy.Spec.Policy.Log == nil || index < 1 || index > len(policy.Spec.Policy.Log.Match) || !isBodyRegex(policy.Spec.Policy.Log.Match[index-1]) {
		return policy, false
	}
	out := *policy.DeepCopy()
	out.Spec.Policy.Log.Match = slices.Insert(out.Spec.Policy.Log.Match, index, v1alpha1.Matcher{LogField: "body", Regex: &regex})
	return out, true
}

// carriedRegex returns the model's body regex that the policy of an existing recommendation holds
// right after the finding's body regex, or "" when it holds none, or when its finding's body
// regex is not the finding's.
func carriedRegex(rec v1alpha1.TelemetryRecommendation, f analyze.Finding) string {
	template, ok := findingBodyRegex(f)
	index := len(f.Match)
	if !ok || rec.Spec.Policy.Log == nil || index >= len(rec.Spec.Policy.Log.Match) {
		return ""
	}
	previous, m := rec.Spec.Policy.Log.Match[index-1], rec.Spec.Policy.Log.Match[index]
	if !isBodyRegex(previous) || *previous.Regex != template || !isBodyRegex(m) || *m.Regex == template {
		return ""
	}
	return *m.Regex
}

// findingBodyRegex returns the body regex of a finding, its last matcher, and whether it has one.
func findingBodyRegex(f analyze.Finding) (string, bool) {
	if len(f.Match) == 0 || !isBodyRegex(f.Match[len(f.Match)-1]) {
		return "", false
	}
	return *f.Match[len(f.Match)-1].Regex, true
}

func isBodyRegex(m v1alpha1.Matcher) bool {
	return m.LogField == "body" && m.Regex != nil && !m.Negate
}

// modelRequest returns what the model gets of a finding. The finding's matchers name its
// workload: the namespace and container of logs, or the service of spans, which stands for the
// container. The template is the body regex of logs, or the route of spans. The samples are
// left out unless includeSamples.
func modelRequest(f analyze.Finding, includeSamples bool) model.Request {
	r := model.Request{Signal: f.Signal, Kind: f.Kind, SharePercent: f.SharePercent}
	for _, m := range f.Match {
		if m.Negate {
			continue
		}
		switch {
		case m.Exact != nil && m.ResourceAttribute == protect.NamespaceAttribute:
			r.Namespace = *m.Exact
		case m.Exact != nil && (m.ResourceAttribute == containerAttribute || m.ResourceAttribute == serviceAttribute):
			r.Container = *m.Exact
		case isBodyRegex(m):
			r.Template = *m.Regex
		case m.Exact != nil && m.SpanAttribute != "":
			r.Template = *m.Exact
		}
	}
	if includeSamples {
		r.Samples = f.Samples
	}
	return r
}

// modelClient returns the client of the advisor's model for this pass, or nil to describe the
// findings by rule: when the advisor has no model, the key cannot be read, or the client cannot
// be built. Neither the key nor the endpoint is ever logged.
func (a *analyzer) modelClient(ctx context.Context, adv v1alpha1.TelemetryAdvisor) model.Client {
	spec := adv.Spec.Model
	if spec == nil {
		return nil
	}
	key, ok := a.modelKey(ctx, spec)
	if !ok {
		return nil
	}
	c, err := a.newModel(spec, key)
	if err != nil {
		a.noModel("unusable", "the model cannot be used; no model this pass", "error", err.Error())
		return nil
	}
	return c
}

// modelKey returns the model API key: from --model-key-file when it is set, else from the Secret
// that spec.model.credentialsSecret names, read at each pass. The operator lets the advisor get
// that Secret only when the Secret carries the opt-in label.
func (a *analyzer) modelKey(ctx context.Context, spec *v1alpha1.AdvisorModel) (string, bool) {
	if a.keyFile != "" {
		data, err := os.ReadFile(a.keyFile)
		if err != nil {
			a.noModel("keyFile", "could not read the model key file; no model this pass", "error", err.Error())
			return "", false
		}
		return string(data), true
	}

	var secret corev1.Secret
	err := a.client.Get(ctx, client.ObjectKey{Namespace: a.namespace, Name: spec.CredentialsSecret}, &secret)
	switch {
	case apierrors.IsForbidden(err):
		a.noModel("forbidden", "the advisor may not read the model Secret, which must carry the label opentelemetry.io/telemetry-advisor naming the advisor; no model this pass", "secret", spec.CredentialsSecret)
		return "", false
	case apierrors.IsNotFound(err):
		a.noModel("notFound", "the model Secret does not exist; no model this pass", "secret", spec.CredentialsSecret)
		return "", false
	case err != nil:
		a.noModel("readError", "could not read the model Secret; no model this pass", "secret", spec.CredentialsSecret, "error", err.Error())
		return "", false
	}
	key := string(secret.Data[modelKeySecretKey])
	if strings.TrimSpace(key) == "" {
		a.noModel("noKey", "the model Secret has no "+modelKeySecretKey+" key; no model this pass", "secret", spec.CredentialsSecret)
		return "", false
	}
	return key, true
}

// noModel logs why the pass runs without the model: at info the first time for each reason,
// then at debug.
func (a *analyzer) noModel(reason, msg string, keysAndValues ...any) {
	if a.noModelLogged[reason] {
		a.logger.V(1).Info(msg, keysAndValues...)
		return
	}
	a.noModelLogged[reason] = true
	a.logger.Info(msg, keysAndValues...)
}
