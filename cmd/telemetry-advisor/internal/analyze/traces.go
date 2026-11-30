// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// The attributes that the trace analysis reads: service.name of the resource, and the route, path
// and user agent of a span.
const (
	serviceAttribute   = "service.name"
	routeAttribute     = "http.route"
	pathAttribute      = "url.path"
	userAgentAttribute = "user_agent.original"
)

// The span attributes that hold the HTTP response status code: that of the current semantic
// conventions, and the legacy one.
const (
	statusCodeAttribute       = "http.response.status_code"
	legacyStatusCodeAttribute = "http.status_code"
)

// successStatusRegex matches the status codes of a successful probe or scrape: kubelet counts
// 200 to 399 as a probe's success. It is fixed, not taken from the sample, so that a finding's
// policy does not change from pass to pass with the codes the sample holds.
const successStatusRegex = "^[23][0-9][0-9]$"

var successStatus = regexp.MustCompile(successStatusRegex) //nolint:gocritic // the regex the policy renders, kept as written

const (
	// metricsPath is the route of metrics scrapes.
	metricsPath = "/metrics"
	// probeUserAgent starts the user agent of kubelet probes, such as "kube-probe/1.31".
	probeUserAgent = "kube-probe"
	// scrapeUserAgent starts the user agent of Prometheus scrapes, such as "Prometheus/2.53.0".
	scrapeUserAgent = "Prometheus"
)

// probePaths are the routes of health probes.
var probePaths = []string{"/healthz", "/readyz", "/livez"}

// listedPaths are the routes that a trace finding may match: those of health probes and of
// metrics scrapes.
var listedPaths = append(slices.Clone(probePaths), metricsPath)

// traceKey identifies a trace finding: a service, the span attribute that holds the route, and the
// route.
type traceKey struct {
	service, routeKey, route string
}

func compareTraceKeys(a, b traceKey) int {
	return cmp.Or(
		cmp.Compare(a.service, b.service),
		cmp.Compare(a.routeKey, b.routeKey),
		cmp.Compare(a.route, b.route),
	)
}

// spanKey identifies a span of a sample.
type spanKey struct {
	trace pcommon.TraceID
	span  pcommon.SpanID
}

// sampledTrace is what the analysis keeps of one trace of the sample.
type sampledTrace struct {
	id pcommon.TraceID
	// candidate is false once a span of the trace is not a probe or scrape span of the trace's key.
	candidate bool
	// userAgentOnly is true when a span is a probe or scrape by its user agent alone: neither its
	// http.route nor its url.path is a listed path.
	userAgentOnly bool
	key           traceKey
	// parents are the parent span IDs of the trace's spans that have one.
	parents []pcommon.SpanID
	spans   int
	// scrapeSpans is how many of the spans are scrapes: of /metrics or with a Prometheus user
	// agent.
	scrapeSpans int
	// statusSpans and legacyStatusSpans are how many of the spans have the span attribute
	// http.response.status_code, and http.status_code.
	statusSpans, legacyStatusSpans int
	bytes                          int64
	samples                        []string
}

// add adds a span of the trace, of a resource whose service.name is service and whose namespace
// is protected or not.
func (tr *sampledTrace) add(service string, protectedNamespace bool, span ptrace.Span, size int64, r protect.Rules) {
	if !tr.candidate {
		return
	}
	attrs := span.Attributes()
	routeKey, route := listedRoute(attrs)
	switch {
	case r.TracesWithErrors && span.Status().Code() == ptrace.StatusCodeError,
		protectedNamespace,
		service == "",
		failingStatus(attrs):
		tr.candidate = false
		return
	case routeKey == "":
		tr.candidate = false
		tr.userAgentOnly = probeUserAgentOf(attrs)
		return
	}
	scrape := route == metricsPath || strings.HasPrefix(stringAttribute(attrs.Get(userAgentAttribute)), scrapeUserAgent)
	key := traceKey{service: service, routeKey: routeKey, route: route}
	if tr.spans == 0 {
		tr.key = key
	} else if key != tr.key {
		// The finding of the trace's first span would not select this span.
		tr.candidate = false
		return
	}
	if parent := span.ParentSpanID(); !parent.IsEmpty() {
		tr.parents = append(tr.parents, parent)
	}
	tr.spans++
	if scrape {
		tr.scrapeSpans++
	}
	if _, ok := attrs.Get(statusCodeAttribute); ok {
		tr.statusSpans++
	}
	if _, ok := attrs.Get(legacyStatusCodeAttribute); ok {
		tr.legacyStatusSpans++
	}
	tr.bytes += size
	if len(tr.samples) < maxSamples {
		tr.samples = append(tr.samples, sampleText(span.Name()+" "+route))
	}
}

// traceFinding is what the candidate traces of one finding hold.
type traceFinding struct {
	spans, scrapeSpans             int
	statusSpans, legacyStatusSpans int
	bytes                          int64
	samples                        []string
}

// statusCodeKey returns the span attribute that holds the status code of every span of the
// finding: http.response.status_code when every span has it, else http.status_code when every
// span has that, else "".
func (g *traceFinding) statusCodeKey() string {
	switch g.spans {
	case g.statusSpans:
		return statusCodeAttribute
	case g.legacyStatusSpans:
		return legacyStatusCodeAttribute
	default:
		return ""
	}
}

// Traces returns the findings of the spans t, sorted by Bytes, descending: the health probes and
// metrics scrapes that the advisor could recommend dropping, whole traces at a time.
//
// It groups the spans by trace ID across the whole sample. A trace is a candidate when all its
// spans are of resources with the same, non-empty service.name and none of them is in a protected
// namespace (r.Namespaces), and each span is on a listed path: its http.route or url.path is
// /healthz, /readyz, /livez or /metrics. The span's route is that listed value, on http.route
// when both attributes have one, and all the spans of the trace must share one route on one
// attribute, so that the finding's matchers select every span of the trace and only spans on a
// listed path. A trace with a span of status ERROR is not a candidate when r.TracesWithErrors is
// set, nor is a trace with a span whose HTTP status code (http.response.status_code or
// http.status_code) is outside 200 to 399, nor one with a span whose parent is not in the sample,
// which was partly evicted or partly sampled. A probe or scrape known only by its user agent (starting with "kube-probe" or
// "Prometheus"), on a route outside the list, is no finding: a matcher on its route would select
// every request to that route.
//
// It makes a finding of the candidate traces of each service and route that hold at least 1% of
// the OTLP bytes of all of t. A span's size is that of an OTLP message that holds it alone: its
// resource and scope are not counted, as for logs. A finding's kind is "scrape" when most of its
// spans are of /metrics or have a Prometheus user agent, else "probe".
//
// The finding's matchers select its spans by service and route and, when every span of the
// finding has http.response.status_code, or else when every span has http.status_code, by a
// status code of 200 to 399 on that attribute: a failing probe that the sample does not hold is
// then kept. Without such a matcher, a span of the same service and route outside the sample is
// dropped whatever its status, and a span of the same service and route inside a larger trace
// that the sample does not hold would be dropped too, and orphan its children: the sample guards
// only what it contains, through the replay.
func Traces(t ptrace.Traces, r protect.Rules) []Finding {
	if t == (ptrace.Traces{}) {
		return nil
	}
	sizer := newSpanSizer()
	var totalBytes int64
	traces := map[pcommon.TraceID]*sampledTrace{}
	var order []*sampledTrace
	present := map[spanKey]struct{}{}
	for _, rs := range t.ResourceSpans().All() {
		service := stringAttribute(rs.Resource().Attributes().Get(serviceAttribute))
		protectedNamespace := slices.Contains(r.Namespaces, stringAttribute(rs.Resource().Attributes().Get(protect.NamespaceAttribute)))
		for _, ss := range rs.ScopeSpans().All() {
			for _, span := range ss.Spans().All() {
				size := sizer.size(span)
				totalBytes += size
				id := span.TraceID()
				if id.IsEmpty() {
					continue
				}
				present[spanKey{trace: id, span: span.SpanID()}] = struct{}{}
				tr, ok := traces[id]
				if !ok {
					tr = &sampledTrace{id: id, candidate: true}
					traces[id] = tr
					order = append(order, tr)
				}
				tr.add(service, protectedNamespace, span, size, r)
			}
		}
	}
	if totalBytes == 0 {
		return nil
	}

	groups := map[traceKey]*traceFinding{}
	userAgentOnly := 0
	for _, tr := range order {
		if tr.userAgentOnly {
			userAgentOnly++
		}
		if !tr.candidate || !tr.whole(present) {
			continue
		}
		g, ok := groups[tr.key]
		if !ok {
			g = &traceFinding{}
			groups[tr.key] = g
		}
		g.spans += tr.spans
		g.scrapeSpans += tr.scrapeSpans
		g.statusSpans += tr.statusSpans
		g.legacyStatusSpans += tr.legacyStatusSpans
		g.bytes += tr.bytes
		for _, sample := range tr.samples {
			if len(g.samples) < maxSamples {
				g.samples = append(g.samples, sample)
			}
		}
	}
	if userAgentOnly > 0 {
		logger.V(1).Info("skipped probe and scrape traces known only by their user agent", "traces", userAgentOnly)
	}

	// Findings in the order of their keys, then a stable sort, so that findings of equal bytes
	// always come in the same order.
	var findings []Finding
	for _, key := range slices.SortedFunc(maps.Keys(groups), compareTraceKeys) {
		g := groups[key]
		share := min(int(g.bytes*100/totalBytes), 100)
		if share < minSharePercent {
			continue
		}
		kind := KindProbe
		if 2*g.scrapeSpans > g.spans {
			kind = KindScrape
		}
		match := []v1alpha1.Matcher{
			{ResourceAttribute: serviceAttribute, Exact: new(key.service)},
			{SpanAttribute: key.routeKey, Exact: new(key.route)},
		}
		if statusKey := g.statusCodeKey(); statusKey != "" {
			match = append(match, v1alpha1.Matcher{SpanAttribute: statusKey, Regex: new(successStatusRegex)})
		}
		findings = append(findings, Finding{
			Signal:       SignalTraces,
			Kind:         kind,
			Fingerprint:  traceFingerprint(key.service, key.routeKey, key.route),
			Title:        traceTitle(kind, key.service, key.route),
			Match:        match,
			Records:      g.spans,
			Bytes:        g.bytes,
			SharePercent: share,
			Samples:      slices.Clone(g.samples),
		})
	}
	slices.SortStableFunc(findings, func(a, b Finding) int { return cmp.Compare(b.Bytes, a.Bytes) })
	return findings
}

// failingStatus reports whether a span with attrs has the span attribute
// http.response.status_code or http.status_code with a value that successStatusRegex does not
// match, such as a probe that failed with 503.
func failingStatus(attrs pcommon.Map) bool {
	for _, key := range []string{statusCodeAttribute, legacyStatusCodeAttribute} {
		if v, ok := attrs.Get(key); ok && !successStatus.MatchString(v.AsString()) {
			return true
		}
	}
	return false
}

// whole reports whether the parent of every span of the trace that has one is in the sample.
func (tr *sampledTrace) whole(present map[spanKey]struct{}) bool {
	for _, parent := range tr.parents {
		if _, ok := present[spanKey{trace: tr.id, span: parent}]; !ok {
			return false
		}
	}
	return true
}

// listedRoute returns the span attribute that holds a listed path of a span with attrs, and the
// path: http.route when it is one of listedPaths, else url.path when it is, else nothing.
func listedRoute(attrs pcommon.Map) (key, route string) {
	if route := stringAttribute(attrs.Get(routeAttribute)); slices.Contains(listedPaths, route) {
		return routeAttribute, route
	}
	if path := stringAttribute(attrs.Get(pathAttribute)); slices.Contains(listedPaths, path) {
		return pathAttribute, path
	}
	return "", ""
}

// probeUserAgentOf reports whether a span with attrs has the user agent of a kubelet probe or a
// Prometheus scrape.
func probeUserAgentOf(attrs pcommon.Map) bool {
	userAgent := stringAttribute(attrs.Get(userAgentAttribute))
	return strings.HasPrefix(userAgent, probeUserAgent) || strings.HasPrefix(userAgent, scrapeUserAgent)
}

// traceFingerprint returns the first 12 hex characters of the SHA-256 of "traces", the service,
// the route attribute and the route of a trace finding, NUL-separated.
func traceFingerprint(service, routeKey, route string) string {
	sum := sha256.Sum256([]byte(SignalTraces + "\x00" + service + "\x00" + routeKey + "\x00" + route))
	return hex.EncodeToString(sum[:])[:12]
}

// traceTitle returns the rule-based title of a trace finding: one line of at most maxTitleRunes
// characters.
func traceTitle(kind, service, route string) string {
	t := "Health probe spans of " + service + ": " + route
	if kind == KindScrape {
		t = "Metrics scrape spans of " + service + ": " + route
	}
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, t)
	return truncate(t, maxTitleRunes, "…")
}

// spanSizer measures the OTLP size of spans one at a time, reusing one message.
type spanSizer struct {
	traces    ptrace.Traces
	span      ptrace.Span
	marshaler ptrace.ProtoMarshaler
}

func newSpanSizer() *spanSizer {
	traces := ptrace.NewTraces()
	span := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	return &spanSizer{traces: traces, span: span}
}

// size returns the OTLP protobuf size of a traces message that holds only span, with an empty
// resource and scope.
func (s *spanSizer) size(span ptrace.Span) int64 {
	span.CopyTo(s.span)
	return int64(s.marshaler.TracesSize(s.traces))
}
