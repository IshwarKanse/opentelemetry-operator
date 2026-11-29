// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/faceair/drain"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
	"github.com/open-telemetry/opentelemetry-operator/cmd/telemetry-advisor/internal/protect"
)

// containerAttribute is the resource attribute that holds the Kubernetes container name.
const containerAttribute = "k8s.container.name"

var logger = ctrllog.Log.WithName("analyze")

// drainConfig returns the settings of the Drain log clustering, in one place.
//
// Drain sorts each log line by its number of tokens and its first token, then joins it to the
// most similar cluster when the share of equal tokens reaches SimTh. Its default, 0.4, joins
// five-token lines that share only two tokens, such as a request line and a kubelet probe line
// with the same method and status code; the template of such a cluster matches far more than
// either kind of line. A finding that matches more than it measured would recommend dropping
// more than it shows, so the advisor uses 0.5, which keeps such lines apart. The depth (4) and
// the maximum children per node (100) are Drain's defaults.
func drainConfig() *drain.Config {
	config := drain.DefaultConfig()
	config.SimTh = 0.5
	return config
}

// MaxAnalyzedRecords is the most log records that Logs clusters per call. Drain compares a line
// with every cluster of the same length and first token, so distinct lines make clustering
// quadratic; a larger input is analyzed through an evenly spaced subsample, and the counts and
// bytes of the findings are scaled back to the whole input.
const MaxAnalyzedRecords = 10_000

// groupKey identifies a group: a workload's records with a severity text, or those without.
type groupKey struct {
	namespace, container string
	hasSeverityText      bool
}

func compareGroupKeys(a, b groupKey) int {
	return cmp.Or(
		cmp.Compare(a.namespace, b.namespace),
		cmp.Compare(a.container, b.container),
		compareBools(a.hasSeverityText, b.hasSeverityText),
	)
}

func compareBools(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

// logGroup is the analyzed, unprotected records of one group.
type logGroup struct {
	groupKey
	drain    *drain.Drain
	records  int
	clusters map[*drain.LogCluster]*logCluster
	order    []*logCluster
}

// logCluster is what a Drain cluster of a group holds.
type logCluster struct {
	cluster *drain.LogCluster
	records int
	// debugRecords is how many of the records are DEBUG or TRACE.
	debugRecords int
	// severityTexts are the severity texts of the records, by their lowercase form, each with
	// its first spelling.
	severityTexts map[string]string
	bytes         int64
	bodies        []string
	samples       []string
}

// Logs returns the findings of the log records l, sorted by Bytes, descending.
//
// It skips the records that the rules protect, and groups the others by the resource attributes
// k8s.namespace.name and k8s.container.name and by whether they have a severity text, so that a
// template is one finding whatever its levels. It clusters the bodies of each group with Drain,
// and makes a finding of each cluster that holds at least 1% of the OTLP bytes of all of l,
// protected records included. A record's size is that of an OTLP message that holds it alone:
// its resource and scope are not counted, so the estimates are conservative.
//
// When l holds more than MaxAnalyzedRecords records, Logs clusters only MaxAnalyzedRecords of
// them, evenly spaced across l (record floor(k*total/MaxAnalyzedRecords) for each k), and
// multiplies each finding's Records and Bytes by total/MaxAnalyzedRecords, rounded to the
// nearest. Shares are those scaled bytes over the bytes of all of l, and samples come from the
// analyzed records.
func Logs(l plog.Logs, r protect.Rules) []Finding {
	total := l.LogRecordCount()
	analyzed := min(total, MaxAnalyzedRecords)
	groups := map[groupKey]*logGroup{}
	sizer := newRecordSizer()
	var totalBytes int64
	// seen counts the records so far; next is the position of the next record to analyze.
	seen, picked, next := 0, 0, 0
	for _, rl := range l.ResourceLogs().All() {
		res := rl.Resource()
		namespace := stringAttribute(res.Attributes().Get(protect.NamespaceAttribute))
		container := stringAttribute(res.Attributes().Get(containerAttribute))
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				size := sizer.size(lr)
				totalBytes += size
				position := seen
				seen++
				if position != next {
					continue
				}
				picked++
				next = picked * total / analyzed
				if r.Log(res, lr) {
					continue
				}
				key := groupKey{namespace: namespace, container: container, hasSeverityText: lr.SeverityText() != ""}
				g, ok := groups[key]
				if !ok {
					g = &logGroup{
						groupKey: key,
						drain:    drain.New(drainConfig()),
						clusters: map[*drain.LogCluster]*logCluster{},
					}
					groups[key] = g
				}
				g.add(lr.Body().AsString(), lr.SeverityText(), size)
			}
		}
	}
	if totalBytes == 0 {
		return nil
	}

	// Groups in the order of their keys and clusters in the order of their first record, then a
	// stable sort, so that findings of equal bytes always come in the same order.
	var findings []Finding
	scale := func(n int64) int64 { return (n*int64(total) + int64(analyzed)/2) / int64(analyzed) }
	for _, key := range slices.SortedFunc(maps.Keys(groups), compareGroupKeys) {
		findings = append(findings, groups[key].findings(totalBytes, scale)...)
	}
	slices.SortStableFunc(findings, func(a, b Finding) int { return cmp.Compare(b.Bytes, a.Bytes) })
	return findings
}

// add clusters a record of the group.
func (g *logGroup) add(body, severityText string, size int64) {
	g.records++
	cluster := g.drain.Train(body)
	c, ok := g.clusters[cluster]
	if !ok {
		c = &logCluster{cluster: cluster, severityTexts: map[string]string{}}
		g.clusters[cluster] = c
		g.order = append(g.order, c)
	}
	c.records++
	if isDebugSeverity(severityText) {
		c.debugRecords++
	}
	if severityText != "" {
		if _, seen := c.severityTexts[strings.ToLower(severityText)]; !seen {
			c.severityTexts[strings.ToLower(severityText)] = severityText
		}
	}
	c.bytes += size
	c.bodies = append(c.bodies, body)
	if len(c.samples) < maxSamples {
		c.samples = append(c.samples, sampleText(body))
	}
}

// findings returns the findings of the group's clusters whose records and bytes, scaled to the
// whole input, hold at least minSharePercent of totalBytes.
func (g *logGroup) findings(totalBytes int64, scale func(int64) int64) []Finding {
	var findings []Finding
	for _, c := range g.order {
		// A subsample can over-represent a cluster; it never holds more than the input.
		bytes := min(scale(c.bytes), totalBytes)
		share := min(int(bytes*100/totalBytes), 100)
		if share < minSharePercent {
			continue
		}
		template := clusterTemplate(c.cluster)
		pattern, ok := bodyRegex(template)
		if !ok {
			logger.V(1).Info("skipped a log pattern without a literal token", "namespace", g.namespace, "container", g.container, "hasSeverityText", g.hasSeverityText, "template", template)
			continue
		}
		// Drain trims and splits on single spaces, so a template need not match its records from
		// the start (leading blanks), and a wildcard does not span a line break: such a cluster
		// would make a wrong finding.
		re, err := regexp.Compile(pattern)
		if err != nil || !matchesAll(re, c.bodies) {
			logger.V(1).Info("skipped a log pattern whose regex does not match all its records", "namespace", g.namespace, "container", g.container, "hasSeverityText", g.hasSeverityText, "template", template, "regex", pattern)
			continue
		}

		match := append(g.matchers(c), v1alpha1.Matcher{LogField: "body", Regex: new(pattern)})

		kind := kindOf(template, float64(c.debugRecords)/float64(c.records), float64(c.records)/float64(g.records))
		findings = append(findings, Finding{
			Signal:       SignalLogs,
			Kind:         kind,
			Fingerprint:  fingerprint(SignalLogs, g.namespace, g.container, g.hasSeverityText, template),
			Title:        title(kind, g.namespace, g.container, template),
			Match:        match,
			HasSeverity:  g.hasSeverityText,
			Records:      int(scale(int64(c.records))),
			Bytes:        bytes,
			SharePercent: share,
			Samples:      slices.Clone(c.samples),
		})
	}
	return findings
}

// matchers returns the matchers that select cluster c's records within the group, and nothing
// outside it: the group's namespace and container, or their absence, and either no severity text
// or one of the severity texts of c's records. The exclusions of the protection rules depend on
// the presence of a severity text, so a finding must not select records of another group, which
// those exclusions would not cover. And the exclusions only know the severity names of protect,
// so a text finding allows only the texts it has seen: a record whose text names no known level
// (klog's "E", say) but whose severity number is high is never selected.
func (g *logGroup) matchers(c *logCluster) []v1alpha1.Matcher {
	var matchers []v1alpha1.Matcher
	for _, attr := range []struct{ key, value string }{
		{protect.NamespaceAttribute, g.namespace},
		{containerAttribute, g.container},
	} {
		if attr.value != "" {
			matchers = append(matchers, v1alpha1.Matcher{ResourceAttribute: attr.key, Exact: new(attr.value)})
		} else {
			matchers = append(matchers, v1alpha1.Matcher{ResourceAttribute: attr.key, Exists: new(true), Negate: true})
		}
	}
	// severity_text is always set: "" when the record has none.
	if !g.hasSeverityText {
		return append(matchers, v1alpha1.Matcher{LogField: "severity_text", Exact: new("")})
	}
	return append(matchers, v1alpha1.Matcher{LogField: "severity_text", Regex: new(severityAllowlist(c.severityTexts)), CaseInsensitive: true})
}

// severityAllowlist returns the regex, to match ignoring case, of exactly the given severity
// texts: each quoted, sorted by their lowercase form.
func severityAllowlist(texts map[string]string) string {
	quoted := make([]string, 0, len(texts))
	for _, lower := range slices.Sorted(maps.Keys(texts)) {
		quoted = append(quoted, regexp.QuoteMeta(texts[lower]))
	}
	return "^(" + strings.Join(quoted, "|") + ")$"
}

// clusterTemplate returns the template of a Drain cluster. The library keeps it unexported; its
// String method formats a cluster as "id={<id>} : size={<size>} : <template>".
func clusterTemplate(c *drain.LogCluster) string {
	_, rest, _ := strings.Cut(c.String(), " : ")
	_, template, _ := strings.Cut(rest, " : ")
	return template
}

// stringAttribute returns an attribute value that attrs.Get returned as a string, or "" when it
// is absent.
func stringAttribute(v pcommon.Value, ok bool) string {
	if !ok {
		return ""
	}
	return v.AsString()
}

func matchesAll(re *regexp.Regexp, bodies []string) bool {
	for _, body := range bodies {
		if !re.MatchString(body) {
			return false
		}
	}
	return true
}

// recordSizer measures the OTLP size of log records one at a time, reusing one message.
type recordSizer struct {
	logs      plog.Logs
	record    plog.LogRecord
	marshaler plog.ProtoMarshaler
}

func newRecordSizer() *recordSizer {
	logs := plog.NewLogs()
	record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	return &recordSizer{logs: logs, record: record}
}

// size returns the OTLP protobuf size of a logs message that holds only lr, with an empty
// resource and scope.
func (s *recordSizer) size(lr plog.LogRecord) int64 {
	lr.CopyTo(s.record)
	return int64(s.marshaler.LogsSize(s.logs))
}
