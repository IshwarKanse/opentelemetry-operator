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

// logGroup is the unprotected records of one namespace, container and severity text.
type logGroup struct {
	namespace, container, severity string
	drain                          *drain.Drain
	records                        int
	clusters                       map[*drain.LogCluster]*logCluster
	order                          []*logCluster
}

// logCluster is what a Drain cluster of a group holds.
type logCluster struct {
	cluster *drain.LogCluster
	records int
	bytes   int64
	bodies  []string
	samples []string
}

// Logs returns the findings of the log records l, sorted by Bytes, descending.
//
// It skips the records that the rules protect, and groups the others by the resource attributes
// k8s.namespace.name and k8s.container.name and by severity text. It clusters the bodies of each
// group with Drain, and makes a finding of each cluster that holds at least 1% of the OTLP bytes
// of all of l, protected records included. A record's size is that of an OTLP message that holds
// it alone: its resource and scope are not counted, so the estimates are conservative.
func Logs(l plog.Logs, r protect.Rules) []Finding {
	groups := map[[3]string]*logGroup{}
	sizer := newRecordSizer()
	var total int64
	for _, rl := range l.ResourceLogs().All() {
		res := rl.Resource()
		namespace := stringAttribute(res.Attributes().Get(protect.NamespaceAttribute))
		container := stringAttribute(res.Attributes().Get(containerAttribute))
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				size := sizer.size(lr)
				total += size
				if r.Log(res, lr) {
					continue
				}
				key := [3]string{namespace, container, lr.SeverityText()}
				g, ok := groups[key]
				if !ok {
					g = &logGroup{
						namespace: namespace,
						container: container,
						severity:  lr.SeverityText(),
						drain:     drain.New(drainConfig()),
						clusters:  map[*drain.LogCluster]*logCluster{},
					}
					groups[key] = g
				}
				g.add(lr.Body().AsString(), size)
			}
		}
	}
	if total == 0 {
		return nil
	}

	// Groups in the order of their keys and clusters in the order of their first record, then a
	// stable sort, so that findings of equal bytes always come in the same order.
	var findings []Finding
	for _, key := range slices.SortedFunc(maps.Keys(groups), compareKeys) {
		findings = append(findings, groups[key].findings(total)...)
	}
	slices.SortStableFunc(findings, func(a, b Finding) int { return cmp.Compare(b.Bytes, a.Bytes) })
	return findings
}

func compareKeys(a, b [3]string) int {
	return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]), cmp.Compare(a[2], b[2]))
}

// add clusters a record of the group.
func (g *logGroup) add(body string, size int64) {
	g.records++
	cluster := g.drain.Train(body)
	c, ok := g.clusters[cluster]
	if !ok {
		c = &logCluster{cluster: cluster}
		g.clusters[cluster] = c
		g.order = append(g.order, c)
	}
	c.records++
	c.bytes += size
	c.bodies = append(c.bodies, body)
	if len(c.samples) < maxSamples {
		c.samples = append(c.samples, sampleText(body))
	}
}

// findings returns the findings of the group's clusters that hold at least minSharePercent of
// total bytes.
func (g *logGroup) findings(total int64) []Finding {
	var findings []Finding
	for _, c := range g.order {
		share := int(c.bytes * 100 / total)
		if share < minSharePercent {
			continue
		}
		template := clusterTemplate(c.cluster)
		pattern, ok := bodyRegex(template)
		if !ok {
			logger.V(1).Info("skipped a log pattern without a literal token", "namespace", g.namespace, "container", g.container, "severity", g.severity, "template", template)
			continue
		}
		// Drain trims and splits on single spaces, so a template need not match its records from
		// the start (leading blanks), and a wildcard does not span a line break: such a cluster
		// would make a wrong finding.
		re, err := regexp.Compile(pattern)
		if err != nil || !matchesAll(re, c.bodies) {
			logger.V(1).Info("skipped a log pattern whose regex does not match all its records", "namespace", g.namespace, "container", g.container, "severity", g.severity, "template", template, "regex", pattern)
			continue
		}

		var match []v1alpha1.Matcher
		if g.namespace != "" {
			match = append(match, v1alpha1.Matcher{ResourceAttribute: protect.NamespaceAttribute, Exact: new(g.namespace)})
		}
		if g.container != "" {
			match = append(match, v1alpha1.Matcher{ResourceAttribute: containerAttribute, Exact: new(g.container)})
		}
		match = append(match, v1alpha1.Matcher{LogField: "body", Regex: new(pattern)})

		kind := kindOf(template, g.severity, float64(c.records)/float64(g.records))
		findings = append(findings, Finding{
			Signal:       SignalLogs,
			Kind:         kind,
			Fingerprint:  fingerprint(SignalLogs, g.namespace, g.container, template),
			Title:        title(kind, g.severity, g.namespace, g.container, template),
			Match:        match,
			HasSeverity:  g.severity != "",
			Records:      c.records,
			Bytes:        c.bytes,
			SharePercent: share,
			Samples:      slices.Clone(c.samples),
		})
	}
	return findings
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
