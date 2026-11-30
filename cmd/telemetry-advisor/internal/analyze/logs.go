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

// maxSeverityTexts is the most distinct severity texts, ignoring case, that the allowlist of a
// finding holds (matchers). A pattern whose records have more makes no finding: so many texts
// name no set of levels, and the allowlist of a finding must name every text it selects.
const maxSeverityTexts = 32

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
//
// Before Drain sees a body, the tokens that vary from record to record (classify) are taken
// out of it: Drain clusters the remaining, literal tokens, one Drain per layout of masked
// positions, and the template gets a wildcard back at each masked position. A masked token left
// in Drain's input would either count against the similarity (as "<*>") or for it (as a literal
// placeholder), which would split lines of one kind or join lines of two.
//
// Small integers (isSmallInteger), such as an HTTP status, are taken out of Drain's input too,
// and the layout holds their values: lines with different values go to different Drains, so a
// small integer is never made a wildcard, and "GET /x 200" and "GET /x 500" are two patterns
// (R70). Left in Drain's input, an equal status would count for the similarity of two otherwise
// unrelated request lines.
type logGroup struct {
	groupKey
	// drains are the Drain instances of the group, by layout of masked positions and small
	// integers.
	drains   map[string]*drain.Drain
	records  int
	clusters map[*drain.LogCluster]*logCluster
	// keyedLines are the clusters of the records that have no token for Drain but a key=value
	// token, by layout: the records of one layout are alike, so they need no Drain.
	keyedLines map[string]*logCluster
	order      []*logCluster
}

// logCluster is what a Drain cluster of a group holds.
type logCluster struct {
	cluster *drain.LogCluster
	// shape is the layout of the cluster's records: which tokens are masked, which are fixed and
	// their values, and which are Drain's.
	shape []slot
	// constants holds, at each masked position whose value is restorable (valueClass), the value
	// while it is the same in every record of the cluster, and "" otherwise (R74).
	constants []string
	// regex is the body regex of a pattern (patterns).
	regex   string
	records int
	// debugRecords is how many of the records are DEBUG or TRACE.
	debugRecords int
	// severityTexts are the distinct severity texts of the records, ignoring case as
	// strings.EqualFold does, each in its first spelling. It holds at most maxSeverityTexts+1
	// texts: more than maxSeverityTexts means too many (addSeverityText).
	severityTexts []string
	bytes         int64
	bodies        []string
	samples       []sample
}

// slot is a position of a record's tokens in a layout.
type slot struct {
	kind slotKind
	// value is the token of a fixed slot, or the key, with its "=" or ":", of a key-masked one.
	value string
}

type slotKind byte

const (
	// drainSlot is a token that Drain clusters.
	drainSlot slotKind = iota + 1
	// maskedSlot is a token masked as variable: a wildcard of the template.
	maskedSlot
	// fixedSlot is a small integer, or a key=value token with a small-integer value: the same
	// value in every record of the layout.
	fixedSlot
	// keyMaskedSlot is a key=value or key:value token whose value is masked: the key, then a
	// wildcard (R75).
	keyMaskedSlot
)

// sample is a sample text and the position of its record among those the group analyzed.
type sample struct {
	position int
	text     string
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
						groupKey:   key,
						drains:     map[string]*drain.Drain{},
						clusters:   map[*drain.LogCluster]*logCluster{},
						keyedLines: map[string]*logCluster{},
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

// add clusters a record of the group. A record with no token for Drain clusters by its layout
// alone when it has a key=value token, such as "{status=200, id=<*>}"; with neither, only masked
// tokens and bare small integers, it counts in the group but in no cluster: its template would
// describe nothing but a few numbers.
func (g *logGroup) add(body, severityText string, size int64) {
	g.records++
	tokens := splitTokens(body)
	shape := make([]slot, len(tokens))
	classes := make([]valueClass, len(tokens))
	var skeleton []string
	var layout strings.Builder
	keyed := false
	for i, token := range tokens {
		shape[i], classes[i] = classify(token)
		switch shape[i].kind {
		case maskedSlot:
			layout.WriteByte('m')
		case keyMaskedSlot:
			layout.WriteString("\x01" + shape[i].value + "\x01")
			keyed = true
		case fixedSlot:
			layout.WriteString("\x00" + token + "\x00")
			keyed = keyed || !isSmallInteger(token)
		case drainSlot:
			layout.WriteByte('d')
			skeleton = append(skeleton, token)
		}
	}
	var c *logCluster
	switch {
	case len(skeleton) > 0:
		d, ok := g.drains[layout.String()]
		if !ok {
			d = drain.New(drainConfig())
			g.drains[layout.String()] = d
		}
		cluster := d.Train(strings.Join(skeleton, " "))
		if c = g.clusters[cluster]; c == nil {
			c = newLogCluster(cluster, shape, tokens, classes)
			g.clusters[cluster] = c
			g.order = append(g.order, c)
		}
	case keyed:
		if c = g.keyedLines[layout.String()]; c == nil {
			c = newLogCluster(nil, shape, tokens, classes)
			g.keyedLines[layout.String()] = c
			g.order = append(g.order, c)
		}
	default:
		return
	}
	if c.records > 0 {
		for i, constant := range c.constants {
			if constant != "" && tokens[i] != constant {
				c.constants[i] = ""
			}
		}
	}
	c.records++
	if isDebugSeverity(severityText) {
		c.debugRecords++
	}
	if severityText != "" {
		c.severityTexts = addSeverityText(c.severityTexts, severityText)
	}
	c.bytes += size
	c.bodies = append(c.bodies, body)
	if len(c.samples) < maxSamples {
		c.samples = append(c.samples, sample{position: g.records, text: sampleText(body)})
	}
}

// newLogCluster returns an empty cluster of Drain's cluster (nil for a cluster of a layout alone)
// whose first record has the tokens, of the shape and classes.
func newLogCluster(cluster *drain.LogCluster, shape []slot, tokens []string, classes []valueClass) *logCluster {
	c := &logCluster{cluster: cluster, shape: shape, constants: make([]string, len(tokens))}
	for i, class := range classes {
		if class.restorable() {
			c.constants[i] = tokens[i]
		}
	}
	return c
}

// template returns the parts of the template of the cluster's records: Drain's template of their
// tokens, with a wildcard at each masked position (after its key for a key=value token) unless
// the value is a restorable constant, which stays (R74), and the value of each fixed slot. It
// returns false when Drain's template does not have one token per position of Drain's, as when
// Drain trimmed a token of blanks away.
func (c *logCluster) template() ([]templatePart, bool) {
	var literals []string
	if c.cluster != nil {
		literals = strings.Split(clusterTemplate(c.cluster), " ")
	}
	parts := make([]templatePart, len(c.shape))
	next := 0
	for i, slot := range c.shape {
		switch {
		case (slot.kind == maskedSlot || slot.kind == keyMaskedSlot) && c.constants[i] != "":
			parts[i] = fixedPart(c.constants[i])
		case slot.kind == maskedSlot:
			parts[i] = wildcardPart()
		case slot.kind == keyMaskedSlot:
			parts[i] = prefixedPart(slot.value)
		case slot.kind == fixedSlot:
			parts[i] = fixedPart(slot.value)
		default:
			if next == len(literals) {
				return nil, false
			}
			parts[i] = drainPart(literals[next])
			next++
		}
	}
	return parts, next == len(literals)
}

// absorb adds the records of another cluster with the same template to c.
func (c *logCluster) absorb(other *logCluster) {
	c.records += other.records
	c.debugRecords += other.debugRecords
	for _, text := range other.severityTexts {
		c.severityTexts = addSeverityText(c.severityTexts, text)
	}
	c.bytes += other.bytes
	c.bodies = append(c.bodies, other.bodies...)
	c.samples = append(c.samples, other.samples...)
}

// patterns returns the group's records by template, in the order of each template's first
// record. Clusters of two layouts can have one template, such as "user <*> logged in" from
// "user 12 logged in" (a masked number) and from "user bob logged in" (a name Drain made a
// wildcard): they are one pattern, so that a template is one finding.
func (g *logGroup) patterns() (templates []string, byTemplate map[string]*logCluster) {
	byTemplate = map[string]*logCluster{}
	for _, c := range g.order {
		parts, ok := c.template()
		if !ok {
			logger.V(1).Info("skipped a log pattern whose template does not fit its layout", "namespace", g.namespace, "container", g.container, "hasSeverityText", g.hasSeverityText, "template", clusterTemplate(c.cluster))
			continue
		}
		template, regex, literal := joinParts(parts)
		if !literal {
			logger.V(1).Info("skipped a log pattern without a literal token", "namespace", g.namespace, "container", g.container, "hasSeverityText", g.hasSeverityText, "template", template)
			continue
		}
		p, ok := byTemplate[template]
		if !ok {
			p = &logCluster{regex: regex}
			byTemplate[template] = p
			templates = append(templates, template)
		}
		p.absorb(c)
	}
	for _, p := range byTemplate {
		slices.SortFunc(p.samples, func(a, b sample) int { return cmp.Compare(a.position, b.position) })
		p.samples = p.samples[:min(len(p.samples), maxSamples)]
	}
	return templates, byTemplate
}

// findings returns the findings of the group's patterns whose records and bytes, scaled to the
// whole input, hold at least minSharePercent of totalBytes.
func (g *logGroup) findings(totalBytes int64, scale func(int64) int64) []Finding {
	var findings []Finding
	templates, byTemplate := g.patterns()
	for _, template := range templates {
		c := byTemplate[template]
		// A subsample can over-represent a pattern; it never holds more than the input.
		bytes := min(scale(c.bytes), totalBytes)
		share := min(int(bytes*100/totalBytes), 100)
		if share < minSharePercent {
			continue
		}
		pattern := c.regex
		// Drain trims and splits on single spaces, so a template need not match its records from
		// the start (leading blanks), and a wildcard does not span a line break: such a pattern
		// would make a wrong finding.
		re, err := regexp.Compile(pattern)
		if err == nil && strings.Contains(pattern, `\S*`) && hasEmbeddedCode(c.bodies) {
			logger.V(1).Info("skipped a log pattern whose wildcard tokens hold key:code pairs", "namespace", g.namespace, "container", g.container, "hasSeverityText", g.hasSeverityText, "template", template)
			continue
		}
		if err != nil || !matchesAll(re, c.bodies) {
			logger.V(1).Info("skipped a log pattern whose regex does not match all its records", "namespace", g.namespace, "container", g.container, "hasSeverityText", g.hasSeverityText, "template", template, "regex", pattern)
			continue
		}
		if g.hasSeverityText {
			if len(c.severityTexts) > maxSeverityTexts {
				logger.V(1).Info("skipped a log pattern with too many severity texts", "namespace", g.namespace, "container", g.container, "template", template, "maxSeverityTexts", maxSeverityTexts)
				continue
			}
			// Checked as the body regex is, in the form the operator renders it, which compiles it
			// too: a text that is not valid UTF-8 makes a pattern that does not compile.
			allowlist := severityAllowlist(c.severityTexts)
			re, err := regexp.Compile("(?i)" + allowlist)
			if err != nil || !matchesAll(re, c.severityTexts) {
				logger.V(1).Info("skipped a log pattern whose severity allowlist does not match all its severity texts", "namespace", g.namespace, "container", g.container, "template", template, "regex", allowlist)
				continue
			}
		}

		match := append(g.matchers(c), v1alpha1.Matcher{LogField: "body", Regex: new(pattern)})

		samples := make([]string, len(c.samples))
		for i, s := range c.samples {
			samples[i] = s.text
		}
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
			Samples:      samples,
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
func severityAllowlist(texts []string) string {
	sorted := slices.Clone(texts)
	slices.SortFunc(sorted, func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a), strings.ToLower(b)), cmp.Compare(a, b))
	})
	quoted := make([]string, len(sorted))
	for i, text := range sorted {
		quoted[i] = regexp.QuoteMeta(text)
	}
	return "^(" + strings.Join(quoted, "|") + ")$"
}

// addSeverityText returns texts with text added, unless texts holds it already ignoring case, as
// strings.EqualFold and a case-insensitive regex compare, or holds more than maxSeverityTexts
// texts: past that many, which texts they are no longer matters.
func addSeverityText(texts []string, text string) []string {
	if len(texts) > maxSeverityTexts || slices.ContainsFunc(texts, func(t string) bool { return strings.EqualFold(t, text) }) {
		return texts
	}
	return append(texts, text)
}

// clusterTemplate returns the template of a Drain cluster. The library keeps it unexported; its
// String method formats a cluster as "id={<id>} : size={<size>} : <template>".
func clusterTemplate(c *drain.LogCluster) string {
	if c == nil {
		return ""
	}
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

// embeddedCode matches a key=value or "key":value pair with a 1 to 3 digit value inside a token,
// after a structural delimiter: one of , { ; & |.
var embeddedCode = regexp.MustCompile(`[,{;&|]["']?[A-Za-z_][A-Za-z0-9_.\-]*["']?[=:]["']?-?\d{1,3}["']?(?:[,}\];&|]|$)`)

// hasEmbeddedCode reports whether a token of a body that Drain or the masking may make a
// wildcard holds a key=value pair with a small-integer value, such as "status":500 inside
// compact JSON. A wildcard over such a token would merge the records of different codes, and
// select any other code, which small integers elsewhere never are (classify): the pattern makes
// no finding instead.
func hasEmbeddedCode(bodies []string) bool {
	for _, body := range bodies {
		for _, token := range splitTokens(body) {
			if s, _ := classify(token); (s.kind == drainSlot || s.kind == maskedSlot) && embeddedCode.MatchString(token) {
				return true
			}
		}
	}
	return false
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
