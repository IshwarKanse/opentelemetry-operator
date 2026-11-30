# API Reference

Packages:

- [opentelemetry.io/v1alpha1](#opentelemetryiov1alpha1)

# opentelemetry.io/v1alpha1

Resource Types:

- [TelemetryRecommendation](#telemetryrecommendation)




## TelemetryRecommendation
<sup><sup>[↩ Parent](#opentelemetryiov1alpha1 )</sup></sup>






TelemetryRecommendation is the Schema for the telemetryrecommendations API.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
      <td><b>apiVersion</b></td>
      <td>string</td>
      <td>opentelemetry.io/v1alpha1</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b>kind</b></td>
      <td>string</td>
      <td>TelemetryRecommendation</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b><a href="https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.20/#objectmeta-v1-meta">metadata</a></b></td>
      <td>object</td>
      <td>Refer to the Kubernetes API documentation for the fields of the `metadata` field.</td>
      <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspec">spec</a></b></td>
        <td>object</td>
        <td>
          TelemetryRecommendationSpec defines the desired state of TelemetryRecommendation.
Only the advisor writes recommendations. Each one carries a finding, its evidence, a
TelemetryPolicy that acts on the finding, and the result of replaying that policy over
the sampled telemetry.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationstatus">status</a></b></td>
        <td>object</td>
        <td>
          TelemetryRecommendationStatus defines the observed state of TelemetryRecommendation.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec
<sup><sup>[↩ Parent](#telemetryrecommendation)</sup></sup>



TelemetryRecommendationSpec defines the desired state of TelemetryRecommendation.
Only the advisor writes recommendations. Each one carries a finding, its evidence, a
TelemetryPolicy that acts on the finding, and the result of replaying that policy over
the sampled telemetry.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>collectorRef</b></td>
        <td>string</td>
        <td>
          CollectorRef is the name of the OpenTelemetryCollector, in the recommendation's
namespace, that the finding is about.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspecevidence">evidence</a></b></td>
        <td>object</td>
        <td>
          Evidence is what the advisor measured.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>fingerprint</b></td>
        <td>string</td>
        <td>
          Fingerprint identifies the finding across analyses.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>manifest</b></td>
        <td>string</td>
        <td>
          Manifest is a complete TelemetryPolicy, as YAML, ready to copy.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspecpolicy">policy</a></b></td>
        <td>object</td>
        <td>
          Policy is the telemetry policy that acts on the finding.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>renderedConfig</b></td>
        <td>string</td>
        <td>
          RenderedConfig is the collector processor configuration that the policy renders to,
as YAML.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspecreplay">replay</a></b></td>
        <td>object</td>
        <td>
          Replay is the result of replaying the policy over the sampled telemetry.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>risk</b></td>
        <td>enum</td>
        <td>
          Risk of applying the recommendation: "Low" or "Medium".<br/>
          <br/>
            <i>Enum</i>: Low, Medium<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>signal</b></td>
        <td>enum</td>
        <td>
          Signal is the signal of the finding: "logs" or "traces".<br/>
          <br/>
            <i>Enum</i>: logs, traces<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>title</b></td>
        <td>string</td>
        <td>
          Title is a short, single-line description of the finding, at most 120 characters.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>explanation</b></td>
        <td>string</td>
        <td>
          Explanation says, in plain words, what the finding is.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>usedBy</b></td>
        <td>[]string</td>
        <td>
          UsedBy lists the known users of the telemetry, such as dashboards or alerts.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.evidence
<sup><sup>[↩ Parent](#telemetryrecommendationspec)</sup></sup>



Evidence is what the advisor measured.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>estimatedBytesPerMonth</b></td>
        <td>integer</td>
        <td>
          EstimatedBytesPerMonth is the estimated volume of the finding's records per month.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>recordsSampled</b></td>
        <td>integer</td>
        <td>
          RecordsSampled is the number of records of the signal that the analysis sampled.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>samplePercent</b></td>
        <td>integer</td>
        <td>
          SamplePercent is the percent of the telemetry that the analysis sampled.<br/>
          <br/>
            <i>Format</i>: int32<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>sharePercent</b></td>
        <td>integer</td>
        <td>
          SharePercent is the finding's share of the sampled bytes of its signal, from 0 to 100:
the OTLP size of the finding's sampled records over that of all the sampled records of the
signal, protected ones included, rounded down.<br/>
          <br/>
            <i>Format</i>: int32<br/>
            <i>Minimum</i>: 0<br/>
            <i>Maximum</i>: 100<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>window</b></td>
        <td>string</td>
        <td>
          Window is the time window the analysis covered, such as "6h".<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>samples</b></td>
        <td>[]string</td>
        <td>
          Samples lists up to three sample records of the finding, each at most 300 characters.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy
<sup><sup>[↩ Parent](#telemetryrecommendationspec)</sup></sup>



Policy is the telemetry policy that acts on the finding.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>id</b></td>
        <td>string</td>
        <td>
          ID is the unique identifier of the policy.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          Name is the human-readable name of the policy.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>description</b></td>
        <td>string</td>
        <td>
          Description of the policy.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>enabled</b></td>
        <td>boolean</td>
        <td>
          Enabled turns the policy on or off. The policy is enabled when this is unset.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspecpolicylog">log</a></b></td>
        <td>object</td>
        <td>
          Log is the policy for log records. Exactly one of log or trace must be set.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspecpolicytrace">trace</a></b></td>
        <td>object</td>
        <td>
          Trace is the policy for spans. Exactly one of log or trace must be set.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy.log
<sup><sup>[↩ Parent](#telemetryrecommendationspecpolicy)</sup></sup>



Log is the policy for log records. Exactly one of log or trace must be set.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#telemetryrecommendationspecpolicylogmatchindex">match</a></b></td>
        <td>[]object</td>
        <td>
          Match lists the matchers that select log records.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>keep</b></td>
        <td>string</td>
        <td>
          Keep says how many of the selected log records to keep: "all", "none", a percentage
such as "10%", or a rate such as "100/s" or "1000/m". Unset means "all".<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspecpolicylogtransform">transform</a></b></td>
        <td>object</td>
        <td>
          Transform changes the selected log records that are kept.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy.log.match[index]
<sup><sup>[↩ Parent](#telemetryrecommendationspecpolicylog)</sup></sup>



Matcher compares one field of the telemetry with a value.
Exactly one field key (logField, logAttribute, resourceAttribute, scopeAttribute,
traceField, spanAttribute) and exactly one match key (exact, regex, startsWith,
endsWith, contains, exists) must be set.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>caseInsensitive</b></td>
        <td>boolean</td>
        <td>
          CaseInsensitive makes exact, startsWith, endsWith, contains and regex ignore case.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>contains</b></td>
        <td>string</td>
        <td>
          Contains matches when the field contains this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>endsWith</b></td>
        <td>string</td>
        <td>
          EndsWith matches when the field ends with this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>exact</b></td>
        <td>string</td>
        <td>
          Exact matches when the field equals this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>exists</b></td>
        <td>boolean</td>
        <td>
          Exists matches when the field is present (true) or absent (false).<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>logAttribute</b></td>
        <td>string</td>
        <td>
          LogAttribute is the name of a log record attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>logField</b></td>
        <td>enum</td>
        <td>
          LogField is a field of the log record: "body" or "severity_text".<br/>
          <br/>
            <i>Enum</i>: body, severity_text<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>negate</b></td>
        <td>boolean</td>
        <td>
          Negate inverts the result of the match.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>regex</b></td>
        <td>string</td>
        <td>
          Regex matches when the field matches this regular expression.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resourceAttribute</b></td>
        <td>string</td>
        <td>
          ResourceAttribute is the name of a resource attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>scopeAttribute</b></td>
        <td>string</td>
        <td>
          ScopeAttribute is the name of an instrumentation scope attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>spanAttribute</b></td>
        <td>string</td>
        <td>
          SpanAttribute is the name of a span attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startsWith</b></td>
        <td>string</td>
        <td>
          StartsWith matches when the field starts with this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>traceField</b></td>
        <td>enum</td>
        <td>
          TraceField is a field of the span: "name".<br/>
          <br/>
            <i>Enum</i>: name<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy.log.transform
<sup><sup>[↩ Parent](#telemetryrecommendationspecpolicylog)</sup></sup>



Transform changes the selected log records that are kept.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#telemetryrecommendationspecpolicylogtransformremoveindex">remove</a></b></td>
        <td>[]object</td>
        <td>
          Remove lists the attributes to remove.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy.log.transform.remove[index]
<sup><sup>[↩ Parent](#telemetryrecommendationspecpolicylogtransform)</sup></sup>



FieldRef references an attribute of a log record or of its resource.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>logAttribute</b></td>
        <td>string</td>
        <td>
          LogAttribute is the name of a log record attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resourceAttribute</b></td>
        <td>string</td>
        <td>
          ResourceAttribute is the name of a resource attribute.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy.trace
<sup><sup>[↩ Parent](#telemetryrecommendationspecpolicy)</sup></sup>



Trace is the policy for spans. Exactly one of log or trace must be set.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b><a href="#telemetryrecommendationspecpolicytracematchindex">match</a></b></td>
        <td>[]object</td>
        <td>
          Match lists the matchers that select spans.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetryrecommendationspecpolicytracekeep">keep</a></b></td>
        <td>object</td>
        <td>
          Keep says how many of the selected spans to keep. Unset means all of them.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy.trace.match[index]
<sup><sup>[↩ Parent](#telemetryrecommendationspecpolicytrace)</sup></sup>



Matcher compares one field of the telemetry with a value.
Exactly one field key (logField, logAttribute, resourceAttribute, scopeAttribute,
traceField, spanAttribute) and exactly one match key (exact, regex, startsWith,
endsWith, contains, exists) must be set.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>caseInsensitive</b></td>
        <td>boolean</td>
        <td>
          CaseInsensitive makes exact, startsWith, endsWith, contains and regex ignore case.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>contains</b></td>
        <td>string</td>
        <td>
          Contains matches when the field contains this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>endsWith</b></td>
        <td>string</td>
        <td>
          EndsWith matches when the field ends with this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>exact</b></td>
        <td>string</td>
        <td>
          Exact matches when the field equals this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>exists</b></td>
        <td>boolean</td>
        <td>
          Exists matches when the field is present (true) or absent (false).<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>logAttribute</b></td>
        <td>string</td>
        <td>
          LogAttribute is the name of a log record attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>logField</b></td>
        <td>enum</td>
        <td>
          LogField is a field of the log record: "body" or "severity_text".<br/>
          <br/>
            <i>Enum</i>: body, severity_text<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>negate</b></td>
        <td>boolean</td>
        <td>
          Negate inverts the result of the match.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>regex</b></td>
        <td>string</td>
        <td>
          Regex matches when the field matches this regular expression.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>resourceAttribute</b></td>
        <td>string</td>
        <td>
          ResourceAttribute is the name of a resource attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>scopeAttribute</b></td>
        <td>string</td>
        <td>
          ScopeAttribute is the name of an instrumentation scope attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>spanAttribute</b></td>
        <td>string</td>
        <td>
          SpanAttribute is the name of a span attribute.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>startsWith</b></td>
        <td>string</td>
        <td>
          StartsWith matches when the field starts with this value.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>traceField</b></td>
        <td>enum</td>
        <td>
          TraceField is a field of the span: "name".<br/>
          <br/>
            <i>Enum</i>: name<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.policy.trace.keep
<sup><sup>[↩ Parent](#telemetryrecommendationspecpolicytrace)</sup></sup>



Keep says how many of the selected spans to keep. Unset means all of them.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>percentage</b></td>
        <td>integer</td>
        <td>
          Percentage of the selected spans to keep, from 0 to 100.<br/>
          <br/>
            <i>Format</i>: int32<br/>
            <i>Minimum</i>: 0<br/>
            <i>Maximum</i>: 100<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.spec.replay
<sup><sup>[↩ Parent](#telemetryrecommendationspec)</sup></sup>



Replay is the result of replaying the policy over the sampled telemetry.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>engineVersion</b></td>
        <td>string</td>
        <td>
          EngineVersion is the version of the engine that ran the replay.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>orphanedSpans</b></td>
        <td>integer</td>
        <td>
          OrphanedSpans is the number of kept spans whose parent span the policy dropped.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>protectedDropped</b></td>
        <td>integer</td>
        <td>
          ProtectedDropped is the number of protected records the policy dropped.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>recordsDropped</b></td>
        <td>integer</td>
        <td>
          RecordsDropped is the number of records the policy dropped.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>recordsIn</b></td>
        <td>integer</td>
        <td>
          RecordsIn is the number of sampled records the replay read.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>recordsKept</b></td>
        <td>integer</td>
        <td>
          RecordsKept is the number of records the policy kept.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TelemetryRecommendation.status
<sup><sup>[↩ Parent](#telemetryrecommendation)</sup></sup>



TelemetryRecommendationStatus defines the observed state of TelemetryRecommendation.

<table>
    <thead>
        <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Description</th>
            <th>Required</th>
        </tr>
    </thead>
    <tbody><tr>
        <td><b>appliedBy</b></td>
        <td>string</td>
        <td>
          AppliedBy is the name of the TelemetryPolicy that applies the recommendation.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>measuredDropped</b></td>
        <td>integer</td>
        <td>
          MeasuredDropped is the filter processor's dropped-record counter of the policy in one
collector pod, read through the collector's monitoring Service. It restarts from zero when
that pod restarts, and with several pods it is the count of whichever pod answered.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>state</b></td>
        <td>enum</td>
        <td>
          State of the recommendation: "Proposed", "Applied" or "Stale".<br/>
          <br/>
            <i>Enum</i>: Proposed, Applied, Stale<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>