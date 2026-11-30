# API Reference

Packages:

- [opentelemetry.io/v1alpha1](#opentelemetryiov1alpha1)

# opentelemetry.io/v1alpha1

Resource Types:

- [TelemetryPolicy](#telemetrypolicy)




## TelemetryPolicy
<sup><sup>[↩ Parent](#opentelemetryiov1alpha1 )</sup></sup>






TelemetryPolicy is the Schema for the telemetrypolicies API.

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
      <td>TelemetryPolicy</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b><a href="https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.20/#objectmeta-v1-meta">metadata</a></b></td>
      <td>object</td>
      <td>Refer to the Kubernetes API documentation for the fields of the `metadata` field.</td>
      <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetrypolicyspec">spec</a></b></td>
        <td>object</td>
        <td>
          TelemetryPolicySpec defines the desired state of TelemetryPolicy.
It selects OpenTelemetry collectors in the policy's namespace and holds one telemetry
policy, following the shape of the OpenTelemetry Telemetry Policy proposal (OTEP 4738).<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetrypolicystatus">status</a></b></td>
        <td>object</td>
        <td>
          TelemetryPolicyStatus defines the observed state of TelemetryPolicy.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec
<sup><sup>[↩ Parent](#telemetrypolicy)</sup></sup>



TelemetryPolicySpec defines the desired state of TelemetryPolicy.
It selects OpenTelemetry collectors in the policy's namespace and holds one telemetry
policy, following the shape of the OpenTelemetry Telemetry Policy proposal (OTEP 4738).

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
        <td><b><a href="#telemetrypolicyspecpolicy">policy</a></b></td>
        <td>object</td>
        <td>
          Policy is the telemetry policy to apply to the selected collectors.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetrypolicyspecselector">selector</a></b></td>
        <td>object</td>
        <td>
          Selector selects, by label, the OpenTelemetry collectors in the policy's namespace
that the policy applies to. An empty selector selects every collector in the namespace.
Exactly one of targetRefs or selector must be set.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetrypolicyspectargetrefsindex">targetRefs</a></b></td>
        <td>[]object</td>
        <td>
          TargetRefs lists the OpenTelemetry collectors, in the policy's namespace, that the
policy applies to. Exactly one of targetRefs or selector must be set.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec.policy
<sup><sup>[↩ Parent](#telemetrypolicyspec)</sup></sup>



Policy is the telemetry policy to apply to the selected collectors.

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
        <td><b><a href="#telemetrypolicyspecpolicylog">log</a></b></td>
        <td>object</td>
        <td>
          Log is the policy for log records. Exactly one of log or trace must be set.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetrypolicyspecpolicytrace">trace</a></b></td>
        <td>object</td>
        <td>
          Trace is the policy for spans. Exactly one of log or trace must be set.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec.policy.log
<sup><sup>[↩ Parent](#telemetrypolicyspecpolicy)</sup></sup>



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
        <td><b><a href="#telemetrypolicyspecpolicylogmatchindex">match</a></b></td>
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
        <td><b><a href="#telemetrypolicyspecpolicylogtransform">transform</a></b></td>
        <td>object</td>
        <td>
          Transform changes the selected log records that are kept.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec.policy.log.match[index]
<sup><sup>[↩ Parent](#telemetrypolicyspecpolicylog)</sup></sup>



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


### TelemetryPolicy.spec.policy.log.transform
<sup><sup>[↩ Parent](#telemetrypolicyspecpolicylog)</sup></sup>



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
        <td><b><a href="#telemetrypolicyspecpolicylogtransformremoveindex">remove</a></b></td>
        <td>[]object</td>
        <td>
          Remove lists the attributes to remove.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec.policy.log.transform.remove[index]
<sup><sup>[↩ Parent](#telemetrypolicyspecpolicylogtransform)</sup></sup>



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


### TelemetryPolicy.spec.policy.trace
<sup><sup>[↩ Parent](#telemetrypolicyspecpolicy)</sup></sup>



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
        <td><b><a href="#telemetrypolicyspecpolicytracematchindex">match</a></b></td>
        <td>[]object</td>
        <td>
          Match lists the matchers that select spans.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetrypolicyspecpolicytracekeep">keep</a></b></td>
        <td>object</td>
        <td>
          Keep says how many of the selected spans to keep. Unset means all of them.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec.policy.trace.match[index]
<sup><sup>[↩ Parent](#telemetrypolicyspecpolicytrace)</sup></sup>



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


### TelemetryPolicy.spec.policy.trace.keep
<sup><sup>[↩ Parent](#telemetrypolicyspecpolicytrace)</sup></sup>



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


### TelemetryPolicy.spec.selector
<sup><sup>[↩ Parent](#telemetrypolicyspec)</sup></sup>



Selector selects, by label, the OpenTelemetry collectors in the policy's namespace
that the policy applies to. An empty selector selects every collector in the namespace.
Exactly one of targetRefs or selector must be set.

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
        <td><b><a href="#telemetrypolicyspecselectormatchexpressionsindex">matchExpressions</a></b></td>
        <td>[]object</td>
        <td>
          matchExpressions is a list of label selector requirements. The requirements are ANDed.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>matchLabels</b></td>
        <td>map[string]string</td>
        <td>
          matchLabels is a map of {key,value} pairs. A single {key,value} in the matchLabels
map is equivalent to an element of matchExpressions, whose key field is "key", the
operator is "In", and the values array contains only "value". The requirements are ANDed.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec.selector.matchExpressions[index]
<sup><sup>[↩ Parent](#telemetrypolicyspecselector)</sup></sup>



A label selector requirement is a selector that contains values, a key, and an operator that
relates the key and values.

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
        <td><b>key</b></td>
        <td>string</td>
        <td>
          key is the label key that the selector applies to.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>operator</b></td>
        <td>string</td>
        <td>
          operator represents a key's relationship to a set of values.
Valid operators are In, NotIn, Exists and DoesNotExist.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>values</b></td>
        <td>[]string</td>
        <td>
          values is an array of string values. If the operator is In or NotIn,
the values array must be non-empty. If the operator is Exists or DoesNotExist,
the values array must be empty. This array is replaced during a strategic
merge patch.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.spec.targetRefs[index]
<sup><sup>[↩ Parent](#telemetrypolicyspec)</sup></sup>



TelemetryTargetRef references an OpenTelemetry collector in the policy's namespace.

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
        <td><b>name</b></td>
        <td>string</td>
        <td>
          Name of the OpenTelemetryCollector.<br/>
        </td>
        <td>true</td>
      </tr></tbody>
</table>


### TelemetryPolicy.status
<sup><sup>[↩ Parent](#telemetrypolicy)</sup></sup>



TelemetryPolicyStatus defines the observed state of TelemetryPolicy.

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
        <td><b>appliedTo</b></td>
        <td>[]string</td>
        <td>
          AppliedTo lists the names of the OpenTelemetry collectors the policy is applied to.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetrypolicystatusconditionsindex">conditions</a></b></td>
        <td>[]object</td>
        <td>
          Conditions represent the latest available observations of the TelemetryPolicy state.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryPolicy.status.conditions[index]
<sup><sup>[↩ Parent](#telemetrypolicystatus)</sup></sup>



Condition contains details for one aspect of the current state of this API Resource.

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
        <td><b>lastTransitionTime</b></td>
        <td>string</td>
        <td>
          lastTransitionTime is the last time the condition transitioned from one status to another.
This should be when the underlying condition changed.  If that is not known, then using the time when the API field changed is acceptable.<br/>
          <br/>
            <i>Format</i>: date-time<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>message</b></td>
        <td>string</td>
        <td>
          message is a human readable message indicating details about the transition.
This may be an empty string.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>reason</b></td>
        <td>string</td>
        <td>
          reason contains a programmatic identifier indicating the reason for the condition's last transition.
Producers of specific condition types may define expected values and meanings for this field,
and whether the values are considered a guaranteed API.
The value should be a CamelCase string.
This field may not be empty.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>status</b></td>
        <td>enum</td>
        <td>
          status of the condition, one of True, False, Unknown.<br/>
          <br/>
            <i>Enum</i>: True, False, Unknown<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>type</b></td>
        <td>string</td>
        <td>
          type of condition in CamelCase or in foo.example.com/CamelCase.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>observedGeneration</b></td>
        <td>integer</td>
        <td>
          observedGeneration represents the .metadata.generation that the condition was set based upon.
For instance, if .metadata.generation is currently 12, but the .status.conditions[x].observedGeneration is 9, the condition is out of date
with respect to the current state of the instance.<br/>
          <br/>
            <i>Format</i>: int64<br/>
            <i>Minimum</i>: 0<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>