# API Reference

Packages:

- [opentelemetry.io/v1alpha1](#opentelemetryiov1alpha1)

# opentelemetry.io/v1alpha1

Resource Types:

- [TelemetryAdvisor](#telemetryadvisor)




## TelemetryAdvisor
<sup><sup>[↩ Parent](#opentelemetryiov1alpha1 )</sup></sup>






TelemetryAdvisor is the Schema for the telemetryadvisors API.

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
      <td>TelemetryAdvisor</td>
      <td>true</td>
      </tr>
      <tr>
      <td><b><a href="https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.20/#objectmeta-v1-meta">metadata</a></b></td>
      <td>object</td>
      <td>Refer to the Kubernetes API documentation for the fields of the `metadata` field.</td>
      <td>true</td>
      </tr><tr>
        <td><b><a href="#telemetryadvisorspec">spec</a></b></td>
        <td>object</td>
        <td>
          TelemetryAdvisorSpec defines the desired state of TelemetryAdvisor.
It turns on telemetry analysis for the OpenTelemetry collectors it selects in its
namespace. The advisor samples their telemetry, finds what could be dropped safely, and
publishes each finding as a TelemetryRecommendation.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryadvisorstatus">status</a></b></td>
        <td>object</td>
        <td>
          TelemetryAdvisorStatus defines the observed state of TelemetryAdvisor.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.spec
<sup><sup>[↩ Parent](#telemetryadvisor)</sup></sup>



TelemetryAdvisorSpec defines the desired state of TelemetryAdvisor.
It turns on telemetry analysis for the OpenTelemetry collectors it selects in its
namespace. The advisor samples their telemetry, finds what could be dropped safely, and
publishes each finding as a TelemetryRecommendation.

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
        <td><b><a href="#telemetryadvisorspecevidence">evidence</a></b></td>
        <td>object</td>
        <td>
          Evidence says what the advisor puts in the evidence of its recommendations.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>ignore</b></td>
        <td>[]string</td>
        <td>
          Ignore lists the fingerprints of findings that the advisor must not recommend again.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>image</b></td>
        <td>string</td>
        <td>
          Image is the container image of the advisor. When unset, the operator's default
advisor image is used.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryadvisorspecmodel">model</a></b></td>
        <td>object</td>
        <td>
          Model is the language model that the advisor uses to describe its findings.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryadvisorspecprotect">protect</a></b></td>
        <td>object</td>
        <td>
          Protect says which telemetry the advisor must never recommend dropping.<br/>
          <br/>
            <i>Default</i>: map[]<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryadvisorspecsampling">sampling</a></b></td>
        <td>object</td>
        <td>
          Sampling says how much of the telemetry the advisor samples, and over what window.<br/>
          <br/>
            <i>Default</i>: map[]<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryadvisorspecselector">selector</a></b></td>
        <td>object</td>
        <td>
          Selector selects, by label, the OpenTelemetry collectors in the advisor's namespace
to analyze. When unset or empty, every collector in the namespace is selected.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>signals</b></td>
        <td>[]enum</td>
        <td>
          Signals lists the signals to analyze: "logs", "traces" or both.
When unset or empty, both are analyzed.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.spec.evidence
<sup><sup>[↩ Parent](#telemetryadvisorspec)</sup></sup>



Evidence says what the advisor puts in the evidence of its recommendations.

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
        <td><b>includeSamples</b></td>
        <td>boolean</td>
        <td>
          IncludeSamples puts up to three sample records in each recommendation's evidence.
Unset means true.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.spec.model
<sup><sup>[↩ Parent](#telemetryadvisorspec)</sup></sup>



Model is the language model that the advisor uses to describe its findings.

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
        <td><b>credentialsSecret</b></td>
        <td>string</td>
        <td>
          CredentialsSecret is the name of a Secret in the advisor's namespace that holds the
model API key under the key "api-key".<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>endpoint</b></td>
        <td>string</td>
        <td>
          Endpoint is the base URL of the model API, such as https://models.example/v1.<br/>
        </td>
        <td>true</td>
      </tr><tr>
        <td><b>name</b></td>
        <td>string</td>
        <td>
          Name of the model. Defaults to claude-sonnet-5-5.<br/>
          <br/>
            <i>Default</i>: claude-sonnet-5-5<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>protocol</b></td>
        <td>enum</td>
        <td>
          Protocol is the API the model endpoint speaks: "openai" or "anthropic".
Defaults to anthropic.<br/>
          <br/>
            <i>Enum</i>: openai, anthropic<br/>
            <i>Default</i>: anthropic<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.spec.protect
<sup><sup>[↩ Parent](#telemetryadvisorspec)</sup></sup>



Protect says which telemetry the advisor must never recommend dropping.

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
        <td><b>bodyPatterns</b></td>
        <td>[]string</td>
        <td>
          BodyPatterns protects log records whose body matches one of these regular expressions.
Defaults to ["(?i)(error|fail|panic|exception|fatal|warn)"].<br/>
          <br/>
            <i>Default</i>: [(?i)(error|fail|panic|exception|fatal|warn)]<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>logTypes</b></td>
        <td>[]string</td>
        <td>
          LogTypes protects log records whose openshift.log.type is one of these values.
Defaults to ["audit"]. An empty list protects no log type.<br/>
          <br/>
            <i>Default</i>: [audit]<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>minSeverity</b></td>
        <td>enum</td>
        <td>
          MinSeverity protects log records at this severity and above. Defaults to WARN.<br/>
          <br/>
            <i>Enum</i>: TRACE, DEBUG, INFO, WARN, ERROR, FATAL<br/>
            <i>Default</i>: WARN<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>namespaces</b></td>
        <td>[]string</td>
        <td>
          Namespaces protects the telemetry of workloads in these namespaces.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>tracesWithErrors</b></td>
        <td>boolean</td>
        <td>
          TracesWithErrors protects every span of a trace that has a span with an error status.
Unset means true.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.spec.sampling
<sup><sup>[↩ Parent](#telemetryadvisorspec)</sup></sup>



Sampling says how much of the telemetry the advisor samples, and over what window.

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
        <td><b>percent</b></td>
        <td>integer</td>
        <td>
          Percent of the telemetry to sample, from 1 to 100. Defaults to 1.
Read it through EffectivePercent.<br/>
          <br/>
            <i>Format</i>: int32<br/>
            <i>Default</i>: 1<br/>
            <i>Minimum</i>: 1<br/>
            <i>Maximum</i>: 100<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>window</b></td>
        <td>string</td>
        <td>
          Window is how much recent telemetry each analysis covers. Defaults to 6h.
A typed Go client sends an unset window as "0s", which the CRD default does not
replace, so read it through EffectiveWindow.<br/>
          <br/>
            <i>Format</i>: duration<br/>
            <i>Default</i>: 6h<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.spec.selector
<sup><sup>[↩ Parent](#telemetryadvisorspec)</sup></sup>



Selector selects, by label, the OpenTelemetry collectors in the advisor's namespace
to analyze. When unset or empty, every collector in the namespace is selected.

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
        <td><b><a href="#telemetryadvisorspecselectormatchexpressionsindex">matchExpressions</a></b></td>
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


### TelemetryAdvisor.spec.selector.matchExpressions[index]
<sup><sup>[↩ Parent](#telemetryadvisorspecselector)</sup></sup>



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


### TelemetryAdvisor.status
<sup><sup>[↩ Parent](#telemetryadvisor)</sup></sup>



TelemetryAdvisorStatus defines the observed state of TelemetryAdvisor.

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
        <td><b><a href="#telemetryadvisorstatuscollectorsindex">collectors</a></b></td>
        <td>[]object</td>
        <td>
          Collectors lists the collectors the advisor selects and the state of their analysis.
The operator owns the membership of this list and each entry's name and conflict;
the advisor updates findings, recordsSampled and lastAnalysis.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b><a href="#telemetryadvisorstatusconditionsindex">conditions</a></b></td>
        <td>[]object</td>
        <td>
          Conditions represent the latest available observations of the TelemetryAdvisor state.<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.status.collectors[index]
<sup><sup>[↩ Parent](#telemetryadvisorstatus)</sup></sup>



AdvisorCollectorStatus is the state of the analysis of one collector.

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
      </tr><tr>
        <td><b>conflict</b></td>
        <td>string</td>
        <td>
          Conflict is the name of another TelemetryAdvisor that also selects this collector.<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>findings</b></td>
        <td>integer</td>
        <td>
          Findings is the number of recommendations published for this collector.<br/>
          <br/>
            <i>Format</i>: int32<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>lastAnalysis</b></td>
        <td>string</td>
        <td>
          LastAnalysis is when the advisor last finished analyzing this collector.<br/>
          <br/>
            <i>Format</i>: date-time<br/>
        </td>
        <td>false</td>
      </tr><tr>
        <td><b>recordsSampled</b></td>
        <td>integer</td>
        <td>
          RecordsSampled is the number of records the last analysis sampled.<br/>
          <br/>
            <i>Format</i>: int64<br/>
        </td>
        <td>false</td>
      </tr></tbody>
</table>


### TelemetryAdvisor.status.conditions[index]
<sup><sup>[↩ Parent](#telemetryadvisorstatus)</sup></sup>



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