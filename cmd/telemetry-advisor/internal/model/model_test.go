// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

// testKey is a made-up key. The tests check that it reaches the request header and
// nothing else.
const testKey = "test-key-not-a-real-secret-4f7c"

const validReply = `{"title":"Readiness probe access logs","explanation":"Each line records a kubelet readiness probe that returned 200.","risk":"Low","regex":"^GET /healthz "}`

type capture struct {
	method string
	path   string
	header http.Header
	body   []byte
}

type wireMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicWire struct {
	Model        string        `json:"model"`
	MaxTokens    int           `json:"max_tokens"`
	System       string        `json:"system"`
	Messages     []wireMessage `json:"messages"`
	OutputConfig struct {
		Effort string `json:"effort"`
	} `json:"output_config"`
}

type openaiWire struct {
	Model     string        `json:"model"`
	MaxTokens int           `json:"max_tokens"`
	Messages  []wireMessage `json:"messages"`
}

type findingWire struct {
	Signal       string   `json:"signal"`
	Kind         string   `json:"kind"`
	Namespace    string   `json:"namespace"`
	Container    string   `json:"container"`
	Template     string   `json:"template"`
	SharePercent int      `json:"sharePercent"`
	Samples      []string `json:"samples"`
}

func sampleRequest() Request {
	return Request{
		Signal:       "logs",
		Kind:         "probe",
		Namespace:    "shop",
		Container:    "frontend",
		Template:     "GET /healthz <_> 200",
		Samples:      []string{"GET /healthz 1ms 200", "GET /healthz 2ms 200"},
		SharePercent: 42,
	}
}

func anthropicEnvelope(t *testing.T, text string) string {
	t.Helper()
	return anthropicEnvelopeStop(t, text, "end_turn")
}

func anthropicEnvelopeStop(t *testing.T, text, stopReason string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"id":          "msg_test",
		"type":        "message",
		"role":        "assistant",
		"model":       "test-model",
		"stop_reason": stopReason,
		"content":     []map[string]string{{"type": "text", "text": text}},
		"usage":       map[string]int{"input_tokens": 10, "output_tokens": 10},
	})
	require.NoError(t, err)
	return string(b)
}

func openaiEnvelope(t *testing.T, text string) string {
	t.Helper()
	return openaiEnvelopeFinish(t, text, "stop")
}

func openaiEnvelopeFinish(t *testing.T, text, finishReason string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"id":     "chatcmpl-test",
		"object": "chat.completion",
		"model":  "test-model",
		"choices": []map[string]any{{
			"index":         0,
			"finish_reason": finishReason,
			"message":       map[string]string{"role": "assistant", "content": text},
		}},
	})
	require.NoError(t, err)
	return string(b)
}

func envelope(t *testing.T, protocol, text string) string {
	t.Helper()
	if protocol == ProtocolOpenAI {
		return openaiEnvelope(t, text)
	}
	return anthropicEnvelope(t, text)
}

// stub starts a server that records the request in got and answers with status and body.
func stub(t *testing.T, status int, body string, got *capture) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		if got != nil {
			got.method = r.Method
			got.path = r.URL.Path
			got.header = r.Header.Clone()
			got.body = b
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newClient(t *testing.T, protocol, endpoint string) Client {
	t.Helper()
	c, err := New(&v1alpha1.AdvisorModel{
		Protocol:          protocol,
		Endpoint:          endpoint,
		Name:              "test-model",
		CredentialsSecret: "model-key",
	}, testKey)
	require.NoError(t, err)
	return c
}

// describeReply runs Describe against a stub whose model writes text.
func describeReply(t *testing.T, protocol, text string) (Response, error) {
	t.Helper()
	srv := stub(t, http.StatusOK, envelope(t, protocol, text), nil)
	return newClient(t, protocol, srv.URL+"/v1").Describe(context.Background(), sampleRequest())
}

func decodeStrict(t *testing.T, b []byte, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(v), "request body: %s", b)
}

// assertBodyKeys checks that the request body has exactly the given top-level keys.
func assertBodyKeys(t *testing.T, body []byte, want ...string) {
	t.Helper()
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &m))
	got := make([]string, 0, len(m))
	for k := range m {
		got = append(got, k)
	}
	assert.ElementsMatch(t, want, got)
	assert.NotContains(t, m, "temperature")
	assert.NotContains(t, m, "thinking")
}

// findingFromUserMessage decodes the finding the user message carries, rejecting any
// field that is not part of the Request.
func findingFromUserMessage(t *testing.T, content string) findingWire {
	t.Helper()
	payload, ok := strings.CutPrefix(content, userMessageIntro)
	require.True(t, ok, "user message does not start with the intro: %q", content)
	var f findingWire
	decodeStrict(t, []byte(payload), &f)
	return f
}

var protocols = []string{ProtocolAnthropic, ProtocolOpenAI}

func TestAnthropic_ParsesResponse(t *testing.T) {
	var got capture
	srv := stub(t, http.StatusOK, anthropicEnvelope(t, validReply), &got)

	resp, err := newClient(t, ProtocolAnthropic, srv.URL+"/v1").Describe(context.Background(), sampleRequest())
	require.NoError(t, err)

	assert.Equal(t, Response{
		Title:       "Readiness probe access logs",
		Explanation: "Each line records a kubelet readiness probe that returned 200.",
		Risk:        RiskLow,
		Regex:       "^GET /healthz ",
	}, resp)

	assert.Equal(t, http.MethodPost, got.method)
	assert.Equal(t, "/v1/messages", got.path)
	assert.Equal(t, testKey, got.header.Get("x-api-key"))
	assert.Equal(t, "2023-06-01", got.header.Get("anthropic-version"))
	assert.Equal(t, "application/json", got.header.Get("content-type"))
	assert.Empty(t, got.header.Get("Authorization"))
	assert.NotContains(t, string(got.body), testKey)

	var body anthropicWire
	decodeStrict(t, got.body, &body)
	assert.Equal(t, "test-model", body.Model)
	assert.Equal(t, 2048, body.MaxTokens)
	assert.Equal(t, "low", body.OutputConfig.Effort)
	assertBodyKeys(t, got.body, "model", "max_tokens", "system", "messages", "output_config")
	assert.Equal(t, systemPrompt, body.System)
	require.Len(t, body.Messages, 1)
	assert.Equal(t, "user", body.Messages[0].Role)
	assert.Equal(t, findingWire{
		Signal:       "logs",
		Kind:         "probe",
		Namespace:    "shop",
		Container:    "frontend",
		Template:     "GET /healthz <_> 200",
		SharePercent: 42,
		Samples:      []string{"GET /healthz 1ms 200", "GET /healthz 2ms 200"},
	}, findingFromUserMessage(t, body.Messages[0].Content))
}

func TestOpenAI_ParsesResponse(t *testing.T) {
	var got capture
	srv := stub(t, http.StatusOK, openaiEnvelope(t, validReply), &got)

	resp, err := newClient(t, ProtocolOpenAI, srv.URL+"/v1").Describe(context.Background(), sampleRequest())
	require.NoError(t, err)

	assert.Equal(t, Response{
		Title:       "Readiness probe access logs",
		Explanation: "Each line records a kubelet readiness probe that returned 200.",
		Risk:        RiskLow,
		Regex:       "^GET /healthz ",
	}, resp)

	assert.Equal(t, http.MethodPost, got.method)
	assert.Equal(t, "/v1/chat/completions", got.path)
	assert.Equal(t, "Bearer "+testKey, got.header.Get("Authorization"))
	assert.Equal(t, "application/json", got.header.Get("content-type"))
	assert.Empty(t, got.header.Get("x-api-key"))
	assert.NotContains(t, string(got.body), testKey)

	var body openaiWire
	decodeStrict(t, got.body, &body)
	assert.Equal(t, "test-model", body.Model)
	assert.Equal(t, 2048, body.MaxTokens)
	assertBodyKeys(t, got.body, "model", "max_tokens", "messages")
	require.Len(t, body.Messages, 2)
	assert.Equal(t, wireMessage{Role: "system", Content: systemPrompt}, body.Messages[0])
	assert.Equal(t, "user", body.Messages[1].Role)
	assert.Equal(t, "probe", findingFromUserMessage(t, body.Messages[1].Content).Kind)
}

func TestAnthropic_ConcatenatesTextBlocksOnly(t *testing.T) {
	b, err := json.Marshal(map[string]any{
		"type": "message",
		"content": []map[string]string{
			{"type": "thinking", "thinking": "not part of the answer {"},
			{"type": "text", "text": `{"title":"Probe logs","explanation":"x",`},
			{"type": "text", "text": `"risk":"Medium","regex":""}`},
		},
	})
	require.NoError(t, err)
	srv := stub(t, http.StatusOK, string(b), nil)

	resp, err := newClient(t, ProtocolAnthropic, srv.URL).Describe(context.Background(), sampleRequest())
	require.NoError(t, err)
	assert.Equal(t, Response{Title: "Probe logs", Explanation: "x", Risk: RiskMedium}, resp)
}

func TestAnthropic_StopReasons(t *testing.T) {
	tests := []struct {
		stopReason string
		wantErr    bool
	}{
		{stopReason: "end_turn"},
		{stopReason: "stop_sequence"},
		{stopReason: ""},
		{stopReason: "refusal", wantErr: true},
		{stopReason: "max_tokens", wantErr: true},
	}
	for _, tc := range tests {
		t.Run("stop_reason="+tc.stopReason, func(t *testing.T) {
			srv := stub(t, http.StatusOK, anthropicEnvelopeStop(t, validReply, tc.stopReason), nil)
			resp, err := newClient(t, ProtocolAnthropic, srv.URL).Describe(context.Background(), sampleRequest())
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.stopReason)
				assert.Equal(t, Response{}, resp)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "Readiness probe access logs", resp.Title)
		})
	}
}

func TestOpenAI_FinishReasons(t *testing.T) {
	tests := []struct {
		finishReason string
		wantErr      bool
	}{
		{finishReason: "stop"},
		{finishReason: ""},
		{finishReason: "length", wantErr: true},
		{finishReason: "content_filter", wantErr: true},
	}
	for _, tc := range tests {
		t.Run("finish_reason="+tc.finishReason, func(t *testing.T) {
			srv := stub(t, http.StatusOK, openaiEnvelopeFinish(t, validReply, tc.finishReason), nil)
			resp, err := newClient(t, ProtocolOpenAI, srv.URL).Describe(context.Background(), sampleRequest())
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.finishReason)
				assert.Equal(t, Response{}, resp)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "Readiness probe access logs", resp.Title)
		})
	}
}

func TestDescribe_RejectsNonJSON(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			_, err := describeReply(t, protocol, "Sure! These records are readiness probes, and they are low value.")
			require.Error(t, err)
		})
	}
}

func TestDescribe_TruncatesLongFields(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			reply, err := json.Marshal(map[string]string{
				"title":       strings.Repeat("t", 100),
				"explanation": strings.Repeat("e", 500),
				"risk":        "Low",
				"regex":       "",
			})
			require.NoError(t, err)

			resp, err := describeReply(t, protocol, string(reply))
			require.NoError(t, err)
			assert.Equal(t, strings.Repeat("t", 60), resp.Title)
			assert.Equal(t, strings.Repeat("e", 300), resp.Explanation)
		})
	}
}

func TestNew_NilSpec(t *testing.T) {
	c, err := New(nil, "")
	require.NoError(t, err)
	require.NotNil(t, c)

	resp, err := c.Describe(context.Background(), sampleRequest())
	require.ErrorIs(t, err, ErrNoModel)
	assert.Equal(t, Response{}, resp)
}

func TestNew_DefaultsProtocolAndName(t *testing.T) {
	var got capture
	srv := stub(t, http.StatusOK, anthropicEnvelope(t, validReply), &got)

	c, err := New(&v1alpha1.AdvisorModel{Endpoint: srv.URL + "/v1", CredentialsSecret: "model-key"}, testKey)
	require.NoError(t, err)
	_, err = c.Describe(context.Background(), sampleRequest())
	require.NoError(t, err)

	assert.Equal(t, "/v1/messages", got.path)
	assert.Equal(t, testKey, got.header.Get("x-api-key"))
	var body anthropicWire
	decodeStrict(t, got.body, &body)
	assert.Equal(t, "claude-sonnet-5-5", body.Model)
	assert.Equal(t, DefaultModelName, body.Model)
}

func TestNew_RejectsInvalidSpec(t *testing.T) {
	tests := []struct {
		name string
		spec v1alpha1.AdvisorModel
		key  string
	}{
		{name: "unknown protocol", spec: v1alpha1.AdvisorModel{Protocol: "gemini", Endpoint: "https://models.example/v1"}, key: testKey},
		{name: "empty endpoint", spec: v1alpha1.AdvisorModel{Protocol: ProtocolAnthropic}, key: testKey},
		{name: "endpoint without scheme", spec: v1alpha1.AdvisorModel{Endpoint: "models.example/v1"}, key: testKey},
		{name: "endpoint with another scheme", spec: v1alpha1.AdvisorModel{Endpoint: "ftp://models.example/v1"}, key: testKey},
		{name: "plain http to a remote host", spec: v1alpha1.AdvisorModel{Endpoint: "http://models.example/v1"}, key: testKey},
		{name: "plain http to a name that starts with localhost", spec: v1alpha1.AdvisorModel{Endpoint: "http://localhost.models.example/v1"}, key: testKey},
		{name: "plain http to a non-loopback address", spec: v1alpha1.AdvisorModel{Endpoint: "http://10.0.0.1/v1"}, key: testKey},
		{name: "user and password", spec: v1alpha1.AdvisorModel{Endpoint: "https://user:secret@models.example/v1"}, key: testKey},
		{name: "user only", spec: v1alpha1.AdvisorModel{Endpoint: "https://user@models.example/v1"}, key: testKey},
		{name: "user on loopback", spec: v1alpha1.AdvisorModel{Endpoint: "http://user:secret@127.0.0.1:8080"}, key: testKey},
		{name: "empty key", spec: v1alpha1.AdvisorModel{Endpoint: "https://models.example/v1"}, key: ""},
		{name: "blank key", spec: v1alpha1.AdvisorModel{Endpoint: "https://models.example/v1"}, key: " \n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(&tc.spec, tc.key)
			require.Error(t, err)
			assert.Nil(t, c)
			assert.NotContains(t, err.Error(), "models.example", "New must not put the endpoint in its error")
			assert.NotContains(t, err.Error(), "secret")
		})
	}
}

func TestNew_AcceptsHTTPOnlyOnLoopback(t *testing.T) {
	for _, endpoint := range []string{
		"https://models.example/v1",
		"http://localhost:8080/v1",
		"http://LOCALHOST:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080/v1",
	} {
		t.Run(endpoint, func(t *testing.T) {
			c, err := New(&v1alpha1.AdvisorModel{Endpoint: endpoint}, testKey)
			require.NoError(t, err)
			assert.NotNil(t, c)
		})
	}
}

func TestNew_TrimsKey(t *testing.T) {
	var got capture
	srv := stub(t, http.StatusOK, anthropicEnvelope(t, validReply), &got)

	c, err := New(&v1alpha1.AdvisorModel{Endpoint: srv.URL}, testKey+"\n")
	require.NoError(t, err)
	_, err = c.Describe(context.Background(), sampleRequest())
	require.NoError(t, err)
	assert.Equal(t, testKey, got.header.Get("x-api-key"))
}

func TestAnthropic_URLJoining(t *testing.T) {
	tests := []struct {
		suffix   string
		wantPath string
	}{
		{suffix: "", wantPath: "/v1/messages"},
		{suffix: "/", wantPath: "/v1/messages"},
		{suffix: "/v1", wantPath: "/v1/messages"},
		{suffix: "/v1/", wantPath: "/v1/messages"},
		{suffix: "/anthropic", wantPath: "/anthropic/v1/messages"},
		{suffix: "/anthropic/v1/", wantPath: "/anthropic/v1/messages"},
	}
	for _, tc := range tests {
		t.Run("endpoint"+tc.suffix, func(t *testing.T) {
			var got capture
			srv := stub(t, http.StatusOK, anthropicEnvelope(t, validReply), &got)
			_, err := newClient(t, ProtocolAnthropic, srv.URL+tc.suffix).Describe(context.Background(), sampleRequest())
			require.NoError(t, err)
			assert.Equal(t, tc.wantPath, got.path)
		})
	}
}

func TestOpenAI_URLJoining(t *testing.T) {
	tests := []struct {
		suffix   string
		wantPath string
	}{
		{suffix: "/v1", wantPath: "/v1/chat/completions"},
		{suffix: "/v1/", wantPath: "/v1/chat/completions"},
		{suffix: "", wantPath: "/chat/completions"},
		{suffix: "/openai/v1", wantPath: "/openai/v1/chat/completions"},
	}
	for _, tc := range tests {
		t.Run("endpoint"+tc.suffix, func(t *testing.T) {
			var got capture
			srv := stub(t, http.StatusOK, openaiEnvelope(t, validReply), &got)
			_, err := newClient(t, ProtocolOpenAI, srv.URL+tc.suffix).Describe(context.Background(), sampleRequest())
			require.NoError(t, err)
			assert.Equal(t, tc.wantPath, got.path)
		})
	}
}

func TestDescribe_AcceptsFencedJSON(t *testing.T) {
	replies := map[string]string{
		"plain fence":        "```\n" + validReply + "\n```",
		"json fence":         "```json\n" + validReply + "\n```",
		"upper case and pad": "\n  ```JSON\n" + validReply + "\n```  \n",
	}
	for _, protocol := range protocols {
		for name, reply := range replies {
			t.Run(protocol+"/"+name, func(t *testing.T) {
				resp, err := describeReply(t, protocol, reply)
				require.NoError(t, err)
				assert.Equal(t, "Readiness probe access logs", resp.Title)
			})
		}
	}
}

func TestDescribe_RejectsMalformedReplies(t *testing.T) {
	replies := map[string]string{
		"unknown field":       `{"title":"a","explanation":"b","risk":"Low","regex":"","confidence":0.9}`,
		"two objects":         validReply + validReply,
		"trailing prose":      validReply + " Hope this helps!",
		"leading prose":       "Here it is: " + validReply,
		"array":               "[" + validReply + "]",
		"null":                "null",
		"empty":               "",
		"empty title":         `{"title":"  ","explanation":"b","risk":"Low","regex":""}`,
		"missing title":       `{"explanation":"b","risk":"Low","regex":""}`,
		"yaml fence":          "```yaml\n" + validReply + "\n```",
		"two fences":          "```json\n" + validReply + "\n```\n```json\n" + validReply + "\n```",
		"prose around fence":  "Result:\n```json\n" + validReply + "\n```",
		"wrong type for risk": `{"title":"a","explanation":"b","risk":1,"regex":""}`,
	}
	for _, protocol := range protocols {
		for name, reply := range replies {
			t.Run(protocol+"/"+name, func(t *testing.T) {
				_, err := describeReply(t, protocol, reply)
				require.Error(t, err)
			})
		}
	}
}

func TestDescribe_RejectsUnknownField(t *testing.T) {
	_, err := describeReply(t, ProtocolAnthropic, `{"title":"a","explanation":"b","risk":"Low","regex":"","owner":"team-a"}`)
	require.Error(t, err)
	// A fixed message: the field's name is model output and stays out of the error (R62c-2).
	assert.Equal(t, "model reply has fields other than title, explanation, risk, regex", err.Error())
}

func TestDescribe_RejectsBadRisk(t *testing.T) {
	for _, risk := range []string{"High", "", "None", "Low-ish"} {
		t.Run("risk="+risk, func(t *testing.T) {
			reply := fmt.Sprintf(`{"title":"a","explanation":"b","risk":%q,"regex":""}`, risk)
			_, err := describeReply(t, ProtocolAnthropic, reply)
			require.Error(t, err)
		})
	}
}

func TestDescribe_NormalizesRisk(t *testing.T) {
	tests := []struct{ in, want string }{
		{in: "low", want: RiskLow},
		{in: "LOW", want: RiskLow},
		{in: "medium", want: RiskMedium},
		{in: "MEDIUM", want: RiskMedium},
		{in: " Medium ", want: RiskMedium},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			reply := fmt.Sprintf(`{"title":"a","explanation":"b","risk":%q,"regex":""}`, tc.in)
			resp, err := describeReply(t, ProtocolOpenAI, reply)
			require.NoError(t, err)
			assert.Equal(t, tc.want, resp.Risk)
		})
	}
}

func TestDescribe_TruncatesOnRuneBoundaries(t *testing.T) {
	reply, err := json.Marshal(map[string]string{
		"title":       strings.Repeat("é", 59) + "日本語",
		"explanation": strings.Repeat("ü", 299) + "🙂🙂",
		"risk":        "Low",
		"regex":       "",
	})
	require.NoError(t, err)

	resp, err := describeReply(t, ProtocolAnthropic, string(reply))
	require.NoError(t, err)
	assert.True(t, utf8.ValidString(resp.Title))
	assert.True(t, utf8.ValidString(resp.Explanation))
	assert.Equal(t, strings.Repeat("é", 59)+"日", resp.Title)
	assert.Equal(t, strings.Repeat("ü", 299)+"🙂", resp.Explanation)
	assert.Equal(t, 60, utf8.RuneCountInString(resp.Title))
	assert.Equal(t, 300, utf8.RuneCountInString(resp.Explanation))
}

func TestDescribe_StripsNewlinesFromTitle(t *testing.T) {
	reply, err := json.Marshal(map[string]string{
		"title":       "  Readiness\nprobe\r\n\tlogs  ",
		"explanation": "Line one.\n\nLine   two.",
		"risk":        "Low",
		"regex":       "",
	})
	require.NoError(t, err)

	resp, err := describeReply(t, ProtocolAnthropic, string(reply))
	require.NoError(t, err)
	assert.Equal(t, "Readiness probe logs", resp.Title)
	assert.Equal(t, "Line one. Line two.", resp.Explanation)
}

func TestDescribe_KeepsRegexAsWritten(t *testing.T) {
	tests := map[string]string{
		"^GET /healthz ": "^GET /healthz ",
		" \n\t":          "",
		"":               "",
	}
	for in, want := range tests {
		t.Run(fmt.Sprintf("%q", in), func(t *testing.T) {
			reply, err := json.Marshal(map[string]string{"title": "a", "explanation": "b", "risk": "Low", "regex": in})
			require.NoError(t, err)
			resp, err := describeReply(t, ProtocolAnthropic, string(reply))
			require.NoError(t, err)
			assert.Equal(t, want, resp.Regex)
		})
	}
}

func TestDescribe_CapsSamplesAndSendsOnlyTheRequest(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			var got capture
			srv := stub(t, http.StatusOK, envelope(t, protocol, validReply), &got)

			req := sampleRequest()
			req.Samples = []string{
				strings.Repeat("a", 500),
				strings.Repeat("ß", 500),
				strings.Repeat("c", 10),
				strings.Repeat("d", 500),
				strings.Repeat("e", 500),
			}
			_, err := newClient(t, protocol, srv.URL+"/v1").Describe(context.Background(), req)
			require.NoError(t, err)

			var user string
			if protocol == ProtocolOpenAI {
				var body openaiWire
				decodeStrict(t, got.body, &body)
				require.Len(t, body.Messages, 2)
				user = body.Messages[1].Content
			} else {
				var body anthropicWire
				decodeStrict(t, got.body, &body)
				require.Len(t, body.Messages, 1)
				user = body.Messages[0].Content
			}

			f := findingFromUserMessage(t, user)
			assert.Equal(t, []string{
				strings.Repeat("a", 300),
				strings.Repeat("ß", 300),
				strings.Repeat("c", 10),
			}, f.Samples)
			assert.Equal(t, "GET /healthz <_> 200", f.Template)
			assert.NotContains(t, string(got.body), testKey)
		})
	}
}

func TestUserMessage_CapsFields(t *testing.T) {
	req := Request{
		Signal:       strings.Repeat("s", 300),
		Kind:         strings.Repeat("k", 300),
		Namespace:    strings.Repeat("ñ", 300),
		Container:    strings.Repeat("c", 300),
		Template:     strings.Repeat("日", 1500),
		SharePercent: 7,
		Samples:      []string{"one"},
	}
	msg, err := userMessage(req)
	require.NoError(t, err)

	f := findingFromUserMessage(t, msg)
	assert.Equal(t, strings.Repeat("s", 253), f.Signal)
	assert.Equal(t, strings.Repeat("k", 253), f.Kind)
	assert.Equal(t, strings.Repeat("ñ", 253), f.Namespace)
	assert.Equal(t, strings.Repeat("c", 253), f.Container)
	assert.Equal(t, strings.Repeat("日", 1000), f.Template)
	assert.Equal(t, 7, f.SharePercent)
	assert.Equal(t, []string{"one"}, f.Samples)
}

func TestUserMessage_EmptySamples(t *testing.T) {
	req := sampleRequest()
	req.Samples = nil
	msg, err := userMessage(req)
	require.NoError(t, err)
	assert.Contains(t, msg, `"samples":[]`)
}

func TestDescribe_ErrorDoesNotContainKey(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol+"/error envelope", func(t *testing.T) {
			// The server echoes the credential it received in its error envelope, as a
			// careless gateway might.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := json.Marshal(map[string]any{
					"type": "error",
					"error": map[string]string{
						"type":    "authentication_error",
						"message": "invalid credential " + r.Header.Get("x-api-key") + r.Header.Get("Authorization"),
					},
				})
				if err != nil {
					http.Error(w, "encode error", http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write(b)
			}))
			t.Cleanup(srv.Close)

			_, err := newClient(t, protocol, srv.URL+"/v1").Describe(context.Background(), sampleRequest())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "401")
			assert.Contains(t, err.Error(), "authentication_error")
			assert.Contains(t, err.Error(), "invalid credential")
			assert.Contains(t, err.Error(), "[redacted]")
			assert.NotContains(t, err.Error(), testKey)
			assert.NotContains(t, fmt.Sprintf("%+v %#v", err, err), testKey)
		})

		t.Run(protocol+"/raw body", func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = fmt.Fprintf(w, "invalid credential x-api-key=%q authorization=%q",
					r.Header.Get("x-api-key"), r.Header.Get("Authorization"))
			}))
			t.Cleanup(srv.Close)

			_, err := newClient(t, protocol, srv.URL+"/v1").Describe(context.Background(), sampleRequest())
			require.Error(t, err)
			assert.Equal(t, "model endpoint returned status 401", err.Error())
			assert.NotContains(t, fmt.Sprintf("%+v %#v", err, err), testKey)
		})

		t.Run(protocol+"/transport", func(t *testing.T) {
			srv := httptest.NewServer(http.NotFoundHandler())
			endpoint := srv.URL
			srv.Close()

			_, err := newClient(t, protocol, endpoint+"/v1").Describe(context.Background(), sampleRequest())
			require.Error(t, err)
			host := strings.TrimPrefix(endpoint, "http://")
			assert.NotContains(t, err.Error(), testKey)
			assert.NotContains(t, err.Error(), host, "the endpoint address must not appear in the error")
			assert.NotContains(t, err.Error(), "127.0.0.1")
		})
	}
}

func TestDescribe_NonSuccessStatusCarriesOnlyTheErrorEnvelope(t *testing.T) {
	// A JSON-escaped newline, which the error must turn into a space.
	longMessage := strings.Repeat("m", 150) + `\n` + strings.Repeat("m", 150)
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{
			name:    "anthropic envelope",
			status:  529,
			body:    `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`,
			wantErr: "model endpoint returned status 529: overloaded_error: Overloaded",
		},
		{
			name:    "openai envelope",
			status:  http.StatusTooManyRequests,
			body:    `{"error":{"message":"Rate limit reached","type":"requests","param":null,"code":"rate_limit_exceeded"}}`,
			wantErr: "model endpoint returned status 429: requests: Rate limit reached",
		},
		{
			name:    "envelope with a message only",
			status:  http.StatusBadRequest,
			body:    `{"error":{"message":"bad request"}}`,
			wantErr: "model endpoint returned status 400: bad request",
		},
		{
			name:    "long message with a newline",
			status:  http.StatusBadRequest,
			body:    `{"error":{"type":"` + strings.Repeat("t", 300) + `","message":"` + longMessage + `"}}`,
			wantErr: "model endpoint returned status 400: " + strings.Repeat("t", 200) + ": " + strings.Repeat("m", 150) + " " + strings.Repeat("m", 49),
		},
		{
			name:    "raw body",
			status:  http.StatusInternalServerError,
			body:    strings.Repeat("x", 1000),
			wantErr: "model endpoint returned status 500",
		},
		{
			name:    "html body",
			status:  http.StatusBadGateway,
			body:    "<html><body>upstream gateway at internal-host failed</body></html>",
			wantErr: "model endpoint returned status 502",
		},
		{
			name:    "error is a string",
			status:  http.StatusUnauthorized,
			body:    `{"error":"Unauthorized"}`,
			wantErr: "model endpoint returned status 401",
		},
		{
			name:    "empty envelope",
			status:  http.StatusUnauthorized,
			body:    `{"error":{}}`,
			wantErr: "model endpoint returned status 401",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := stub(t, tc.status, tc.body, nil)
			_, err := newClient(t, ProtocolAnthropic, srv.URL).Describe(context.Background(), sampleRequest())
			require.Error(t, err)
			assert.Equal(t, tc.wantErr, err.Error())
		})
	}
}

func TestDescribe_DoesNotFollowRedirects(t *testing.T) {
	var reached atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/messages", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	_, err := newClient(t, ProtocolAnthropic, redirector.URL).Describe(context.Background(), sampleRequest())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "307")
	assert.False(t, reached.Load(), "the client must not follow a redirect with the key")
}

func TestDescribe_HonoursContext(t *testing.T) {
	srv := stub(t, http.StatusOK, anthropicEnvelope(t, validReply), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := newClient(t, ProtocolAnthropic, srv.URL).Describe(ctx, sampleRequest())
	require.ErrorIs(t, err, context.Canceled)
}

func TestDescribe_RejectsEmptyEnvelopes(t *testing.T) {
	tests := []struct {
		name     string
		protocol string
		body     string
	}{
		{name: "anthropic without text", protocol: ProtocolAnthropic, body: `{"type":"message","content":[]}`},
		{name: "anthropic not JSON", protocol: ProtocolAnthropic, body: `<html>gateway</html>`},
		{name: "openai without choices", protocol: ProtocolOpenAI, body: `{"choices":[]}`},
		{name: "openai null content", protocol: ProtocolOpenAI, body: `{"choices":[{"message":{"role":"assistant","content":null}}]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := stub(t, http.StatusOK, tc.body, nil)
			_, err := newClient(t, tc.protocol, srv.URL+"/v1").Describe(context.Background(), sampleRequest())
			require.Error(t, err)
		})
	}
}

func TestClient_FormatDoesNotRevealKeyOrEndpoint(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			c := newClient(t, protocol, "https://models.example/v1")
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
				out := fmt.Sprintf(verb, c)
				assert.NotContains(t, out, testKey, "verb %s", verb)
				assert.NotContains(t, out, fmt.Sprintf("%x", testKey), "verb %s", verb)
				assert.NotContains(t, out, "models.example", "verb %s", verb)
				assert.NotContains(t, out, fmt.Sprintf("%x", "models.example"), "verb %s", verb)
			}
		})
	}
}

func TestPrompt_StatesTheRules(t *testing.T) {
	for _, phrase := range []string{
		"what the records are",
		"low value",
		"Medium",
		"owning team",
		"strictly narrower than the template",
		"RE2",
		"JSON",
		`"title"`,
		`"explanation"`,
		`"risk"`,
		`"regex"`,
	} {
		assert.Contains(t, systemPrompt, phrase)
	}
}

func TestErrors_AreDistinct(t *testing.T) {
	_, err := describeReply(t, ProtocolAnthropic, "not json")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoModel))
}
