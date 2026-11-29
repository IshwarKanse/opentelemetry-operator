// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package model is the optional language model client of the telemetry advisor.
// The model names and explains a finding and judges its risk; the replay of the
// candidate policy, not the model, decides whether a recommendation is safe.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
)

const (
	// ProtocolAnthropic is the Anthropic Messages API.
	ProtocolAnthropic = "anthropic"
	// ProtocolOpenAI is the OpenAI Chat Completions API.
	ProtocolOpenAI = "openai"
	// DefaultModelName is the model used when the spec leaves the name empty. It matches
	// the CRD default, which a typed client may not send.
	DefaultModelName = "claude-sonnet-5-5"

	// RiskLow means the finding can be dropped without asking anyone.
	RiskLow = "Low"
	// RiskMedium means a person should check with the owning team first.
	RiskMedium = "Medium"

	maxTitleRunes       = 60
	maxExplanationRunes = 300
	// maxQuotedRunes is the most characters of model output that an error quotes: fewer than any
	// fragment of a key worth hiding.
	maxQuotedRunes = 15

	// maxReplyTokens is the max_tokens of a request to either protocol.
	maxReplyTokens = 2048

	requestTimeout = 60 * time.Second
	// maxReplyBytes bounds how much of a successful response is read.
	maxReplyBytes = 1 << 20
	// maxErrorReadBytes bounds how much of a failed response is read to look for the
	// provider's error envelope.
	maxErrorReadBytes = 16 << 10
	// maxErrorFieldRunes bounds the error type and the error message taken from the
	// provider's error envelope.
	maxErrorFieldRunes = 200

	redacted = "[redacted]"
)

// ErrNoModel is returned by the client New builds when no model is configured.
var ErrNoModel = errors.New("no model configured")

// Request is one finding for the model to describe. Only these fields reach the model.
type Request struct {
	Signal, Kind, Namespace, Container, Template string
	Samples                                      []string
	SharePercent                                 int
}

// Response is the model's description of a finding.
type Response struct {
	Title       string // at most 60 characters
	Explanation string // at most 300 characters
	Risk        string // "Low" or "Medium"
	Regex       string // optional tighter body regex; empty when none
}

// Client describes findings.
type Client interface {
	Describe(ctx context.Context, r Request) (Response, error)
}

// New returns a client for spec that authenticates with apiKey. A nil spec returns a
// client whose Describe returns ErrNoModel. An empty protocol means anthropic and an
// empty name means DefaultModelName, as the CRD defaults say.
func New(spec *v1alpha1.AdvisorModel, apiKey string) (Client, error) {
	if spec == nil {
		return noModel{}, nil
	}

	protocol := spec.Protocol
	if protocol == "" {
		protocol = ProtocolAnthropic
	}
	if protocol != ProtocolAnthropic && protocol != ProtocolOpenAI {
		return nil, fmt.Errorf("unknown model protocol %q: want %q or %q", protocol, ProtocolAnthropic, ProtocolOpenAI)
	}
	name := spec.Name
	if name == "" {
		name = DefaultModelName
	}
	endpoint, err := parseEndpoint(spec.Endpoint)
	if err != nil {
		return nil, err
	}
	// A key read from a file often ends with a newline; no valid key has spaces.
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return nil, errors.New("model API key is empty")
	}

	base := transport{
		http: &http.Client{
			Timeout: requestTimeout,
			// Never follow a redirect: the key header would go to the new location.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		model: name,
		key:   &apiKey,
	}
	if protocol == ProtocolOpenAI {
		u := openaiURL(endpoint)
		base.url = &u
		return &openaiClient{transport: base}, nil
	}
	u := anthropicURL(endpoint)
	base.url = &u
	return &anthropicClient{transport: base}, nil
}

// parseEndpoint checks that endpoint is an absolute https URL, or an http URL on a
// loopback host, with no user information. The endpoint stays out of every error: it
// may be an internal address.
func parseEndpoint(endpoint string) (*url.URL, error) {
	if endpoint == "" {
		return nil, errors.New("model endpoint is empty")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return nil, errors.New("model endpoint is not an absolute URL")
	}
	if u.User != nil {
		return nil, errors.New("model endpoint must not contain user information")
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		if isLoopback(u.Hostname()) {
			return u, nil
		}
		return nil, errors.New("model endpoint must use https unless its host is localhost, 127.0.0.1 or ::1")
	default:
		return nil, errors.New("model endpoint must use https")
	}
}

func isLoopback(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

type noModel struct{}

func (noModel) Describe(context.Context, Request) (Response, error) {
	return Response{}, ErrNoModel
}

// transport is what both protocols share. The key and the URL are held as pointers to
// strings: fmt, which walks unexported fields by reflection, prints such a pointer as
// an address with every verb, so printing a client shows neither the key nor the
// endpoint.
type transport struct {
	http  *http.Client
	url   *string
	model string
	key   *string
}

// post sends body as JSON with the given headers and returns the response body of a
// 2xx answer. Its errors never contain the key, the endpoint, the request headers or
// raw response bytes: a failed status carries only the type and message of the
// provider's error envelope.
func (t *transport) post(ctx context.Context, header http.Header, body any) ([]byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("encode model request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *t.url, bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("build model request")
	}
	req.Header = header
	req.Header.Set("content-type", "application/json")

	resp, err := t.http.Do(req)
	if err != nil {
		return nil, newTransportError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := fmt.Sprintf("model endpoint returned status %d", resp.StatusCode)
		failed, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorReadBytes))
		if detail := t.errorDetail(failed); detail != "" {
			msg += ": " + detail
		}
		return nil, &StatusError{StatusCode: resp.StatusCode, message: msg}
	}
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, newTransportError(err)
	}
	return reply, nil
}

// StatusError is an answer of the model endpoint with a status other than 2xx. Its message
// carries only the status and the type and message of the provider's error envelope.
type StatusError struct {
	StatusCode int
	message    string
}

func (e *StatusError) Error() string { return e.message }

// IsUnavailable reports whether err means that every further call would fail the same way: the
// endpoint refused the key (401 or 403), or the round trip failed (unreachable, closed, timed out
// or canceled).
func IsUnavailable(err error) bool {
	if status, ok := errors.AsType[*StatusError](err); ok {
		return status.StatusCode == http.StatusUnauthorized || status.StatusCode == http.StatusForbidden
	}
	_, ok := errors.AsType[*transportError](err)
	return ok
}

// errorEnvelope is the error body both protocols use: {"error":{"type","message"}}.
type errorEnvelope struct {
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

// errorDetail returns "type: message" from a failed response body that parses as the
// provider's error envelope, each part on one line, cut to maxErrorFieldRunes and with
// any echo of the key removed. Any other body gives "".
func (t *transport) errorDetail(body []byte) string {
	var env errorEnvelope
	if err := json.Unmarshal(body, &env); err != nil || env.Error == nil {
		return ""
	}
	parts := make([]string, 0, 2)
	for _, field := range []string{env.Error.Type, env.Error.Message} {
		if f := sanitize(strings.ReplaceAll(field, *t.key, redacted), maxErrorFieldRunes); f != "" {
			parts = append(parts, f)
		}
	}
	return strings.Join(parts, ": ")
}

// transportError reports a failed round trip without its cause's text: net/http errors
// carry the request URL and net errors the host, and the endpoint must not reach logs.
// The cause stays reachable through errors.Is and errors.As.
type transportError struct {
	cause  error
	reason string
}

func newTransportError(err error) error {
	reason := "could not reach the model endpoint"
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		reason = "context canceled"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "deadline exceeded"
	case errors.As(err, &netErr) && netErr.Timeout():
		reason = "timed out"
	}
	return &transportError{cause: err, reason: reason}
}

func (e *transportError) Error() string { return "model request failed: " + e.reason }

func (e *transportError) Unwrap() error { return e.cause }

// reply is the JSON object the prompt asks the model for.
type reply struct {
	Title       string `json:"title"`
	Explanation string `json:"explanation"`
	Risk        string `json:"risk"`
	Regex       string `json:"regex"`
}

// errUnknownFields is the error of a reply with other keys than the four. The decoder's own
// error would quote the key's name, which is model output.
var errUnknownFields = errors.New("model reply has fields other than title, explanation, risk, regex")

// parseReply turns the model's text into a Response. The text must be exactly one JSON
// object with no keys beyond the four, optionally wrapped in one Markdown code fence.
//
// In case the model echoes the API key, the key is removed from every field before any field
// is cut, so that no cut can leave part of it behind: the title, explanation and risk get a
// placeholder, and a regex that holds the key is dropped, since it is no usable regex. No error
// quotes more than maxQuotedRunes characters of the reply.
func parseReply(text, key string) (Response, error) {
	text = unwrapFence(strings.TrimSpace(text))

	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	var r reply
	if err := dec.Decode(&r); err != nil {
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			return Response{}, errUnknownFields
		}
		return Response{}, fmt.Errorf("model reply is not the expected JSON object: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Response{}, errors.New("model reply has content after the JSON object")
	}
	if key != "" {
		r.Title = strings.ReplaceAll(r.Title, key, redacted)
		r.Explanation = strings.ReplaceAll(r.Explanation, key, redacted)
		r.Risk = strings.ReplaceAll(r.Risk, key, redacted)
		if strings.Contains(r.Regex, key) {
			r.Regex = ""
		}
	}

	risk, err := normalizeRisk(r.Risk)
	if err != nil {
		return Response{}, err
	}
	title := sanitize(r.Title, maxTitleRunes)
	if title == "" {
		return Response{}, errors.New("model reply has no title")
	}
	// White space is part of a regex, so the regex is kept as written; only a regex
	// that is nothing but white space counts as no regex.
	regex := r.Regex
	if strings.TrimSpace(regex) == "" {
		regex = ""
	}
	return Response{
		Title:       title,
		Explanation: sanitize(r.Explanation, maxExplanationRunes),
		Risk:        risk,
		Regex:       regex,
	}, nil
}

// unwrapFence returns the content of a Markdown code fence (``` or ```json) that wraps
// the whole of s, or s unchanged when s is not wrapped in exactly one such fence.
func unwrapFence(s string) string {
	const fence = "```"
	if !strings.HasPrefix(s, fence) || !strings.HasSuffix(s, fence) {
		return s
	}
	first, rest, ok := strings.Cut(s, "\n")
	if !ok {
		return s
	}
	if lang := strings.TrimSpace(strings.TrimPrefix(first, fence)); lang != "" && !strings.EqualFold(lang, "json") {
		return s
	}
	body := strings.TrimSuffix(rest, fence)
	if strings.Contains(body, fence) {
		return s
	}
	return strings.TrimSpace(body)
}

func normalizeRisk(risk string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "low":
		return RiskLow, nil
	case "medium":
		return RiskMedium, nil
	default:
		return "", fmt.Errorf("model reply has risk %q: want %q or %q", truncateRunes(risk, maxQuotedRunes), RiskLow, RiskMedium)
	}
}

// sanitize turns line breaks, tabs and other control characters into spaces, collapses
// runs of white space, trims, and cuts the result to at most limit runes.
func sanitize(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return truncateRunes(strings.Join(strings.Fields(s), " "), limit)
}

// truncateRunes cuts s to at most limit runes, never inside a character, and trims
// trailing white space left by the cut.
func truncateRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	n := 0
	for i := range s {
		if n == limit {
			return strings.TrimRightFunc(s[:i], unicode.IsSpace)
		}
		n++
	}
	return s
}
