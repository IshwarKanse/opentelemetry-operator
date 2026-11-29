// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	anthropicVersion   = "2023-06-01"
	anthropicMaxTokens = 512
)

// anthropicClient speaks the Anthropic Messages API.
type anthropicClient struct {
	transport
}

type anthropicRequest struct {
	Model       string             `json:"model"`
	MaxTokens   int                `json:"max_tokens"`
	Temperature float64            `json:"temperature"`
	System      string             `json:"system"`
	Messages    []anthropicMessage `json:"messages"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

// anthropicURL returns the messages URL for endpoint: <endpoint>/messages when the
// endpoint path already ends with /v1, otherwise <endpoint>/v1/messages.
func anthropicURL(endpoint *url.URL) string {
	u := *endpoint
	p := strings.TrimSuffix(u.Path, "/")
	if !strings.HasSuffix(p, "/v1") {
		p += "/v1"
	}
	u.Path = p + "/messages"
	u.RawPath = ""
	return u.String()
}

// Describe asks the model to describe r.
func (c *anthropicClient) Describe(ctx context.Context, r Request) (Response, error) {
	user, err := userMessage(r)
	if err != nil {
		return Response{}, err
	}
	header := http.Header{}
	header.Set("x-api-key", *c.key)
	header.Set("anthropic-version", anthropicVersion)

	body, err := c.post(ctx, header, anthropicRequest{
		Model:       c.model,
		MaxTokens:   anthropicMaxTokens,
		Temperature: 0,
		System:      systemPrompt,
		Messages:    []anthropicMessage{{Role: "user", Content: user}},
	})
	if err != nil {
		return Response{}, err
	}

	var resp anthropicResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return Response{}, fmt.Errorf("decode model response: %w", err)
	}
	var text strings.Builder
	for _, block := range resp.Content {
		if block.Type == "text" {
			text.WriteString(block.Text)
		}
	}
	if text.Len() == 0 {
		return Response{}, errors.New("model response has no text")
	}
	return parseReply(text.String())
}
