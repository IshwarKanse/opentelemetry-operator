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

// openaiClient speaks the OpenAI Chat Completions API.
type openaiClient struct {
	transport
}

// openaiRequest sends no temperature: models behind an OpenAI-compatible gateway may
// reject any value other than their default.
type openaiRequest struct {
	Model     string          `json:"model"`
	MaxTokens int             `json:"max_tokens"`
	Messages  []openaiMessage `json:"messages"`
}

type openaiMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openaiResponse struct {
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content *string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// openaiURL returns <endpoint>/chat/completions.
func openaiURL(endpoint *url.URL) string {
	u := *endpoint
	u.Path = strings.TrimSuffix(u.Path, "/") + "/chat/completions"
	u.RawPath = ""
	return u.String()
}

// Describe asks the model to describe r.
func (c *openaiClient) Describe(ctx context.Context, r Request) (Response, error) {
	user, err := userMessage(r)
	if err != nil {
		return Response{}, err
	}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+*c.key)

	body, err := c.post(ctx, header, openaiRequest{
		Model:     c.model,
		MaxTokens: maxReplyTokens,
		Messages: []openaiMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: user},
		},
	})
	if err != nil {
		return Response{}, err
	}

	var resp openaiResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return Response{}, fmt.Errorf("decode model response: %w", err)
	}
	if len(resp.Choices) == 0 {
		return Response{}, errors.New("model response has no choices")
	}
	choice := resp.Choices[0]
	// A reply cut at max_tokens is incomplete, and a filtered one has no usable answer.
	if choice.FinishReason == "length" || choice.FinishReason == "content_filter" {
		return Response{}, fmt.Errorf("model stopped with finish_reason %q", choice.FinishReason)
	}
	if choice.Message.Content == nil {
		return Response{}, errors.New("model response has no text")
	}
	return c.scrubbed(parseReply(*choice.Message.Content))
}
