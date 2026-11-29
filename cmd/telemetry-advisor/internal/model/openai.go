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

type openaiRequest struct {
	Model       string          `json:"model"`
	Temperature float64         `json:"temperature"`
	Messages    []openaiMessage `json:"messages"`
}

type openaiMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openaiResponse struct {
	Choices []struct {
		Message struct {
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
		Model:       c.model,
		Temperature: 0,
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
	if len(resp.Choices) == 0 || resp.Choices[0].Message.Content == nil {
		return Response{}, errors.New("model response has no text")
	}
	return parseReply(*resp.Choices[0].Message.Content)
}
