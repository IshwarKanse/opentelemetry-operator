// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDescribe_ScrubsTheKeyFromAReply(t *testing.T) {
	for _, protocol := range []string{ProtocolAnthropic, ProtocolOpenAI} {
		t.Run(protocol, func(t *testing.T) {
			reply, err := json.Marshal(map[string]string{
				"title":       "Probe " + testKey,
				"explanation": "The key " + testKey + " was echoed.",
				"risk":        "Low",
				"regex":       "^GET " + testKey,
			})
			require.NoError(t, err)

			resp, err := describeReply(t, protocol, string(reply))

			require.NoError(t, err)
			assert.Equal(t, "Probe [redacted]", resp.Title)
			assert.Equal(t, "The key [redacted] was echoed.", resp.Explanation)
			assert.Empty(t, resp.Regex, "a regex that holds the key is no usable regex")
		})
	}
}

func TestDescribe_KeepsAReplyWithoutTheKey(t *testing.T) {
	resp, err := describeReply(t, ProtocolAnthropic, validReply)

	require.NoError(t, err)
	assert.Equal(t, "^GET /healthz ", resp.Regex)
}

func TestIsUnavailable(t *testing.T) {
	for _, tt := range []struct {
		status int
		want   bool
	}{
		{http.StatusUnauthorized, true},
		{http.StatusForbidden, true},
		{http.StatusTooManyRequests, false},
		{http.StatusInternalServerError, false},
		{529, false},
		{http.StatusBadRequest, false},
	} {
		srv := stub(t, tt.status, `{"type":"error","error":{"type":"x","message":"y"}}`, nil)
		_, err := newClient(t, ProtocolAnthropic, srv.URL).Describe(context.Background(), sampleRequest())
		require.Error(t, err)
		assert.Equal(t, tt.want, IsUnavailable(err), "status %d", tt.status)
		var status *StatusError
		require.ErrorAs(t, err, &status)
		assert.Equal(t, tt.status, status.StatusCode)
	}

	// A connection closed without an answer.
	hangUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if assert.NoError(t, err) {
			_ = conn.Close()
		}
	}))
	defer hangUp.Close()
	_, err := newClient(t, ProtocolAnthropic, hangUp.URL).Describe(context.Background(), sampleRequest())
	require.Error(t, err)
	assert.True(t, IsUnavailable(err), err.Error())

	// A deadline.
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// The server notices that the client hung up only once it has read the body.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = newClient(t, ProtocolAnthropic, slow.URL).Describe(ctx, sampleRequest())
	require.Error(t, err)
	assert.True(t, IsUnavailable(err), err.Error())

	// A reply that does not parse, and no error at all.
	_, err = describeReply(t, ProtocolAnthropic, "not json")
	require.Error(t, err)
	assert.False(t, IsUnavailable(err))
	assert.False(t, IsUnavailable(nil))
	assert.False(t, IsUnavailable(errors.New(strings.Repeat("x", 3))))
}
