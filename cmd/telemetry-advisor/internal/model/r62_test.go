// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/open-telemetry/opentelemetry-operator/apis/v1alpha1"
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

// longKey is a made-up key as long as a real Anthropic key (108 characters) and longer, with no
// repeated 16-character fragment, so that a fragment found in an output can only come from it.
func longKey() string {
	var b strings.Builder
	b.WriteString("sk-test-")
	for i := 0; b.Len() < 120; i++ {
		fmt.Fprintf(&b, "%03dq", i)
	}
	return b.String()
}

// assertNoKeyFragment fails when s holds 16 or more consecutive characters of key.
func assertNoKeyFragment(t *testing.T, s, key string) {
	t.Helper()
	for i := 0; i+16 <= len(key); i++ {
		if strings.Contains(s, key[i:i+16]) {
			assert.Failf(t, "a fragment of the key leaked", "%q holds %q", s, key[i:i+16])
			return
		}
	}
}

func longKeyClient(t *testing.T, protocol, endpoint, key string) Client {
	t.Helper()
	c, err := New(&v1alpha1.AdvisorModel{Protocol: protocol, Endpoint: endpoint, Name: "test-model", CredentialsSecret: "model-key"}, key)
	require.NoError(t, err)
	return c
}

func describeWithKey(t *testing.T, protocol, key, reply string) (Response, error) {
	t.Helper()
	srv := stub(t, http.StatusOK, envelope(t, protocol, reply), nil)
	return longKeyClient(t, protocol, srv.URL, key).Describe(context.Background(), sampleRequest())
}

func TestDescribe_ScrubsAKeyThatStraddlesTheCuts(t *testing.T) {
	key := longKey()
	require.GreaterOrEqual(t, len(key), 108)
	for _, protocol := range []string{ProtocolAnthropic, ProtocolOpenAI} {
		t.Run(protocol, func(t *testing.T) {
			// The key starts before the 60-rune title cut and the 300-rune explanation cut and
			// ends after them.
			reply, err := json.Marshal(map[string]string{
				"title":       strings.Repeat("T", 30) + key + " tail",
				"explanation": strings.Repeat("E", 250) + key + " tail",
				"risk":        "Low",
				"regex":       "^GET " + key,
			})
			require.NoError(t, err)

			resp, err := describeWithKey(t, protocol, key, string(reply))

			require.NoError(t, err)
			assert.Equal(t, strings.Repeat("T", 30)+"[redacted] tail", resp.Title)
			assert.Equal(t, strings.Repeat("E", 250)+"[redacted] tail", resp.Explanation)
			assert.Empty(t, resp.Regex)
			for _, field := range []string{resp.Title, resp.Explanation, resp.Risk, resp.Regex} {
				assertNoKeyFragment(t, field, key)
			}
		})
	}
}

func TestDescribe_KeyAsRiskStaysOutOfTheError(t *testing.T) {
	key := longKey()
	for name, risk := range map[string]string{"whole key": key, "key prefix": key[:50], "key inside": "very " + key + " risky"} {
		t.Run(name, func(t *testing.T) {
			reply, err := json.Marshal(map[string]string{"title": "a", "explanation": "b", "risk": risk, "regex": ""})
			require.NoError(t, err)

			_, err = describeWithKey(t, ProtocolAnthropic, key, string(reply))

			require.Error(t, err)
			assert.Contains(t, err.Error(), "model reply has risk")
			assertNoKeyFragment(t, err.Error(), key)
		})
	}
}

func TestDescribe_BadRiskQuotesAShortPrefix(t *testing.T) {
	_, err := describeReply(t, ProtocolAnthropic, `{"title":"a","explanation":"b","risk":"`+strings.Repeat("x", 100)+`","regex":""}`)

	require.Error(t, err)
	assert.Contains(t, err.Error(), strings.Repeat("x", 15))
	assert.NotContains(t, err.Error(), strings.Repeat("x", 16))
}

func TestDescribe_KeyAsUnknownFieldStaysOutOfTheError(t *testing.T) {
	key := longKey()
	reply := `{"title":"a","explanation":"b","risk":"Low","regex":"",` + strconv.Quote(key) + `:"x"}`

	_, err := describeWithKey(t, ProtocolOpenAI, key, reply)

	require.Error(t, err)
	assert.Equal(t, "model reply has fields other than title, explanation, risk, regex", err.Error())
	assertNoKeyFragment(t, err.Error(), key)
}
