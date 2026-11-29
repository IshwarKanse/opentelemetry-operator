// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsVariable(t *testing.T) {
	variable := []string{
		// Timestamps and dates.
		"2026-11-29T10:00:00Z", "2026-11-29T10:00:00.123456+05:30", "2026-11-29T10:00:00-0700",
		"2026-11-29", "2026/11/29", "29/Nov/2026:10:00:00",
		// Clock times.
		"10:00:00", "10:00:00.123", "9:05", "10:00:00,123Z",
		// UUIDs.
		"3f9a2c1b-7d4e-4f6a-9b8c-0d1e2f3a4b5c", "3F9A2C1B-7D4E-4F6A-9B8C-0D1E2F3A4B5C",
		// Addresses, with or without a port.
		"10.0.0.1", "10.0.0.1:8080", "fe80::1", "2001:db8::1", "[::1]:443",
		// Hex of 8 characters or more.
		"3f9a2c1b", "0xdeadbeef", "a1b2c3d4e5f6a7b8",
		// Numbers of 4 digits or more, with a decimal point, or with a unit.
		"1234", "123456", "-1234", "0.003s", "12ms", "1.5e3", "0.5", "42%", "10GB", "512MiB", "3µs", "2h", "7m", "64B", "5s",
		// Inside quotes, brackets and trailing punctuation.
		`"2026-11-29T10:00:00Z",`, "(10.0.0.1)", "[12ms]", `"3f9a2c1b"}`, "1234,", "10:00:00.",
	}
	for _, token := range variable {
		assert.True(t, isVariable(token), "%q", token)
	}
	literal := []string{
		"GET", "/healthz", "kube-probe/1.31", "v1.2.3", "1.2.3", "user-12", "id=12", "db-7",
		"nginx-7d9f8c6b5-x2x4z", "deadbee", "-", "{}", "error:", "I1129", "Mozilla/5.0",
		"/api/v1/orders/12345", `{"ts":"2026-11-29T10:00:00Z"}`, "12ab", "::",
		// Integers of 1 to 3 digits stay literal: they are often status or exit codes (R70).
		"200", "500", "404,", "7", "-5", "999",
		// Units outside the list.
		"512Mi", "7d", "3x",
	}
	for _, token := range literal {
		assert.False(t, isVariable(token), "%q", token)
	}
}

func TestMaskTokens(t *testing.T) {
	tokens, masked := maskTokens("  2026-11-29T10:00:00Z GET /healthz 200  0.003s kube-probe/1.31 ")

	// Split as Drain splits: trimmed, on single spaces; an empty token is masked, as .*? matches
	// it.
	assert.Equal(t, []string{"2026-11-29T10:00:00Z", "GET", "/healthz", "200", "", "0.003s", "kube-probe/1.31"}, tokens)
	assert.Equal(t, []bool{true, false, false, false, true, true, false}, masked)
}

func TestIsSmallInteger(t *testing.T) {
	for _, token := range []string{"0", "7", "200", "500,", "(404)", "-5", "+12", "999"} {
		assert.True(t, isSmallInteger(token), "%q", token)
	}
	for _, token := range []string{"1000", "0.5", "12ms", "abc", "", "-", "2xx", "1e3"} {
		assert.False(t, isSmallInteger(token), "%q", token)
	}
}
