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
		assert.NotEqual(t, notVariable, variableClass(token), "%q", token)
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
		assert.Equal(t, notVariable, variableClass(token), "%q", token)
	}
}

func TestSplitTokens(t *testing.T) {
	// As Drain splits: trimmed, on single spaces.
	assert.Equal(t, []string{"2026-11-29T10:00:00Z", "GET", "", "/healthz", "\t", "200"}, splitTokens("  2026-11-29T10:00:00Z GET  /healthz \t 200 \n"))
}

func TestClassify(t *testing.T) {
	for _, tt := range []struct {
		token string
		slot  slot
		class valueClass
	}{
		{token: "", slot: slot{kind: maskedSlot}},
		{token: "2026-11-29T10:00:00Z", slot: slot{kind: maskedSlot}, class: timeClass},
		{token: "10:00:00.123", slot: slot{kind: maskedSlot}, class: timeClass},
		{token: "3f9a2c1b-7d4e-4f6a-9b8c-0d1e2f3a4b5c", slot: slot{kind: maskedSlot}, class: uuidClass},
		{token: "10.0.0.1:8080", slot: slot{kind: maskedSlot}, class: addressClass},
		{token: "fe80::1", slot: slot{kind: maskedSlot}, class: addressClass},
		{token: "0x80004005", slot: slot{kind: maskedSlot}, class: hexClass},
		{token: "00000", slot: slot{kind: maskedSlot}, class: numberClass},
		{token: "500s", slot: slot{kind: maskedSlot}, class: numberClass},
		{token: "200", slot: slot{kind: fixedSlot, value: "200"}},
		{token: "status=200", slot: slot{kind: fixedSlot, value: "status=200"}},
		{token: "code:14", slot: slot{kind: fixedSlot, value: "code:14"}},
		{token: "took=1234us", slot: slot{kind: keyMaskedSlot, value: "took="}, class: numberClass},
		{token: "ts=2026-11-29T10:00:00Z", slot: slot{kind: keyMaskedSlot, value: "ts="}, class: timeClass},
		{token: "host:8080", slot: slot{kind: keyMaskedSlot, value: "host:"}, class: numberClass},
		{token: "trace_id=4bf92f3577b34da6a3ce929d0e0e4736", slot: slot{kind: keyMaskedSlot, value: "trace_id="}, class: hexClass},
		// Behind leading punctuation, which stays in the key part (R79).
		{token: "(status=200)", slot: slot{kind: fixedSlot, value: "(status=200)"}},
		{token: "[code=1]", slot: slot{kind: fixedSlot, value: "[code=1]"}},
		{token: `"status=500"`, slot: slot{kind: fixedSlot, value: `"status=500"`}},
		{token: `"status":200,`, slot: slot{kind: fixedSlot, value: `"status":200,`}},
		{token: "{status=200,", slot: slot{kind: fixedSlot, value: "{status=200,"}},
		{token: `"ts=2026-11-29T10:00:00Z",`, slot: slot{kind: keyMaskedSlot, value: `"ts=`}, class: timeClass},
		{token: `"took":1234,`, slot: slot{kind: keyMaskedSlot, value: `"took":`}, class: numberClass},
		{token: `{"method":"GET",`, slot: slot{kind: drainSlot}},
		{token: "(http://example.com)", slot: slot{kind: drainSlot}},
		// Any leading ASCII punctuation but "_", "-" and "." (R82), and trailing punctuation on the
		// value.
		{token: "|status=200|", slot: slot{kind: fixedSlot, value: "|status=200|"}},
		{token: `,"status":500`, slot: slot{kind: fixedSlot, value: `,"status":500`}},
		{token: "([status=200])", slot: slot{kind: fixedSlot, value: "([status=200])"}},
		{token: "#took=1234us;", slot: slot{kind: keyMaskedSlot, value: "#took="}, class: numberClass},
		{token: "-status=200", slot: slot{kind: drainSlot}},
		{token: "_status=200", slot: slot{kind: fixedSlot, value: "_status=200"}},
		{token: "key=)", slot: slot{kind: drainSlot}},
		{token: "method=GET", slot: slot{kind: drainSlot}},
		{token: "user=bob", slot: slot{kind: drainSlot}},
		{token: "http://example.com/x", slot: slot{kind: drainSlot}},
		{token: "\t", slot: slot{kind: drainSlot}},
		{token: "GET", slot: slot{kind: drainSlot}},
	} {
		got, class := classify(tt.token)
		assert.Equal(t, tt.slot, got, "%q", tt.token)
		assert.Equal(t, tt.class, class, "%q", tt.token)
	}
}

func TestVariableClass_TimeLikeNumbers(t *testing.T) {
	// Compact dates and epoch times are time-like, never restored, so that a template does not
	// change from day to day (R79).
	for _, token := range []string{"20261129", "19700101", "21001231", "1764412800", "0946684800", "1764412800123", "4133980799999"} {
		assert.Equal(t, timeClass, variableClass(token), "%q", token)
	}
	for _, token := range []string{"12345678", "19691231", "21010101", "20261332", "0946684799", "4133980800", "9999999999", "0946684799999", "123456789"} {
		assert.Equal(t, numberClass, variableClass(token), "%q", token)
	}
}

func TestValueClassRestorable(t *testing.T) {
	for class, want := range map[valueClass]bool{
		notVariable: false, timeClass: false, uuidClass: false, addressClass: false,
		hexClass: true, numberClass: true,
	} {
		assert.Equal(t, want, class.restorable(), "class %d", class)
	}
}

func TestIsSmallInteger(t *testing.T) {
	for _, token := range []string{"0", "7", "200", "500,", "(404)", "-5", "+12", "999"} {
		assert.True(t, isSmallInteger(token), "%q", token)
	}
	for _, token := range []string{"1000", "0.5", "12ms", "abc", "", "-", "2xx", "1e3"} {
		assert.False(t, isSmallInteger(token), "%q", token)
	}
}
