// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"net/netip"
	"regexp"
	"strings"
)

// variableToken matches a token, without its surrounding punctuation, that varies from record to
// record of one log line: an ISO-8601 or RFC 3339 timestamp or date, a common log format date, a
// clock time, a UUID, a hex string of 8 characters or more, or a number of 4 digits or more, with
// a decimal point, or with a unit. Integers of 1 to 3 digits are not variable: they are often
// status or exit codes, which a policy must not merge (R70). Addresses are checked with
// net/netip.
var variableToken = regexp.MustCompile(`^(?:` +
	// ISO-8601 and RFC 3339 dates and timestamps.
	`\d{4}-\d{2}-\d{2}(?:[T_]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?)?(?:Z|[+-]\d{2}(?::?\d{2})?)?` +
	`|\d{4}/\d{2}/\d{2}` +
	// Common log format dates, such as 29/Nov/2026:10:00:00.
	`|\d{1,2}/[A-Za-z]{3}/\d{4}(?::\d{2}:\d{2}:\d{2})?` +
	// Clock times.
	`|\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d+)?(?:Z|[+-]\d{2}(?::?\d{2})?)?` +
	// UUIDs.
	`|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}` +
	// Hex strings of 8 characters or more.
	`|(?:0[xX])?[0-9a-fA-F]{8,}` +
	// Numbers with a unit, with a decimal point, or of 4 digits or more.
	`|[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?(?i:ns|us|µs|ms|s|m|h|%|b|kb|kib|mb|mib|gb|gib)` +
	`|[-+]?\d+\.\d+(?:[eE][-+]?\d+)?` +
	`|[-+]?\d{4,}` +
	`)$`)

const (
	// leadingPunctuation and trailingPunctuation surround a value in a token, such as the quotes
	// and comma of a JSON value or the brackets of an address with a port.
	leadingPunctuation  = "\"'`([{<"
	trailingPunctuation = "\"'`)]}>,;:.!?"
)

// maskTokens splits a body as Drain does (trimmed, on single spaces) and reports which tokens are
// masked: those that vary from record to record (isVariable) and the empty or blank ones. A
// masked token becomes a wildcard of the template whole, so the template's regex still matches
// the record: ".*?" matches any token, the empty one too.
//
// The log analysis also keeps small integers (isSmallInteger) out of Drain's reach: it clusters
// lines apart by their values, so that Drain never makes a wildcard of them.
func maskTokens(body string) (tokens []string, masked []bool) {
	tokens = strings.Split(strings.TrimSpace(body), " ")
	masked = make([]bool, len(tokens))
	for i, token := range tokens {
		masked[i] = strings.TrimSpace(token) == "" || isVariable(token)
	}
	return tokens, masked
}

// isVariable reports whether a token, without its surrounding punctuation, is a timestamp, date,
// clock time, UUID, IPv4 or IPv6 address with an optional port, hex string of 8 characters or
// more, or number with an optional unit.
func isVariable(token string) bool {
	if _, err := netip.ParseAddrPort(strings.TrimRight(token, trailingPunctuation)); err == nil {
		return true
	}
	core := strings.TrimRight(strings.TrimLeft(token, leadingPunctuation), trailingPunctuation)
	if !strings.ContainsAny(core, "0123456789") {
		// Every variable form has a digit, except hex of letters alone and addresses such as
		// "::", which are too rare in log text to be worth the cost.
		return false
	}
	if _, err := netip.ParseAddr(core); err == nil {
		return true
	}
	if _, err := netip.ParseAddrPort(core); err == nil {
		return true
	}
	return variableToken.MatchString(core)
}

// smallInteger matches an integer of 1 to 3 digits, such as an HTTP status or an exit code.
var smallInteger = regexp.MustCompile(`^[-+]?\d{1,3}$`)

// isSmallInteger reports whether a token, without its surrounding punctuation, is an integer of 1
// to 3 digits.
func isSmallInteger(token string) bool {
	return smallInteger.MatchString(strings.TrimRight(strings.TrimLeft(token, leadingPunctuation), trailingPunctuation))
}
