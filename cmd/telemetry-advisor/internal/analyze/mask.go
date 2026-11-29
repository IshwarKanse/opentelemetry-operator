// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package analyze

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// valueClass is the kind of a value that varies from record to record of one log line.
type valueClass int

const (
	notVariable valueClass = iota
	// timeClass is an ISO-8601 or RFC 3339 timestamp or date, a common log format date or a
	// clock time.
	timeClass
	uuidClass
	// addressClass is an IPv4 or IPv6 address, with an optional port.
	addressClass
	// hexClass is a hex string of 8 characters or more.
	hexClass
	// numberClass is a number of 4 digits or more, with a decimal point, or with a unit.
	numberClass
)

// restorable reports whether a value of the class is put back in a template when it is the same
// in every record of a cluster: a code, such as "sqlstate 00000" or "hr 0x80004005", must not
// become a wildcard that would select the other codes (R74). Times, UUIDs and addresses always
// stay wildcards, so that a template does not change when they do.
func (c valueClass) restorable() bool {
	return c == hexClass || c == numberClass
}

var (
	// timeToken matches ISO-8601 and RFC 3339 dates and timestamps, common log format dates such
	// as 29/Nov/2026:10:00:00, and clock times.
	timeToken = regexp.MustCompile(`^(?:` +
		`\d{4}-\d{2}-\d{2}(?:[T_]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?)?(?:Z|[+-]\d{2}(?::?\d{2})?)?` +
		`|\d{4}/\d{2}/\d{2}` +
		`|\d{1,2}/[A-Za-z]{3}/\d{4}(?::\d{2}:\d{2}:\d{2})?` +
		`|\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d+)?(?:Z|[+-]\d{2}(?::?\d{2})?)?` +
		`)$`)
	uuidToken = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexToken  = regexp.MustCompile(`^(?:0[xX])?[0-9a-fA-F]{8,}$`)
	// numberToken matches a number with a unit, with a decimal point, or of 4 digits or more.
	// Integers of 1 to 3 digits are not variable: they are often status or exit codes, which a
	// policy must not merge (R70).
	numberToken = regexp.MustCompile(`^(?:` +
		`[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?(?i:ns|us|µs|ms|s|m|h|%|b|kb|kib|mb|mib|gb|gib)` +
		`|[-+]?\d+\.\d+(?:[eE][-+]?\d+)?` +
		`|[-+]?\d{4,}` +
		`)$`)
	// smallInteger matches an integer of 1 to 3 digits, such as an HTTP status or an exit code.
	smallInteger = regexp.MustCompile(`^[-+]?\d{1,3}$`)
	// keyValueToken matches a token, without its leading punctuation, of the form key=value or
	// key:value, such as a logfmt field, or "key":value, as in JSON.
	keyValueToken = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.\-/]*["']?[=:])(.+)$`)
)

// Epoch times of the years 2000 to 2100, in seconds and milliseconds.
var (
	firstEpochSeconds = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	endEpochSeconds   = time.Date(2101, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
)

const (
	// leadingPunctuation and trailingPunctuation surround a value in a token, such as the quotes
	// and comma of a JSON value or the brackets of an address with a port.
	leadingPunctuation  = "\"'`([{<"
	trailingPunctuation = "\"'`)]}>,;:.!?"
	// keyPunctuation is what can come before the key of a key=value token: any ASCII
	// punctuation but "_", "-" and ".", which can begin a key or a flag (R82).
	keyPunctuation = "!\"#$%&'()*+,/:;<=>?@[\\]^`{|}~"
	// valuePunctuation is what can come after the value of a key=value token: the same, less
	// "%", a unit, and with ".", which can end a sentence.
	valuePunctuation = "!\"#$&'()*+,/:;<=>?@[\\]^`{|}~."
)

// splitTokens splits a body as Drain does: trimmed, on single spaces.
func splitTokens(body string) []string {
	return strings.Split(strings.TrimSpace(body), " ")
}

// classify returns the slot of a token in a layout and, for a masked one, the class of its value.
//
//   - An empty token (two spaces in a row) and a token that varies from record to record
//     (variableClass) are masked: wildcards of the template whole, which \S* matches.
//   - A small integer (isSmallInteger) is fixed: the layout holds its value, so that lines with
//     different values are clustered apart and it is never made a wildcard (R70).
//   - A key=value or key:value token, also behind leading punctuation such as "(status=200)" or
//     "|status=200|", is classified by its value without its trailing punctuation (R75, R79,
//     R82): it is fixed when the value is a small integer, and masked after its key, punctuation
//     included, when the value varies.
//   - Any other token is Drain's to cluster.
func classify(token string) (slot, valueClass) {
	if token == "" {
		return slot{kind: maskedSlot}, notVariable
	}
	if class := variableClass(token); class != notVariable {
		return slot{kind: maskedSlot}, class
	}
	if isSmallInteger(token) {
		return slot{kind: fixedSlot, value: token}, notVariable
	}
	rest := strings.TrimLeft(token, keyPunctuation)
	if m := keyValueToken.FindStringSubmatch(rest); m != nil {
		key, value := token[:len(token)-len(rest)]+m[1], strings.TrimRight(m[2], valuePunctuation)
		switch {
		case value == "":
			return slot{kind: drainSlot}, notVariable
		case isSmallInteger(value):
			return slot{kind: fixedSlot, value: token}, notVariable
		}
		if class := variableClass(value); class != notVariable {
			return slot{kind: keyMaskedSlot, value: key}, class
		}
	}
	return slot{kind: drainSlot}, notVariable
}

// variableClass returns the class of a token, without its surrounding punctuation, that varies
// from record to record, or notVariable.
func variableClass(token string) valueClass {
	if _, err := netip.ParseAddrPort(strings.TrimRight(token, trailingPunctuation)); err == nil {
		return addressClass
	}
	core := strings.TrimRight(strings.TrimLeft(token, leadingPunctuation), trailingPunctuation)
	if !strings.ContainsAny(core, "0123456789") {
		// Every variable form has a digit, except hex of letters alone and addresses such as
		// "::", which are too rare in log text to be worth the cost.
		return notVariable
	}
	if _, err := netip.ParseAddr(core); err == nil {
		return addressClass
	}
	if _, err := netip.ParseAddrPort(core); err == nil {
		return addressClass
	}
	switch {
	case timeToken.MatchString(core), isTimeLikeNumber(core):
		return timeClass
	case uuidToken.MatchString(core):
		return uuidClass
	case numberToken.MatchString(core):
		return numberClass
	case hexToken.MatchString(core):
		return hexClass
	default:
		return notVariable
	}
}

// isTimeLikeNumber reports whether a string of digits is a compact date (yyyyMMdd) of the years
// 1970 to 2100, or an epoch time in seconds (10 digits) or milliseconds (13 digits) of the years
// 2000 to 2100. Such a value is a time, not a code: it is never restored in a template (R79).
func isTimeLikeNumber(core string) bool {
	if strings.Trim(core, "0123456789") != "" {
		return false
	}
	switch len(core) {
	case 8:
		date, err := time.Parse("20060102", core)
		return err == nil && date.Year() >= 1970 && date.Year() <= 2100
	case 10, 13:
		n, err := strconv.ParseInt(core, 10, 64)
		if err != nil {
			return false
		}
		if len(core) == 13 {
			n /= 1000
		}
		return n >= firstEpochSeconds && n < endEpochSeconds
	default:
		return false
	}
}

// isSmallInteger reports whether a token, without its surrounding punctuation, is an integer of 1
// to 3 digits.
func isSmallInteger(token string) bool {
	return smallInteger.MatchString(strings.TrimRight(strings.TrimLeft(token, leadingPunctuation), trailingPunctuation))
}
