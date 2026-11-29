// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import "fmt"

// MaxConfigBytes is the largest processor config string a caller may send. Run
// takes a decoded config, so a caller that reads config text rejects a larger
// one before decoding it.
const MaxConfigBytes = 64 << 10

// MaxOutputBytes is the largest OTLP JSON document Run will return. A config
// that produces more than this ends as a runtime error with no output.
const MaxOutputBytes = 4 << 20

// MaxPassHeapBytes is how much the Go heap may grow while one pass runs before
// the pass is aborted. See cancel.go.
const MaxPassHeapBytes = 256 << 20

// MaxNestingDepth is the deepest nesting of "(", "[" or "{" allowed in any one
// string in the config. Parse time grows faster than the text does with all
// three (measured at v0.163.0: one condition nesting 500 parentheses parses in
// 0.69 s, and a 64 KiB nested map literal in 8.5 s), deep enough parenthesis
// nesting overflows the Go stack, which recover cannot catch, and parsing
// cannot be cancelled once it has started.
const MaxNestingDepth = 64

// MaxStatements is the largest number of statements and conditions a config may
// hold in total. Parsing is not cancellable, so the work it can ask for is
// bounded before any pass starts.
const MaxStatements = 200

// maxOutputBytes is the live output bound; tests shrink it.
var maxOutputBytes = MaxOutputBytes

// checkConfigGuards walks every string in cfg and reports the first limit it
// breaks, as a message for a config StageError, or "" when cfg is within the
// limits. It counts parentheses and list entries only: it does not parse OTTL.
func checkConfigGuards(cfg map[string]any) string {
	var statements int
	var msg string
	walkConfigStrings(cfg, func(s string, inList bool) bool {
		if inList {
			statements++
			if statements > MaxStatements {
				msg = fmt.Sprintf(
					"config holds more than %d statements/conditions; test a smaller config",
					MaxStatements)
				return false
			}
		}
		if depth := maxBracketDepth(s); depth > MaxNestingDepth {
			msg = fmt.Sprintf(
				"a statement or condition nests brackets %d deep, more than the %d allowed; simplify the expression",
				depth, MaxNestingDepth)
			return false
		}
		return true
	})
	return msg
}

// walkConfigStrings calls visit for every string value anywhere in val,
// reporting whether that string is an entry of a list (statements and
// conditions always are). It stops early when visit returns false.
func walkConfigStrings(val any, visit func(s string, inList bool) bool) bool {
	return walkStrings(val, false, visit)
}

func walkStrings(val any, inList bool, visit func(s string, inList bool) bool) bool {
	switch v := val.(type) {
	case string:
		return visit(v, inList)
	case []any:
		for _, item := range v {
			if !walkStrings(item, true, visit) {
				return false
			}
		}
	case []string:
		for _, item := range v {
			if !visit(item, true) {
				return false
			}
		}
	case map[string]any:
		for _, item := range v {
			if !walkStrings(item, false, visit) {
				return false
			}
		}
	}
	return true
}

// maxBracketDepth returns the deepest nesting of "(", "[" and "{" in s,
// counted together and ignoring any inside OTTL double-quoted string literals.
// Realistic statements nest a handful deep: function calls and their argument
// lists, an index key, a map or list literal.
func maxBracketDepth(s string) int {
	var depth, deepest int
	var inString, escaped bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case c == '"':
			inString = !inString
		case inString:
			// Brackets inside a string literal are data, not grouping.
		case c == '(' || c == '[' || c == '{':
			depth++
			deepest = max(deepest, depth)
		case c == ')' || c == ']' || c == '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return deepest
}
