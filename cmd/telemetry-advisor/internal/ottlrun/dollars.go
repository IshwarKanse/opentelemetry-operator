// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ottlrun

import (
	"strings"
)

// expansionNotSupported is the config error for a value the collector's
// resolver would expand from the environment or another provider.
const expansionNotSupported = "environment/provider expansion such as ${env:NAME} is not supported by this tool; " +
	"replace it with a literal value for the test"

// resolveConfigStrings returns a deep copy of cfg with every string value
// unescaped the way the collector's confmap resolver unescapes it ("$$" becomes
// "$"), so a config written for a real collector behaves the same here. It
// returns a message for a config StageError when a value holds an unescaped
// provider reference, which this tool cannot resolve.
//
// This mirrors confmap@v1.72.0 (unchanged since v1.69.0): Resolver.Resolve
// expands "${...}" references (expand.go findURI treats an odd number of "$"
// before "{" as an escape) and then applies escapeDollarSigns (resolver.go) to
// the result. Keys are left alone, as they are there.
func resolveConfigStrings(cfg map[string]any) (resolved map[string]any, msg string) {
	resolved, _ = resolveValue(cfg, &msg).(map[string]any)
	if msg != "" {
		return nil, msg
	}
	return resolved, ""
}

func resolveValue(val any, msg *string) any {
	switch v := val.(type) {
	case string:
		out, err := unescapeDollars(v)
		if err != "" && *msg == "" {
			*msg = err
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = resolveValue(item, msg)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = resolveValue(item, msg)
		}
		return out
	default:
		return val
	}
}

// unescapeDollars replaces "$$" with "$" left to right, so an escaped "$${"
// becomes a literal "${". An unescaped "${" that has a closing brace after it
// is a provider reference the collector would expand, and is reported instead.
func unescapeDollars(s string) (unescaped, errMsg string) {
	if !strings.Contains(s, "$") {
		return s, ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		switch {
		case i+1 < len(s) && s[i+1] == '$':
			b.WriteByte('$')
			i++
		case i+1 < len(s) && s[i+1] == '{' && strings.Contains(s[i+2:], "}"):
			return "", expansionNotSupported
		default:
			b.WriteByte('$')
		}
	}
	return b.String(), ""
}
