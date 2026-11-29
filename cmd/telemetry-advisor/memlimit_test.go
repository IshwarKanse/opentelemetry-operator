// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

// cgroupFiles returns the cgroup v2 and v1 limit files of a fixture directory.
func cgroupFiles(dir string) []string {
	dir = filepath.Join("testdata", "cgroup", dir)
	return []string{filepath.Join(dir, "memory.max"), filepath.Join(dir, "memory.limit_in_bytes")}
}

func TestCgroupMemoryLimit(t *testing.T) {
	for _, tt := range []struct {
		dir   string
		limit int64
		found bool
	}{
		{dir: "v2-limited", limit: 512 << 20, found: true},
		// "max" is no limit; there is no v1 file to fall back to.
		{dir: "v2-unlimited"},
		// No v2 file: the v1 one.
		{dir: "v1-limited", limit: 512 << 20, found: true},
		// v1 writes no limit as a number near the largest int64.
		{dir: "v1-unlimited"},
		{dir: "garbage"},
		{dir: "absent"},
	} {
		t.Run(tt.dir, func(t *testing.T) {
			limit, found := cgroupMemoryLimit(cgroupFiles(tt.dir))
			assert.Equal(t, tt.found, found)
			assert.Equal(t, tt.limit, limit)
		})
	}
}

func TestParseCgroupLimit(t *testing.T) {
	for _, tt := range []struct {
		content string
		limit   int64
	}{{content: "536870912\n", limit: 512 << 20}, {content: "\t1024 ", limit: 1024}} {
		limit, ok := parseCgroupLimit(tt.content)
		assert.True(t, ok, tt.content)
		assert.Equal(t, tt.limit, limit)
	}
	for _, content := range []string{"max\n", "", "0", "-1", "12x", "9223372036854771712"} {
		_, ok := parseCgroupLimit(content)
		assert.False(t, ok, "%q", content)
	}
}

func TestApplyMemoryLimit(t *testing.T) {
	type call struct{ limit int64 }
	run := func(env map[string]string, dir string) ([]call, []map[string]any) {
		var out bytes.Buffer
		var calls []call
		applyMemoryLimit(zap.New(zap.WriteTo(&out)), func(key string) string { return env[key] }, cgroupFiles(dir), func(limit int64) int64 {
			calls = append(calls, call{limit})
			return 0
		})
		var lines []map[string]any
		for text := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
			if text == "" {
				continue
			}
			var line map[string]any
			require.NoError(t, json.Unmarshal([]byte(text), &line))
			lines = append(lines, line)
		}
		return calls, lines
	}

	// 80% of the cgroup's limit, logged once.
	calls, lines := run(nil, "v2-limited")
	// limit / 100 * percent, which cannot overflow.
	assert.Equal(t, []call{{limit: 512 << 20 / 100 * 80}}, calls)
	require.Len(t, lines, 1)
	assert.Equal(t, "set the Go memory limit from the container's", lines[0]["msg"])
	assert.InDelta(t, float64(512<<20/100*80), lines[0]["memoryLimitBytes"], 0)
	assert.InDelta(t, float64(512<<20), lines[0]["cgroupLimitBytes"], 0)

	// GOMEMLIMIT wins: the runtime has read it.
	calls, lines = run(map[string]string{"GOMEMLIMIT": "300MiB"}, "v2-limited")
	assert.Empty(t, calls)
	assert.Empty(t, lines)

	// The largest limit that is not "no limit" does not overflow.
	calls, _ = run(nil, "v1-near-unlimited")
	require.Len(t, calls, 1)
	assert.Positive(t, calls[0].limit)

	// No limit found: nothing.
	calls, lines = run(nil, "v2-unlimited")
	assert.Empty(t, calls)
	assert.Empty(t, lines)
}
