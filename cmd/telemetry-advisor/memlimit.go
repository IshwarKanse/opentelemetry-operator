// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strconv"
	"strings"

	"github.com/go-logr/logr"
)

// memoryLimitPercent is the share of the container's memory limit that the advisor gives the Go
// runtime as its soft memory limit. The garbage collector then works harder as the heap nears
// it, instead of letting the heap grow to twice the live data, past the container's limit.
const memoryLimitPercent = 80

// cgroupMemoryFiles are the files that hold the container's memory limit: cgroup v2's, then
// cgroup v1's.
var cgroupMemoryFiles = []string{
	"/sys/fs/cgroup/memory.max",
	"/sys/fs/cgroup/memory/memory.limit_in_bytes",
}

// applyMemoryLimit sets the Go runtime's soft memory limit (with setLimit, debug.SetMemoryLimit)
// to memoryLimitPercent of the container's memory limit, read from the first of files that
// exists, and logs it once. It does nothing when GOMEMLIMIT is set, which the runtime has
// already applied, or when no limit is found.
func applyMemoryLimit(logger logr.Logger, getenv func(string) string, files []string, setLimit func(int64) int64) {
	if getenv("GOMEMLIMIT") != "" {
		return
	}
	limit, ok := cgroupMemoryLimit(files)
	if !ok {
		return
	}
	soft := limit / 100 * memoryLimitPercent
	setLimit(soft)
	logger.Info("set the Go memory limit from the container's", "memoryLimitBytes", soft, "cgroupLimitBytes", limit)
}

// cgroupMemoryLimit returns the memory limit in the first of files that exists, and false when
// none exists or that one holds no limit.
func cgroupMemoryLimit(files []string) (int64, bool) {
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		return parseCgroupLimit(string(content))
	}
	return 0, false
}

// parseCgroupLimit parses the content of a cgroup memory limit file: a number of bytes, "max" for
// no limit in cgroup v2, or in cgroup v1 a number near the largest int64 for no limit.
func parseCgroupLimit(content string) (int64, bool) {
	limit, err := strconv.ParseInt(strings.TrimSpace(content), 10, 64)
	if err != nil || limit <= 0 || limit >= 1<<62 {
		return 0, false
	}
	return limit, true
}
