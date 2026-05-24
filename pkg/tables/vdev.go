// Copyright 2026 Majed Al-Daas
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tables

import (
	"context"
	"fmt"
	"strings"

	"github.com/MajedDH/osquery-zfs/pkg/zfs"
	"github.com/osquery/osquery-go/plugin/table"
)

func VdevColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("pool"),
		table.TextColumn("vdev_name"),
		table.TextColumn("vdev_type"),
		table.TextColumn("parent_vdev"),
		table.TextColumn("state"),
		table.BigIntColumn("read_errors"),
		table.BigIntColumn("write_errors"),
		table.BigIntColumn("checksum_errors"),
	}
}

func VdevGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	args := []string{"status", "-pL"}

	equals, prefixes, hasConstraint := resolveNames(queryContext, "pool")
	if hasConstraint && len(equals) > 0 && len(prefixes) == 0 {
		for _, name := range equals {
			args = append(args, name)
		}
	}

	lines, err := zfs.RunZPool(args...)
	if err != nil {
		return nil, err
	}

	rows, err := parseZpoolStatus(lines)
	if err != nil {
		return nil, err
	}

	// Post-filter for LIKE constraints
	if hasConstraint && len(prefixes) > 0 {
		var filtered []map[string]string
		for _, row := range rows {
			if matchesPrefix(row["pool"], prefixes) {
				filtered = append(filtered, row)
			}
		}
		return filtered, nil
	}

	return rows, nil
}

// parseZpoolStatus parses the indentation-based output of `zpool status -pL`.
func parseZpoolStatus(lines []string) ([]map[string]string, error) {
	var rows []map[string]string
	var currentPool string
	inConfig := false

	// Track parent at each indentation depth
	type vdevInfo struct {
		name  string
		depth int
	}
	var parentStack []vdevInfo

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Detect pool name
		if strings.HasPrefix(trimmed, "pool:") {
			currentPool = strings.TrimSpace(strings.TrimPrefix(trimmed, "pool:"))
			inConfig = false
			parentStack = nil
			continue
		}

		// Detect config section
		if strings.HasPrefix(trimmed, "config:") {
			inConfig = true
			continue
		}

		// End of config section
		if inConfig && (strings.HasPrefix(trimmed, "errors:") || trimmed == "") {
			if strings.HasPrefix(trimmed, "errors:") {
				inConfig = false
			}
			continue
		}

		if !inConfig || currentPool == "" {
			continue
		}

		// Skip the header line
		if strings.HasPrefix(trimmed, "NAME") {
			continue
		}

		// Parse vdev line: indentation determines hierarchy
		// Count leading whitespace (tabs count as 8 for zpool status)
		depth := 0
		for _, ch := range line {
			if ch == '\t' {
				depth += 8
			} else if ch == ' ' {
				depth++
			} else {
				break
			}
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 5 {
			continue
		}

		name := fields[0]
		state := fields[1]
		readErr := fields[2]
		writeErr := fields[3]
		ckErr := fields[4]

		// Skip the pool-level row (same name as pool)
		if name == currentPool {
			parentStack = []vdevInfo{{name: currentPool, depth: depth}}
			continue
		}

		// Determine parent by popping stack to find the last entry at a lower depth
		for len(parentStack) > 0 && parentStack[len(parentStack)-1].depth >= depth {
			parentStack = parentStack[:len(parentStack)-1]
		}

		parentVdev := ""
		if len(parentStack) > 0 {
			top := parentStack[len(parentStack)-1]
			if top.name != currentPool {
				parentVdev = top.name
			}
		}

		// Determine vdev type
		vdevType := classifyVdev(name)

		rows = append(rows, map[string]string{
			"pool":            currentPool,
			"vdev_name":       name,
			"vdev_type":       vdevType,
			"parent_vdev":     parentVdev,
			"state":           state,
			"read_errors":     readErr,
			"write_errors":    writeErr,
			"checksum_errors": ckErr,
		})

		parentStack = append(parentStack, vdevInfo{name: name, depth: depth})
	}

	return rows, nil
}

var vdevTypeKeywords = []string{"mirror", "raidz1", "raidz2", "raidz3", "spare", "log", "cache", "special"}

func classifyVdev(name string) string {
	lower := strings.ToLower(name)
	for _, kw := range vdevTypeKeywords {
		if strings.HasPrefix(lower, kw) {
			return kw
		}
	}
	// If it has a path separator or looks like a device, it's a disk
	if strings.Contains(name, "/") || strings.HasPrefix(name, "sd") ||
		strings.HasPrefix(name, "nvme") || strings.HasPrefix(name, "vd") ||
		strings.HasPrefix(name, "dm-") {
		return "disk"
	}
	return fmt.Sprintf("unknown(%s)", name)
}
