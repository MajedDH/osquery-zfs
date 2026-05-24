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
	"strings"

	"github.com/MajedDH/osquery-zfs/pkg/zfs"
	"github.com/osquery/osquery-go/plugin/table"
)

func SnapshotColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("name"),
		table.TextColumn("dataset"),
		table.TextColumn("snap_name"),
		table.BigIntColumn("used"),
		table.BigIntColumn("refer"),
		table.BigIntColumn("creation"),
	}
}

func SnapshotGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	args := []string{"list", "-Hpo", "name,used,refer,creation", "-t", "snapshot"}

	equals, prefixes, hasConstraint := resolveNames(queryContext, "dataset")
	if hasConstraint {
		// Use -r on each dataset/prefix to narrow listing
		for _, name := range equals {
			args = append(args, "-r", name)
		}
		for _, p := range prefixes {
			args = append(args, "-r", p)
		}
	}

	lines, err := zfs.RunZFS(args...)
	if err != nil {
		return nil, err
	}

	var rows []map[string]string
	for _, line := range lines {
		fields, err := zfs.ParseTabbedLine(line, 4)
		if err != nil {
			continue
		}

		name := fields[0]
		atIdx := strings.LastIndex(name, "@")
		if atIdx < 0 {
			continue // not a snapshot
		}
		dataset := name[:atIdx]
		snapName := name[atIdx+1:]

		// Filter: if equals constraint, only include snapshots of that exact dataset
		if hasConstraint && len(equals) > 0 {
			matched := false
			for _, eq := range equals {
				if dataset == eq {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if hasConstraint && len(prefixes) > 0 && !matchesPrefix(dataset, prefixes) {
			continue
		}

		rows = append(rows, map[string]string{
			"name":      name,
			"dataset":   dataset,
			"snap_name": snapName,
			"used":      fields[1],
			"refer":     fields[2],
			"creation":  fields[3],
		})
	}
	return rows, nil
}
