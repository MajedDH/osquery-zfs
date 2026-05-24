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

	"github.com/MajedDH/osquery-zfs/pkg/zfs"
	"github.com/osquery/osquery-go/plugin/table"
)

func PoolColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("name"),
		table.BigIntColumn("size"),
		table.BigIntColumn("alloc"),
		table.BigIntColumn("free"),
		table.BigIntColumn("frag"),
		table.BigIntColumn("cap"),
		table.TextColumn("dedup"),
		table.TextColumn("health"),
	}
}

func PoolGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	args := []string{"list", "-Hpo", "name,size,alloc,free,frag,cap,dedup,health"}

	equals, prefixes, hasConstraint := resolveNames(queryContext, "name")
	if hasConstraint && len(equals) > 0 && len(prefixes) == 0 {
		// Query specific pools
		for _, name := range equals {
			args = append(args, name)
		}
	}

	lines, err := zfs.RunZPool(args...)
	if err != nil {
		return nil, err
	}

	var rows []map[string]string
	for _, line := range lines {
		fields, err := zfs.ParseTabbedLine(line, 8)
		if err != nil {
			continue
		}

		name := fields[0]
		if hasConstraint && len(prefixes) > 0 && !matchesPrefix(name, prefixes) {
			continue
		}

		rows = append(rows, map[string]string{
			"name":   name,
			"size":   fields[1],
			"alloc":  fields[2],
			"free":   fields[3],
			"frag":   fields[4],
			"cap":    fields[5],
			"dedup":  fields[6],
			"health": fields[7],
		})
	}
	return rows, nil
}
