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

var datasetProps = "name,used,avail,refer,quota,reservation,compressratio,type,mountpoint,usedbysnapshots,usedbydataset,usedbychildren"

func DatasetColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("name"),
		table.TextColumn("pool"),
		table.TextColumn("type"),
		table.BigIntColumn("used"),
		table.BigIntColumn("avail"),
		table.BigIntColumn("refer"),
		table.BigIntColumn("quota"),
		table.BigIntColumn("reservation"),
		table.TextColumn("compressratio"),
		table.TextColumn("mountpoint"),
		table.BigIntColumn("usedbysnapshots"),
		table.BigIntColumn("usedbydataset"),
		table.BigIntColumn("usedbychildren"),
	}
}

func DatasetGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	args := []string{"list", "-Hpo", datasetProps, "-t", "filesystem,volume"}

	equals, prefixes, hasConstraint := resolveNames(queryContext, "name")
	if hasConstraint && len(equals) > 0 && len(prefixes) == 0 {
		for _, name := range equals {
			args = append(args, name)
		}
	} else if hasConstraint && len(prefixes) > 0 {
		// Use -r (recursive) on the prefix to narrow the listing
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
		fields, err := zfs.ParseTabbedLine(line, 12)
		if err != nil {
			continue
		}

		name := fields[0]
		if hasConstraint && len(equals) == 0 && len(prefixes) > 0 && !matchesPrefix(name, prefixes) {
			continue
		}

		// Normalize "none" / "0" for quota/reservation
		quota := fields[4]
		if quota == "none" || quota == "0" {
			quota = "0"
		}
		reservation := fields[5]
		if reservation == "none" {
			reservation = "0"
		}

		rows = append(rows, map[string]string{
			"name":            name,
			"pool":            zfs.PoolName(name),
			"type":            fields[7],
			"used":            fields[1],
			"avail":           fields[2],
			"refer":           fields[3],
			"quota":           quota,
			"reservation":     reservation,
			"compressratio":   fields[6],
			"mountpoint":      fields[8],
			"usedbysnapshots": fields[9],
			"usedbydataset":   fields[10],
			"usedbychildren":  fields[11],
		})
	}
	return rows, nil
}
