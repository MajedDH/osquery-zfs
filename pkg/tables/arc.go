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
	"strconv"

	"github.com/MajedDH/osquery-zfs/pkg/zfs"
	"github.com/osquery/osquery-go/plugin/table"
)

func ARCColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.BigIntColumn("hits"),
		table.BigIntColumn("misses"),
		table.TextColumn("hit_ratio"),
		table.BigIntColumn("size"),
		table.BigIntColumn("c_min"),
		table.BigIntColumn("c_max"),
		table.BigIntColumn("c"),
		table.BigIntColumn("mru_hits"),
		table.BigIntColumn("mru_size"),
		table.BigIntColumn("mfu_hits"),
		table.BigIntColumn("mfu_size"),
		table.BigIntColumn("demand_data_hits"),
		table.BigIntColumn("demand_data_misses"),
		table.BigIntColumn("prefetch_data_hits"),
		table.BigIntColumn("prefetch_data_misses"),
		table.BigIntColumn("demand_metadata_hits"),
		table.BigIntColumn("demand_metadata_misses"),
		table.BigIntColumn("l2_hits"),
		table.BigIntColumn("l2_misses"),
		table.BigIntColumn("l2_size"),
		table.BigIntColumn("memory_throttle_count"),
		table.BigIntColumn("evict_l2_eligible"),
	}
}

func ARCGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	kv, err := zfs.ReadKstat(zfs.DefaultArcStatsPath)
	if err != nil {
		return nil, err
	}

	// Compute hit ratio
	hits, _ := strconv.ParseInt(kv["hits"], 10, 64)
	misses, _ := strconv.ParseInt(kv["misses"], 10, 64)
	var hitRatio string
	if total := hits + misses; total > 0 {
		hitRatio = fmt.Sprintf("%.4f", float64(hits)/float64(total))
	} else {
		hitRatio = "0"
	}

	row := map[string]string{
		"hits":                   kv["hits"],
		"misses":                 kv["misses"],
		"hit_ratio":              hitRatio,
		"size":                   kv["size"],
		"c_min":                  kv["c_min"],
		"c_max":                  kv["c_max"],
		"c":                      kv["c"],
		"mru_hits":               kv["mru_hits"],
		"mru_size":               kv["mru_ghost_size"],
		"mfu_hits":               kv["mfu_hits"],
		"mfu_size":               kv["mfu_ghost_size"],
		"demand_data_hits":       kv["demand_data_hits"],
		"demand_data_misses":     kv["demand_data_misses"],
		"prefetch_data_hits":     kv["prefetch_data_hits"],
		"prefetch_data_misses":   kv["prefetch_data_misses"],
		"demand_metadata_hits":   kv["demand_metadata_hits"],
		"demand_metadata_misses": kv["demand_metadata_misses"],
		"l2_hits":                kv["l2_hits"],
		"l2_misses":              kv["l2_misses"],
		"l2_size":                kv["l2_size"],
		"memory_throttle_count":  kv["memory_throttle_count"],
		"evict_l2_eligible":      kv["evict_l2_eligible"],
	}

	return []map[string]string{row}, nil
}
