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

package zfs

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const DefaultArcStatsPath = "/proc/spl/kstat/zfs/arcstats"

// RunZPool executes zpool with the given arguments and returns stdout lines.
func RunZPool(args ...string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "zpool", args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("zpool %s: %w", strings.Join(args, " "), err)
	}
	return splitLines(string(out)), nil
}

// RunZFS executes zfs with the given arguments and returns stdout lines.
func RunZFS(args ...string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "zfs", args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("zfs %s: %w", strings.Join(args, " "), err)
	}
	return splitLines(string(out)), nil
}

// ReadKstat reads a kstat file and returns a map of name -> value.
// The file format has two header lines, then rows of "name type data".
func ReadKstat(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	result := make(map[string]string)
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if lineNum <= 2 {
			continue // skip header lines
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		result[fields[0]] = fields[2]
	}
	return result, scanner.Err()
}

// ParseTabbedLine splits a tab-delimited line and validates field count.
func ParseTabbedLine(line string, numFields int) ([]string, error) {
	fields := strings.Split(line, "\t")
	if len(fields) != numFields {
		return nil, fmt.Errorf("expected %d fields, got %d: %s", numFields, len(fields), line)
	}
	return fields, nil
}

// PoolName extracts the pool name from a dataset name (everything before first "/").
func PoolName(dataset string) string {
	if i := strings.IndexByte(dataset, '/'); i >= 0 {
		return dataset[:i]
	}
	return dataset
}

func splitLines(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
