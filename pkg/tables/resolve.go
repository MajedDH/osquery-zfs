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
	"strings"

	"github.com/osquery/osquery-go/plugin/table"
)

// resolveNames extracts constraint values for a given column from the query context.
// Returns exact matches, LIKE prefixes, and whether any constraint was found.
func resolveNames(queryContext table.QueryContext, column string) (equals []string, prefixes []string, hasConstraint bool) {
	cl, ok := queryContext.Constraints[column]
	if !ok {
		return nil, nil, false
	}
	for _, c := range cl.Constraints {
		if c.Operator == table.OperatorEquals {
			equals = append(equals, c.Expression)
			hasConstraint = true
		} else if c.Operator == table.OperatorLike {
			prefix := strings.TrimSuffix(c.Expression, "%")
			prefix = strings.TrimSuffix(prefix, "/")
			prefixes = append(prefixes, prefix)
			hasConstraint = true
		}
	}
	return
}

// matchesPrefix checks if a name matches any of the LIKE prefixes.
func matchesPrefix(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
