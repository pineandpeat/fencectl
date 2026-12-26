package ast

import "strings"

// JoinArgs renders an executable and its literal argv for policy analysis.
// The result is for parsing and replay only, never for launching a child.
func JoinArgs(argv []string) string {
	encoded := make([]string, len(argv))
	for i, arg := range argv {
		encoded[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return strings.Join(encoded, " ")
}
