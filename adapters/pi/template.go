// Package pi provides the same extension to the installer and manual users.
package pi

import (
	_ "embed"
	"strings"
)

//go:embed fencectl-guard.ts
var extension string

// Render returns a standalone extension for one installation.
func Render(shadow bool) string {
	if shadow {
		return strings.Replace(extension, `["hook", "pi"]`, `["hook", "pi", "--shadow"]`, 1)
	}
	return extension
}
