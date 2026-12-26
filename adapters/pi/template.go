// Package pi provides the same extension to the installer and manual users.
package pi

import _ "embed"

// Extension is the standard enforcing version.
//
//go:embed fencectl-guard.ts
var Extension string
