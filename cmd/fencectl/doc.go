// Command fencectl evaluates local policy for coding agents, command text,
// selected repository settings, Git changes and proxied MCP calls.
//
// # Try a decision
//
// Run these examples in an empty directory with the built-in policy.
//
//	fencectl check --role readonly "git status"
//	fencectl check --role readonly "touch notes.md"
//
// The first check allows the request. The second denies it with exit code 10.
// The check command evaluates text without executing it.
//
// # Connect a client
//
// Preview a project-scoped hook in a disposable repository.
//
//	fencectl install claude --shadow --dry-run
//
// A preview does not change settings. Shadow mode permits operations.
// After installation, follow the host's trust flow and check real effects.
// Read the [operator guide] before enabling enforcement or sharing logs.
//
// [operator guide]: https://github.com/pineandpeat/fencectl/blob/main/docs/GUIDE.md
package main
