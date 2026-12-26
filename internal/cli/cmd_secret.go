package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pineandpeat/fencectl/internal/secretbroker"
)

func runSecret(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl secret <set|list|rm> [flags]")
		return 2
	}
	switch args[0] {
	case "set":
		fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
		envVar := fs.String("env", "", "environment variable name exposed as placeholder inside sandbox (e.g. GITHUB_TOKEN)")
		var hosts multiStringFlag
		fs.Var(&hosts, "host", "bound destination host allowed to receive the real credential (repeatable, e.g. api.github.com)")
		value := fs.String("value", "", "secret value (omit or pass --value-stdin to read securely from stdin)")
		valueStdin := fs.Bool("value-stdin", false, "read secret value from stdin")
		vaultDir := fs.String("vault-dir", "", "override encrypted vault directory (default ~/.fencectl)")
		// Accept both documented name-first and flag-first invocations.
		options := args[1:]
		if len(options) > 0 && !strings.HasPrefix(options[0], "-") {
			options = append(append([]string{}, options[1:]...), options[0])
		}
		if err := fs.Parse(options); err != nil {
			return 2
		}
		if fs.NArg() != 1 || (*valueStdin && *value != "") {
			fmt.Fprintln(os.Stderr, "usage: fencectl secret set <name> --env GITHUB_TOKEN --host api.github.com [--value-stdin]")
			return 2
		}
		name := fs.Arg(0)
		ev := strings.TrimSpace(*envVar)
		if ev == "" {
			ev = strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
		}
		val := *value
		if *valueStdin || val == "" {
			// Permit a text value followed by CRLF without buffering an unbounded stream.
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, secretbroker.MaxValueBytes+3))
			if err != nil {
				fmt.Fprintf(os.Stderr, "read secret from stdin: %v\n", err)
				return 2
			}
			if len(raw) > secretbroker.MaxValueBytes+2 {
				fmt.Fprintln(os.Stderr, "secret input exceeds 64 KiB plus newline")
				return 1
			}
			val = strings.TrimRight(string(raw), "\r\n")
		}
		v := secretbroker.Open(*vaultDir)
		if err := v.Set(name, ev, val, hosts); err != nil {
			fmt.Fprintf(os.Stderr, "secret set error: %v\n", err)
			return 1
		}
		fmt.Printf("Stored encrypted secret %q (env=%s, hosts=%s) in %s\n", name, ev, strings.Join(hosts, ","), v.Path())
		return 0

	case "list":
		fs := flag.NewFlagSet("secret list", flag.ContinueOnError)
		vaultDir := fs.String("vault-dir", "", "override encrypted vault directory (default ~/.fencectl)")
		asJSON := fs.Bool("json", false, "emit JSON metadata (values are never printed)")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return 2
		}
		v := secretbroker.Open(*vaultDir)
		metas, err := v.List()
		if err != nil {
			fmt.Fprintf(os.Stderr, "secret list error: %v\n", err)
			return 1
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(metas)
			return 0
		}
		if len(metas) == 0 {
			fmt.Println("No secrets stored in vault. Run `fencectl secret set <name> --env VAR --host domain` to add one.")
			return 0
		}
		fmt.Printf("fencectl Encrypted Secret Vault (%d entry/entries — plaintext never printed):\n", len(metas))
		for _, m := range metas {
			fmt.Printf("  %-18s env=%-22s hosts=%s  (updated %s)\n", m.Name, m.EnvVar, strings.Join(m.AllowedHosts, ","), m.UpdatedAt)
		}
		return 0

	case "rm", "remove", "delete":
		fs := flag.NewFlagSet("secret rm", flag.ContinueOnError)
		vaultDir := fs.String("vault-dir", "", "override encrypted vault directory (default ~/.fencectl)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: fencectl secret rm <name>")
			return 2
		}
		name := fs.Arg(0)
		v := secretbroker.Open(*vaultDir)
		removed, err := v.Remove(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "secret rm error: %v\n", err)
			return 1
		}
		if !removed {
			fmt.Fprintf(os.Stderr, "secret %q not found\n", name)
			return 1
		}
		fmt.Printf("Removed secret %q from %s\n", name, v.Path())
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown secret subcommand %q (expected: set, list, rm)\n", args[0])
		return 2
	}
}

func loadBrokerSession(enabled bool, vaultDir string, names []string) (*secretbroker.Session, error) {
	if !enabled {
		return nil, nil
	}
	v := secretbroker.Open(vaultDir)
	entries, err := v.LoadEntries(names)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("--secret-broker enabled but vault %q has no secrets (run `fencectl secret set` first)", v.Path())
	}
	return secretbroker.NewSession(entries)
}
