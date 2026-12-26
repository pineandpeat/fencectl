package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/sandbox"
)

// A single command string is shell input for check and exec. For an argument
// vector the child receives each element literally. Preserve that distinction
// when producing the input to the shell analyzer and replay ledger.
func analysisText(argv []string, shellString bool) string {
	if shellString && len(argv) == 1 {
		return argv[0]
	}
	encoded := make([]string, len(argv))
	for i, arg := range argv {
		encoded[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return strings.Join(encoded, " ")
}

func (f *isolationFlags) options(root string) (*sandbox.Options, error) {
	if !f.enable {
		return nil, nil
	}
	broker, err := loadBrokerSession(f.broker, f.vault, f.secrets)
	if err != nil {
		return nil, err
	}
	return &sandbox.Options{WorkspaceRoot: root, NoNet: f.noNet, NoLocalhost: f.noLocalhost, AllowHosts: f.allowHosts, SecretBroker: broker}, nil
}

// Only call after authorization. Share the output, exit and audit handling
// between exec, exec --sandbox and sandbox.
func launchChild(argv []string, opts *sandbox.Options, source string, dec policy.Decision, ledger *audit.Ledger, redactOutput bool) int {
	start := time.Now()
	var outBuf, errBuf bytes.Buffer
	var out, diag io.Writer = os.Stdout, os.Stderr
	if redactOutput {
		out, diag = &outBuf, &errBuf
	}
	code := 0
	if opts != nil {
		result, err := sandbox.Run(context.Background(), *opts, argv, os.Stdin, out, diag)
		code = result.ExitCode
		if source == "cli:sandbox" {
			source += ":" + result.Backend
		} else {
			source += ":sandbox"
		}
		if err != nil {
			fmt.Fprintf(diag, "fencectl sandbox error (%s): %v\n", result.Backend, err)
			if code == 0 {
				code = 2
			}
		}
	} else {
		child := exec.Command(argv[0], argv[1:]...)
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, out, diag
		if err := child.Run(); err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				code = 1
				fmt.Fprintln(diag, "fencectl: command could not be started")
			}
		}
	}
	elapsed := time.Since(start).Milliseconds()
	if redactOutput {
		a, b := redact.Text(outBuf.String()), redact.Text(errBuf.String())
		_, _ = io.WriteString(os.Stdout, a.Text)
		_, _ = io.WriteString(os.Stderr, b.Text)
		if total := a.Total + b.Total; total > 0 {
			fmt.Fprintf(os.Stderr, "fencectl: redacted %d secret(s) from command output\n", total)
		}
	}
	ledger.Record(os.Stderr, source, dec, elapsed, &code, policy.Proceed)
	return code
}
