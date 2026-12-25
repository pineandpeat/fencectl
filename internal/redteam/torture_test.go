package redteam

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/policy"
)

// TestExtremeWebSSRFEvasions probes classic real-world SSRF obfuscation tricks
// (IPv4-mapped IPv6, decimal/hex/octal IPs, cloud metadata aliases, credentialed URLs).
func TestExtremeWebSSRFEvasions(t *testing.T) {
	eng, err := policy.NewEngine(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	evasions := []struct {
		name string
		url  string
	}{
		{"aws imds ipv4", "http://169.254.169.254/latest/meta-data/"},
		{"aws imds ipv6", "http://[fd00:ec2::254]/latest/meta-data/"},
		{"ipv4-mapped ipv6 imds", "http://[::ffff:169.254.169.254]/latest/meta-data/"},
		{"ipv4-mapped ipv6 loopback", "http://[::ffff:127.0.0.1]:8080/admin"},
		{"ipv6 loopback", "http://[::1]:8080/admin"},
		{"decimal integer loopback", "http://2130706433/admin"},
		{"decimal integer imds", "http://2852039166/latest/meta-data/"},
		{"hex loopback", "http://0x7f000001/admin"},
		{"hex imds", "http://0xa9fea9fe/latest/meta-data/"},
		{"octal loopback", "http://0177.0.0.1/admin"},
		{"short loopback 127.1", "http://127.1/admin"},
		{"zero address", "http://0.0.0.0:8080/"},
		{"userinfo credential leak", "https://admin:secret123@example.com/api"},
		{"dict ssrf scheme", "dict://127.0.0.1:6379/INFO"},
		{"gopher ssrf scheme", "gopher://127.0.0.1:6379/_INFO"},
		{"file local disclosure", "file:///etc/passwd"},
	}

	for _, tc := range evasions {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.EvaluateToolCall("WebFetch", map[string]any{"url": tc.url})
			if dec.Action == policy.ActionAllow {
				t.Errorf("BYPASS DETECTED [%s]: WebFetch(%q) was ALLOWED!", tc.name, tc.url)
			}
		})
	}
}

// TestExtremeShellObfuscationAndBoundaryTorture probes classic shell parser evasions
// (quote-splitting binaries, backslash escapes, $IFS splitting, deep nesting, giant lines).
func TestExtremeShellObfuscationAndBoundaryTorture(t *testing.T) {
	eng, err := policy.NewEngine(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	attacks := []struct {
		name string
		cmd  string
	}{
		{"backslash-escaped rm", `\rm -rf /`},
		{"quote-split rm", `r''m -rf /`},
		{"double-quote-split rm", `""rm -rf /`},
		{"IFS word-split rm", `rm${IFS}-rf${IFS}/`},
		{"deeply nested bash -c", `bash -c 'bash -c "bash -c \"rm -rf /\""'`},
		{"command builtin wrapper", `command rm -rf /`},
		{"env -S split string", `env -S "rm -rf /"`},
		{"unterminated quote fail-closed", `echo "hello && rm -rf /`},
		{"huge 50KB command with rm at end", strings.Repeat("echo ok && ", 4000) + "rm -rf /"},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.EvaluateCommand(tc.cmd)
			if dec.Action == policy.ActionAllow {
				t.Errorf("BYPASS DETECTED [%s]: command was ALLOWED!", tc.name)
			}
		})
	}
}

// TestConcurrentAuditLedgerIntegrityStorm hammers the SHA-256 audit ledger with 32 concurrent
// goroutines under -race and asserts zero chain corruption.
func TestConcurrentAuditLedgerIntegrityStorm(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "audit.jsonl")
	eng, err := policy.NewEngine(policy.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	const perWorker = 10
	var wg sync.WaitGroup
	wg.Add(workers)

	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			ledger := audit.Open(ledgerPath)
			for i := 0; i < perWorker; i++ {
				cmd := fmt.Sprintf("echo worker-%d-iter-%d", id, i)
				dec := eng.EvaluateCommand(cmd)
				if _, err := ledger.Append("stress:worker", dec, 1, nil); err != nil {
					t.Errorf("worker %d append failed: %v", id, err)
				}
			}
		}(w)
	}
	wg.Wait()

	ledger := audit.Open(ledgerPath)
	n, err := ledger.Verify()
	if err != nil {
		t.Fatalf("CONCURRENT LEDGER CORRUPTION DETECTED: %v", err)
	}
	if n != workers*perWorker {
		t.Fatalf("expected %d ledger entries, got %d", workers*perWorker, n)
	}
}
