package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/monitor"
	"github.com/pineandpeat/fencectl/internal/state"
	"github.com/pineandpeat/fencectl/internal/strictjson"
)

func runWatch(args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	interval := fs.Duration("interval", 500*time.Millisecond, "refresh interval")
	limit := fs.Int("limit", 12, "recent events to display")
	once := fs.Bool("once", false, "render a single frame and exit")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if !parseOptions(fs, args) {
		return 2
	}

	_, ledger, err := loadRuntime(*cfgPath, "", "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := monitor.Watch(ctx, ledger, os.Stdout, monitor.Options{
		Interval:   *interval,
		Limit:      *limit,
		Once:       *once,
		Color:      !*noColor,
		StateStore: state.Open(""),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
		return 1
	}
	return 0
}

func runUnlock(args []string) int {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	var target string
	var selected, all bool
	fs.Func("session", "specific session ID to unlock", func(s string) error {
		if selected || strings.TrimSpace(s) == "" {
			return fmt.Errorf("specify one nonempty session ID")
		}
		target, selected = s, true
		return nil
	})
	fs.BoolFunc("all", "unlock all locked or tainted sessions", func(s string) error {
		if selected || s != "true" {
			return fmt.Errorf("choose one session or --all")
		}
		selected, all = true, true
		return nil
	})
	statePath := fs.String("state", "", "override path to stateful defense store")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !selected && fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "choose one session or --all")
		return 2
	}
	if strings.TrimSpace(target) == "" && !all {
		fmt.Fprintln(os.Stderr, "usage: fencectl unlock --session <id> | --all")
		return 2
	}
	store := state.Open(*statePath)
	cleared, err := store.Unlock(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unlock error: %v\n", err)
		return 1
	}
	if cleared == 0 {
		fmt.Println("No locked or tainted sessions found.")
	} else {
		fmt.Printf("Unlocked and cleared taint/lockdown state for %d session(s).\n", cleared)
	}
	return 0
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	limit := fs.Int("limit", 20, "number of recent entries to display")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if !parseOptions(fs, args) {
		return 2
	}

	_, ledger, err := loadRuntime(*cfgPath, "", "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	sum, recent, err := ledger.SummarizeRecent(*limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit error: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"summary": sum, "recent": recent})
		return 0
	}

	badge := "VALID (SHA-256 chain intact)"
	if sum.Total == 0 {
		badge = "EMPTY (no records to verify)"
	} else if !sum.ChainValid {
		badge = "INVALID (TAMPERING DETECTED)"
	}
	fmt.Printf("fencectl Audit Summary\n")
	fmt.Printf("  Integrity : %s\n", badge)
	fmt.Printf("  Total     : %d  (allow=%d, confirm=%d, deny=%d)\n", sum.Total, sum.Allowed, sum.Confirmed, sum.Denied)
	fmt.Printf("  Instructions : %s\n", sum.ByDisposition)

	if len(recent) > 0 {
		fmt.Printf("\nRecent Decisions (last %d):\n", len(recent))
		for _, e := range recent {
			ts := e.Timestamp
			if len(ts) >= 19 {
				ts = ts[:19]
			}
			fmt.Printf("  #%d [%s] %-7s (%s) %s\n", e.Seq, ts, strings.ToUpper(string(e.Action)), e.Source, e.Disposition)
		}
	}
	return 0
}

func runAttest(args []string) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	keyDir := fs.String("key-dir", "", "directory storing Ed25519 signing.key/signing.pub (default ~/.fencectl/keys)")
	outPath := fs.String("out", "", "write signed attestation to a new file (defaults to stdout, no overwrite)")
	verifyPath := fs.String("verify", "", "verify an existing signed attestation JSON file offline")
	pubKeyPath := fs.String("pubkey", "", "trusted Ed25519 public key file (signing.pub) to pin verification against")
	if !parseOptions(fs, args) {
		return 2
	}

	verify := strings.TrimSpace(*verifyPath) != ""
	invalid := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "verify", "pubkey":
			invalid = invalid || !verify || strings.TrimSpace(f.Value.String()) == ""
		default:
			invalid = invalid || verify
		}
	})
	if invalid {
		fmt.Fprintln(os.Stderr, "choose attest [--config path] [--key-dir dir] [--out file] or attest --verify file [--pubkey file]")
		return 2
	}
	if verify {
		raw, err := fsutil.ReadRegular(*verifyPath, 1<<20)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read attestation %q: %v\n", *verifyPath, err)
			return 2
		}
		if _, err := strictjson.Decode(raw); err != nil {
			fmt.Fprintln(os.Stderr, "expected one unambiguous attestation JSON object")
			return 2
		}
		var att audit.Attestation
		if err := json.Unmarshal(raw, &att); err != nil {
			fmt.Fprintf(os.Stderr, "parse attestation %q: %v\n", *verifyPath, err)
			return 2
		}
		var trustedPub []byte
		if strings.TrimSpace(*pubKeyPath) != "" {
			pub, pErr := audit.LoadPublicKey(*pubKeyPath)
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "FAIL: %v\n", pErr)
				return 1
			}
			trustedPub = pub
		}
		if err := audit.VerifyAttestationWithKey(&att, trustedPub); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		pinnedNote := "unpinned (pass --pubkey signing.pub to pin key)"
		if len(trustedPub) > 0 {
			pinnedNote = "pinned to " + *pubKeyPath
		}
		fmt.Printf("OK: valid Ed25519 attestation (%s, version=%s, entries=%d, head_seq=%d, denied=%d, confirmed=%d, allowed=%d)\n",
			pinnedNote, att.Payload.FencectlVersion, att.Payload.EntriesCount, att.Payload.HeadSeq, att.Payload.Denied, att.Payload.Confirmed, att.Payload.Allowed)
		return 0
	}

	_, ledger, err := loadRuntime(*cfgPath, "", "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	_, priv, err := audit.LoadOrGenerateSigningKey(*keyDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "signing key error: %v\n", err)
		return 1
	}
	att, err := audit.CreateAttestation(ledger, priv, Version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "attest error: %v\n", err)
		return 1
	}
	encoded, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode attestation: %v\n", err)
		return 1
	}
	encoded = append(encoded, '\n')
	if strings.TrimSpace(*outPath) != "" {
		if err := fsutil.WriteNew(*outPath, encoded, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write attestation: %v\n", err)
			return 1
		}
		fmt.Printf("Wrote Ed25519 signed audit attestation (%d entries) to %s\n", att.Payload.EntriesCount, *outPath)
		return 0
	}
	if _, err := os.Stdout.Write(encoded); err != nil {
		fmt.Fprintf(os.Stderr, "write attestation: %v\n", err)
		return 1
	}
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to .fencectl.yaml")
	if !parseOptions(fs, args) {
		return 2
	}
	_, ledger, err := loadRuntime(*cfgPath, "", "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	n, err := ledger.Verify()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		return 1
	}
	fmt.Printf("OK: verified %d hash-chained audit records.\n", n)
	return 0
}
