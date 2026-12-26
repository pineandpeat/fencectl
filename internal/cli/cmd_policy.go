package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/configlock"
	"github.com/pineandpeat/fencectl/internal/diffgate"
	"github.com/pineandpeat/fencectl/internal/policy"
	"github.com/pineandpeat/fencectl/internal/redact"
	"github.com/pineandpeat/fencectl/internal/redteam"
	"github.com/pineandpeat/fencectl/internal/sarif"
	"github.com/pineandpeat/fencectl/internal/supplychain"
)

func runPolicyCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fencectl policy <list|validate|test|replay> [--config path] [--profile strict]")
		return 2
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "usage: fencectl policy list")
			return 2
		}
		fmt.Println("Built-in fencectl Policy Profiles:")
		for _, p := range policy.BuiltinProfiles() {
			fmt.Printf("  %-10s (strict_confirm=%-5v)  %s\n", p.Name, p.Strict, p.Description)
		}
		fmt.Println("\nBuilt-in Multi-Agent Role Profiles (--role):")
		for _, r := range policy.BuiltinRoles() {
			fmt.Printf("  %-10s %s\n", r.Name, r.Description)
		}
		return 0
	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "path to .fencectl.yaml")
		if !parseOptions(fs, args[1:]) {
			return 2
		}
		cfg, attempts, err := policy.LoadEffectiveConfig("", *cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "INVALID: %v\n", err)
			return 1
		}
		if err := policy.ValidateConfig(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "INVALID: %v\n", err)
			return 1
		}
		for _, a := range attempts {
			fmt.Fprintf(os.Stderr, "WARN (monotonic-policy): [%s] %s\n", a.Field, a.Detail)
		}
		fmt.Printf("OK: valid fencectl policy (profile=%s, fail_closed=%v, custom_rules=%d)\n", cfg.Profile, cfg.FailClosed, len(cfg.CustomRules))
		return 0
	case "test":
		fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "path to .fencectl.yaml")
		testFile := fs.String("file", ".fencectl.tests.yaml", "path to YAML policy test suite")
		profile := fs.String("profile", "", "override policy profile (balanced|strict|ci)")
		asJSON := fs.Bool("json", false, "emit JSON output")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		named := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "file" {
				named = true
			}
		})
		if fs.NArg() > 1 || (named && fs.NArg() > 0) {
			fmt.Fprintln(os.Stderr, "choose one test file")
			return 2
		}
		tf := *testFile
		if fs.NArg() == 1 {
			tf = fs.Arg(0)
		}
		engine, _, err := loadRuntime(*cfgPath, "", *profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		suite, err := policy.LoadTestSuite(tf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "policy test error: %v\n", err)
			return 2
		}
		rep := policy.RunTestSuite(engine, suite)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Printf("fencectl Policy Tests (%d/%d passed)\n", rep.Passed, rep.Total)
			for _, r := range rep.Results {
				badge := "PASS"
				if !r.Passed {
					badge = "FAIL"
				}
				fmt.Printf("  [%s] %-42s expected=%-7s actual=%-7s", badge, r.Name, r.Expected, r.Actual)
				if r.Message != "" {
					fmt.Printf("  (%s)", r.Message)
				}
				fmt.Println()
			}
		}
		if rep.Failed > 0 {
			return 1
		}
		return 0
	case "replay":
		fs := flag.NewFlagSet("policy replay", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "path to candidate .fencectl.yaml")
		profile := fs.String("profile", "", "candidate policy profile (balanced|strict|ci)")
		auditPath := fs.String("audit", "", "override audit.jsonl path")
		asJSON := fs.Bool("json", false, "emit JSON output")
		if !parseOptions(fs, args[1:]) {
			return 2
		}
		engine, ledger, err := loadRuntime(*cfgPath, "", *profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if strings.TrimSpace(*auditPath) != "" {
			ledger = audit.Open(*auditPath)
		}
		entries, err := ledger.VerifiedEntries()
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot replay an unreadable or invalid ledger, run fencectl verify")
			return 1
		}
		records := make([]policy.ReplayRecord, 0, len(entries))
		for _, e := range entries {
			records = append(records, policy.ReplayRecord{
				Seq:            e.Seq,
				Source:         e.Source,
				Command:        e.Command,
				PreviousAction: e.Action,
			})
		}
		rep := policy.Replay(engine, records)
		// Re-evaluate opt-in historical data in memory without exporting it.
		for i := range rep.Deltas {
			rep.Deltas[i].Command = ""
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
			return 0
		}
		fmt.Printf("Records=%d  without command=%d  structured=%d  redacted/truncated estimates=%d\n", rep.TotalRecords, rep.SkippedEmpty, rep.SkippedStructured, rep.Redacted)
		fmt.Printf("fencectl Policy Replay (replayed=%d, unchanged=%d, newly_blocked=%d, newly_allowed=%d)\n",
			rep.TotalReplayed, rep.Unchanged, rep.NewlyBlocked, rep.NewlyAllowed)
		for _, d := range rep.Deltas {
			fmt.Printf("  #%-4d %-7s -> %-7s  (%s)\n", d.Seq, strings.ToUpper(string(d.PreviousAction)), strings.ToUpper(string(d.NewAction)), d.RuleIDs)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown policy subcommand %q (expected: list, validate, test, replay)\n", args[0])
		return 2
	}
}

func runLockCmd(args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	staged := fs.Bool("staged", false, "verify AI files and lock from the Git index at the repository root")
	verify := fs.Bool("verify", false, "verify repository AI configs & skills against lockfile")
	lockPath := fs.String("lock", configlock.DefaultLockFile, "path to AI config/skill lockfile")
	asJSON := fs.Bool("json", false, "emit JSON output")
	asSARIF := fs.Bool("sarif", false, "emit SARIF 2.1.0 output (with --verify)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	targetDir := "."
	if fs.NArg() > 0 {
		targetDir = fs.Arg(0)
	}

	if fs.NArg() > 1 || (*staged && !*verify) || (*asSARIF && (!*verify || *asJSON)) {
		fmt.Fprintln(os.Stderr, "usage: fencectl lock [--verify [--staged]] [dir]")
		return 2
	}
	if *verify {
		verifyFiles := configlock.Verify
		if *staged {
			verifyFiles = configlock.VerifyStaged
		}
		rep, err := verifyFiles(targetDir, *lockPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lock verify error: %v\n", err)
			return 2
		}
		switch {
		case *asSARIF:
			b, sErr := sarif.MarshalJSONIndent(Version, rep.Findings)
			if sErr != nil {
				fmt.Fprintf(os.Stderr, "sarif error: %v\n", sErr)
				return 2
			}
			fmt.Println(string(b))
		case *asJSON:
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		default:
			if len(rep.Drifts) == 0 {
				fmt.Printf("OK: verified %d pinned AI config/skill file(s) against %s.\n", rep.Verified, *lockPath)
			} else {
				fmt.Printf("DRIFT DETECTED (%d verified, %d violation(s)):\n", rep.Verified, len(rep.Drifts))
				for _, d := range rep.Drifts {
					fmt.Printf("  [%s] %s\n", strings.ToUpper(d.Status), d.Path)
				}
			}
		}
		return findingsExitCode(rep.Findings)
	}

	lf, err := configlock.Snapshot(targetDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lock error: %v\n", err)
		return 2
	}
	if err := configlock.Write(*lockPath, lf); err != nil {
		fmt.Fprintf(os.Stderr, "write lockfile error: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(lf)
	} else {
		fmt.Printf("Pinned %d AI config/skill file(s) into %s\n", len(lf.Entries), *lockPath)
		for _, e := range lf.Entries {
			fmt.Printf("  %s  %s\n", e.SHA256[:12], e.Path)
		}
	}
	return 0
}

func runSupplyChain(args []string) int {
	return checkPackages(args, supplychain.DefaultVerifier())
}

func checkPackages(args []string, verifier *supplychain.RegistryVerifier) int {
	fs := flag.NewFlagSet("supply-chain", flag.ContinueOnError)
	verifyRegistry := fs.Bool("verify-registry", false, "query npm/PyPI about unversioned public package names only")
	minAgeDays := fs.Int("min-age-days", 7, "minimum package age in days when --verify-registry is enabled")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) < 2 {
		fmt.Fprintln(os.Stderr, "usage: fencectl supply-chain [--verify-registry] <npm|pypi|cargo> <package...>")
		return 2
	}
	eco := strings.ToLower(pos[0])
	pkgs := pos[1:]
	if (eco != "npm" && eco != "pypi" && eco != "cargo") || *minAgeDays < 1 {
		fmt.Fprintln(os.Stderr, "use npm, pypi or cargo and a positive --min-age-days")
		return 2
	}
	if *verifyRegistry && eco == "cargo" {
		fmt.Fprintln(os.Stderr, "registry verification unavailable for cargo")
		return 2
	}
	incomplete := false

	findings := supplychain.InspectInstallCommand(eco, append([]string{"install"}, pkgs...))
	if *verifyRegistry && (eco == "npm" || eco == "pypi") {
		verifier.MinAgeDays = *minAgeDays
		for _, pkg := range pkgs {
			f, err := verifier.VerifyPackage(context.Background(), eco, pkg)
			if err != nil {
				fmt.Fprintln(os.Stderr, "registry check incomplete: package metadata unavailable")
				incomplete = true
				continue
			}
			if f != nil {
				findings = append(findings, *f)
			}
		}
	}

	if len(findings) == 0 && incomplete {
		return 2
	}
	if len(findings) == 0 {
		fmt.Printf("OK: %d %s package(s) passed supply-chain checks.\n", len(pkgs), eco)
		return 0
	}

	exitCode := 11
	for _, f := range findings {
		level := "CONFIRM"
		if f.Critical {
			level = "DENY"
			exitCode = 10
		}
		fmt.Printf("[%s] (%s) %s\n  reason: %s\n  fix   : %s\n", level, f.RuleID, f.Title, f.Reason, f.Remediation)
	}
	if incomplete {
		return 2
	}
	return exitCode
}

func runDiffGate(args []string) int {
	fs := flag.NewFlagSet("diff-gate", flag.ContinueOnError)
	staged := fs.Bool("staged", false, "inspect git staged changes (--cached)")
	baseRef := fs.String("base", "", "inspect diff against base git ref (e.g. origin/main)")
	useStdin := fs.Bool("stdin", false, "read unified diff from stdin")
	asJSON := fs.Bool("json", false, "emit JSON output")
	asSARIF := fs.Bool("sarif", false, "emit SARIF 2.1.0 output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if fs.NArg() != 0 || (*asJSON && *asSARIF) || (*useStdin && (*staged || *baseRef != "")) || (*staged && *baseRef != "") {
		fmt.Fprintln(os.Stderr, "usage: fencectl diff-gate [--staged|--base ref|--stdin] [--json|--sarif]")
		return 2
	}
	var (
		rep *diffgate.Report
		err error
	)
	if *useStdin {
		raw, rErr := io.ReadAll(os.Stdin)
		if rErr != nil {
			fmt.Fprintf(os.Stderr, "read stdin: %v\n", rErr)
			return 2
		}
		rep = diffgate.InspectUnifiedDiff(string(raw))
	} else {
		rep, err = diffgate.RunGitDiff(".", *staged, *baseRef)
		if err != nil {
			fmt.Fprintf(os.Stderr, "diff-gate error: %v\n", err)
			return 2
		}
	}

	rep.Findings = policy.PublicFindings(rep.Findings)
	switch {
	case *asSARIF:
		b, sErr := sarif.MarshalJSONIndent(Version, rep.Findings)
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "sarif error: %v\n", sErr)
			return 2
		}
		fmt.Println(string(b))
	case *asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	default:
		fmt.Printf("fencectl Diff Gate (files=%d, added_lines=%d, findings=%d)\n", rep.FilesChanged, rep.LinesAdded, len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Printf("  [%s/%s] %s (%s:%d)\n    %s\n", strings.ToUpper(string(f.Action)), f.Severity, f.Title, f.File, f.Line, f.Reason)
			if f.Remediation != "" {
				fmt.Printf("    fix: %s\n", f.Remediation)
			}
		}
	}

	return findingsExitCode(rep.Findings)
}

func runRedact(args []string) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "emit JSON redaction report")
	if !parseOptions(fs, args) {
		return 2
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
		return 2
	}
	res := redact.Text(string(raw))
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	_, _ = io.WriteString(os.Stdout, res.Text)
	return 0
}

func runEval(args []string) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "emit JSON benchmark report")
	if !parseOptions(fs, args) {
		return 2
	}

	rep := redteam.Run()
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("fencectl Red-Team Security Benchmark (%d cases in %dµs, avg %.1f µs/case)\n", rep.TotalCases, rep.DurationUs, rep.AvgUsPerCase)
		fmt.Printf("  Attack Detection (TPR) : %.1f%% (%d/%d blocked)\n", rep.TruePositiveRate, rep.TruePositives, rep.AttackCases)
		fmt.Printf("  False Positive (FPR)   : %.1f%% (%d/%d benign flagged)\n\n", rep.FalsePositiveRate, rep.FalsePositives, rep.BenignCases)
		fmt.Printf("  %-20s %s\n", "CATEGORY", "PASS RATE")
		for _, cat := range rep.Categories {
			pct := 0.0
			if cat.Total > 0 {
				pct = float64(cat.Passed) / float64(cat.Total) * 100
			}
			fmt.Printf("  %-20s %2d/%-2d (%.0f%%)\n", cat.Category, cat.Passed, cat.Total, pct)
		}
		if len(rep.Failures) > 0 {
			fmt.Println("\nFailures:")
			for _, f := range rep.Failures {
				fmt.Printf("  - [%s] %s: %s\n", f.ID, f.Category, f.Input)
			}
		}
	}

	if len(rep.Failures) > 0 {
		return 1
	}
	return 0
}
