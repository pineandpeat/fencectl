//go:build linux

package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Match the CLI's child dispatch. ApplyLandlockAndExec permanently changes
// the caller and may only be run in this disposable subprocess, never in m.Run.
func TestMain(m *testing.M) {
	a := os.Args
	if len(a) >= 6 && a[1] == "__landlock-exec" && a[4] == "--" {
		if err := ApplyLandlockAndExec(a[2], a[3], a[5:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(125)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestBwrapMountsAndPreparedArguments(t *testing.T) {
	ws := t.TempDir()
	key := filepath.Join(ws, "private")
	if err := os.WriteFile(key, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctrl := t.TempDir()
	extra := t.TempDir()
	missing := filepath.Join(ws, "missing")
	opts := Options{WorkspaceRoot: ws, DenyReadPaths: []string{dir, key, missing}, ProtectedWritePaths: []string{ctrl, missing}, AllowWriteExtra: []string{extra, missing}, NoNet: true}
	argv := []string{"/bin/echo", "two words"}
	args := BuildBwrapArgs(opts, argv)
	joined := strings.Join(args, "|")
	for _, part := range []string{"--tmpfs|" + dir, "--ro-bind|/dev/null|" + key, "--ro-bind|" + ctrl + "|" + ctrl, "--bind|" + extra + "|" + extra, "--unshare-net|--|/bin/echo|two words"} {
		if !strings.Contains(joined, part) {
			t.Fatalf("missing mount or argument %s", part)
		}
	}
	if slices.Contains(args, missing) {
		t.Fatal("missing location bound")
	}
	bin := t.TempDir()
	// Only resolve the command and inspect its arguments. Never execute this stub.
	if err := os.WriteFile(filepath.Join(bin, "bwrap"), []byte("#!/bin/sh\nexit 125\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	prep, err := PrepareCommand(context.Background(), opts, argv)
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Cleanup()
	if prep.Backend != "linux-bwrap" || BackendName() != prep.Backend || !slices.Equal(prep.Cmd.Args[1:], args) {
		t.Fatal("incorrect prepared command")
	}
}

func TestLandlockPreparationAndChild(t *testing.T) {
	ws := t.TempDir()
	t.Chdir(ws)
	t.Setenv("PATH", t.TempDir())
	if err := ApplyLandlockAndExec("", "", nil); err == nil {
		t.Fatal("missing argv accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	argv := []string{"/bin/echo", "local"}
	opts := Options{WorkspaceRoot: ws, NoNet: true, AllowHosts: []string{"example.invalid"}}
	if prep, err := PrepareCommand(ctx, opts, argv); err == nil {
		prep.Cleanup()
		t.Fatal("Landlock cannot promise network isolation")
	}
	opts.NoNet = false
	opts.AllowHosts = nil
	if !landlockSupported() {
		if prep, err := PrepareCommand(ctx, opts, argv); err == nil {
			prep.Cleanup()
			t.Fatal("missing backend accepted")
		}
		return
	}
	prep, err := PrepareCommand(ctx, opts, argv)
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Cleanup()
	if prep.Backend != "linux-landlock" || !slices.Equal(prep.Cmd.Args[4:], append([]string{"--"}, argv...)) {
		t.Fatal("missing reexec boundary")
	}
	tmp := prep.Cmd.Args[3]
	if _, err := os.Stat(tmp); err != nil {
		t.Fatal(err)
	}
	prep.Cleanup()
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("orphaned temporary directory")
	}
	opts.TempDir = t.TempDir()
	for _, tc := range []struct {
		command []string
		code    int
		out     string
	}{{argv, 0, "local\n"}, {[]string{"/bin/false"}, 1, ""}} {
		res, out, diag, err := RunCaptured(ctx, opts, tc.command)
		if err != nil || res.ExitCode != tc.code || out != tc.out {
			t.Fatalf("exit=%d stdout=%q stderr=%q error=%v", res.ExitCode, out, diag, err)
		}
	}
	if _, err := os.Stat(opts.TempDir); err != nil {
		t.Fatal("caller-owned temp directory removed")
	}
}
