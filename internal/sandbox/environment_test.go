package sandbox

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pineandpeat/fencectl/internal/secretbroker"
)

func TestWorkspaceRealPathsAndExplicitOverrides(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	for _, dir := range []string{"private", "output", "input"} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	opts, err := Normalize(Options{HomeDir: home, DenyReadPaths: []string{" ~/private "}, AllowReadExtra: []string{"", "~/input"}, AllowWriteExtra: []string{"~/output", ""}, NoNet: true, NoLocalhost: true})
	if err != nil {
		t.Fatal(err)
	}
	here, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	if opts.WorkspaceRoot != here || opts.HomeDir != here || !slices.Equal(opts.DenyReadPaths, []string{filepath.Join(here, "private")}) {
		t.Fatalf("wrong roots %#v", opts)
	}
	if !slices.Contains(opts.ProtectedWritePaths, filepath.Join(here, ".git", "hooks")) {
		t.Fatal("workspace control missing")
	}
	opts.DenyReadPaths = append(opts.DenyReadPaths, "", here+"/./private")
	opts.ProtectedWritePaths = append(opts.ProtectedWritePaths, "")
	t.Setenv("SSH_AUTH_SOCK", `/test/socket"name`)
	sb := BuildSeatbeltProfile(opts)
	for _, want := range []string{`socket\"name`, "output", "input", "private", "(deny network-outbound)"} {
		if !strings.Contains(sb, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(sb, "localhost:") {
		t.Fatal("localhost override enabled")
	}
	if joinPreservingStyle("/workspace/", "/relative") != "/workspace/relative" || joinPreservingStyle("a", "b") != filepath.Join("a", "b") {
		t.Fatal("join changed style")
	}
}

func TestSandboxEnvironmentAndBrokerLifecycle(t *testing.T) {
	sess, err := secretbroker.NewSession([]secretbroker.Entry{{Name: "service", EnvVar: "SERVICE", Value: "fictional", AllowedHosts: []string{"test.invalid"}}})
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"service=stale", "FENCECTL_BROKER_URL=stale", "HTTP_PROXY=stale", "NO_PROXY=stale", "tmpdir=stale", "SSH_AUTH_SOCK=stale", "BASH_ENV=stale", "KEEP=ok", "malformed"}
	opts := Options{WorkspaceRoot: t.TempDir(), HomeDir: t.TempDir(), AllowHosts: []string{"BASE.invalid", ""}, SecretBroker: sess}
	if !slices.Equal(mergeHostsUnique(opts.AllowHosts, []string{"base.invalid", " test.invalid "}), []string{"base.invalid", "test.invalid"}) {
		t.Fatal("unexpected host union")
	}
	local := opts
	local.EgressProxyAddr = "127.0.0.1:1"
	env := buildSandboxEnv(base, local, "scratch")
	if strings.Contains(strings.Join(env, "\n"), "stale") || slices.Contains(env, "malformed") {
		t.Fatal("inherited unsafe values")
	}
	for _, want := range []string{"SERVICE=" + sess.EnvOverrides()["SERVICE"], "FENCECTL_BROKER_URL=http://127.0.0.1:1", "TEMP=scratch", "KEEP=ok", "https_proxy=http://127.0.0.1:1"} {
		if !slices.Contains(env, want) {
			t.Errorf("missing %s", want)
		}
	}
	if e := buildSandboxEnv([]string{"NO_PROXY=stale"}, Options{NoNet: true}, ""); len(e) != 0 {
		t.Fatal("inherited proxy exemption")
	}
	res, out, diag, err := RunCaptured(context.Background(), opts, nil)
	if res.ExitCode != 2 || err == nil || out != "" || diag != "" {
		t.Fatal("missing command not rejected")
	}
	prep, err := PrepareCommand(context.Background(), opts, []string{"git", "--version"})
	if err != nil {
		if strings.HasPrefix(BackendName(), "unsupported") || strings.Contains(err.Error(), "requires bubblewrap") {
			t.Log(err)
			return
		}
		t.Fatal(err)
	}
	defer prep.Cleanup()
	addr := ""
	for _, entry := range prep.Cmd.Env {
		if strings.HasPrefix(entry, "FENCECTL_BROKER_URL=http://") {
			addr = strings.TrimPrefix(entry, "FENCECTL_BROKER_URL=http://")
		}
	}
	if addr == "" || prep.Backend != BackendName() {
		t.Fatal("missing broker or inconsistent platform")
	}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	prep.Cleanup()
	if c, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
		c.Close()
		t.Fatal("broker leaked after cleanup")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, _, _, err = RunCaptured(ctx, opts, []string{"git", "--version"})
	if err == nil || res.ExitCode != 1 {
		t.Fatalf("cancelled start exit=%d err=%v", res.ExitCode, err)
	}
}
