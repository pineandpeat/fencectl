package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Options configures OS-level kernel confinement for an executed command and all child processes.
type Options struct {
	WorkspaceRoot       string
	HomeDir             string
	TempDir             string
	NoNet               bool
	NoLocalhost         bool
	AllowHosts          []string
	EgressProxyAddr     string
	AllowReadExtra      []string
	AllowWriteExtra     []string
	DenyReadPaths       []string
	ProtectedWritePaths []string
}

// Result captures the execution outcome of a sandboxed command.
type Result struct {
	Backend  string `json:"backend"`
	ExitCode int    `json:"exit_code"`
}

// PreparedCommand holds a ready-to-start *exec.Cmd wrapped in the host OS kernel sandbox,
// together with its active backend name and an idempotent Cleanup hook (temp dirs + egress proxy).
type PreparedCommand struct {
	Cmd     *exec.Cmd
	Backend string
	Cleanup func()
}

// DefaultDenyReadSubpaths lists host credential vaults and sensitive directories blocked
// at the OS kernel level by default (preventing "reads-everything" sandbox bypasses).
var DefaultDenyReadSubpaths = []string{
	".ssh",
	".aws",
	".gnupg",
	".kube",
	".netrc",
	".npmrc",
	".pypirc",
	".config/gh",
	".config/gcloud",
	".azure",
	".docker/config.json",
	".fencectl",
	"Library/Keychains",
	"Library/Application Support/Google/Chrome",
	"Library/Application Support/Firefox",
}

// DefaultProtectedWorkspaceSubpaths lists security control files inside the workspace that
// sandboxed child processes may read (if needed) but NEVER overwrite.
var DefaultProtectedWorkspaceSubpaths = []string{
	".git/hooks",
	".git/config",
	".gitmodules",
	".gitattributes",
	".fencectl.yaml",
	".fencectl.lock",
	".fencectl.config.lock",
	".mcp.json",
	"mcp.json",
	".claude/settings.json",
	".claude/settings.local.json",
	".claude/hooks.json",
	".codex/hooks.json",
	".codex/config.toml",
	".gemini/settings.json",
	".agents/hooks.json",
	".cursor/hooks.json",
	".cursor/mcp.json",
	".vscode/settings.json",
	".vscode/tasks.json",
	".vscode/mcp.json",
	".roo/mcp.json",
	".pi/extensions",
}

// Normalize resolves absolute real paths (evaluating macOS symlinks like /var -> /private/var)
// and populates hardened default deny-read and protected-write sets.
func Normalize(opts Options) (Options, error) {
	out := opts
	if strings.TrimSpace(out.WorkspaceRoot) == "" {
		wd, err := os.Getwd()
		if err != nil {
			return out, fmt.Errorf("resolve cwd: %w", err)
		}
		out.WorkspaceRoot = wd
	}
	absWS, err := resolveRealPath(out.WorkspaceRoot)
	if err != nil {
		return out, fmt.Errorf("resolve workspace_root %q: %w", out.WorkspaceRoot, err)
	}
	out.WorkspaceRoot = absWS

	if strings.TrimSpace(out.HomeDir) == "" {
		home, _ := os.UserHomeDir()
		out.HomeDir = home
	}
	if out.HomeDir != "" {
		if realHome, err := resolveRealPath(out.HomeDir); err == nil {
			out.HomeDir = realHome
		}
	}

	if len(out.DenyReadPaths) == 0 && out.HomeDir != "" {
		for _, rel := range DefaultDenyReadSubpaths {
			out.DenyReadPaths = append(out.DenyReadPaths, joinPreservingStyle(out.HomeDir, rel))
		}
	} else {
		var resolved []string
		for _, p := range out.DenyReadPaths {
			resolved = append(resolved, expandAndClean(p, out.HomeDir))
		}
		out.DenyReadPaths = resolved
	}

	if len(out.ProtectedWritePaths) == 0 {
		for _, rel := range DefaultProtectedWorkspaceSubpaths {
			out.ProtectedWritePaths = append(out.ProtectedWritePaths, joinPreservingStyle(out.WorkspaceRoot, rel))
		}
	}

	return out, nil
}

// BackendName reports which OS kernel sandbox backend is active on the current host.
func BackendName() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos-seatbelt"
	case "linux":
		return detectLinuxBackend()
	default:
		return "unsupported-" + runtime.GOOS
	}
}

// PrepareCommand normalizes options, starts any domain-allowlist egress proxy,
// and builds a ready-to-start sandboxed *exec.Cmd usable by both CLI runs and MCP stdio proxies.
// Callers must invoke Cleanup() once the process finishes or if Start() fails.
func PrepareCommand(ctx context.Context, opts Options, argv []string) (*PreparedCommand, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("sandbox: missing command")
	}
	norm, err := Normalize(opts)
	if err != nil {
		return nil, err
	}

	var cleanups []func()
	runCleanups := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			if cleanups[i] != nil {
				cleanups[i]()
			}
		}
		cleanups = nil
	}

	if len(norm.AllowHosts) > 0 {
		ep := &EgressProxy{AllowedHosts: norm.AllowHosts}
		addr, pErr := ep.Start()
		if pErr != nil {
			return nil, pErr
		}
		cleanups = append(cleanups, func() { _ = ep.Close() })
		norm.EgressProxyAddr = addr
		if runtime.GOOS == "darwin" {
			// Combine kernel raw-outbound denial with loopback proxy so only allowlisted domains pass.
			norm.NoNet = true
			norm.NoLocalhost = false
		}
	}

	prep, err := preparePlatform(ctx, norm, argv)
	if err != nil {
		runCleanups()
		return nil, err
	}
	if prep.Cleanup != nil {
		cleanups = append(cleanups, prep.Cleanup)
	}
	prep.Cleanup = runCleanups
	return prep, nil
}

// Run executes `argv` inside the native OS kernel sandbox, streaming stdin/stdout/stderr.
func Run(ctx context.Context, opts Options, argv []string, stdin io.Reader, stdout, stderr io.Writer) (Result, error) {
	prep, err := PrepareCommand(ctx, opts, argv)
	if err != nil {
		return Result{Backend: BackendName(), ExitCode: 2}, err
	}
	defer prep.Cleanup()

	prep.Cmd.Stdin = stdin
	prep.Cmd.Stdout = stdout
	prep.Cmd.Stderr = stderr

	err = prep.Cmd.Run()
	if err == nil {
		return Result{Backend: prep.Backend, ExitCode: 0}, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return Result{Backend: prep.Backend, ExitCode: exitErr.ExitCode()}, nil
	}
	return Result{Backend: prep.Backend, ExitCode: 1}, err
}

// RunCaptured executes `argv` inside the sandbox and returns captured stdout/stderr bytes.
func RunCaptured(ctx context.Context, opts Options, argv []string) (Result, string, string, error) {
	var outBuf, errBuf bytes.Buffer
	res, err := Run(ctx, opts, argv, nil, &outBuf, &errBuf)
	return res, outBuf.String(), errBuf.String(), err
}

func resolveRealPath(p string) (string, error) {
	if runtime.GOOS == "windows" && strings.HasPrefix(p, "/") {
		return p, nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	return abs, nil
}

func joinPreservingStyle(base, rel string) string {
	if strings.HasPrefix(base, "/") {
		return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(rel, "/")
	}
	return filepath.Join(base, rel)
}

func expandAndClean(p, home string) string {
	trimmed := strings.TrimSpace(p)
	if strings.HasPrefix(trimmed, "~/") && home != "" {
		trimmed = filepath.Join(home, trimmed[2:])
	}
	if abs, err := resolveRealPath(trimmed); err == nil {
		return abs
	}
	return filepath.Clean(trimmed)
}

// buildSandboxEnv scopes TMPDIR to the isolated per-run temp directory, strips
// high-risk socket/loader hijack variables (SSH_AUTH_SOCK, DOCKER_HOST, LD_PRELOAD,
// DYLD_INSERT_LIBRARIES, BASH_ENV, PROMPT_COMMAND), and when noNet is enabled strips
// proxy variables so sandboxed processes cannot bounce traffic through localhost proxies.
func buildSandboxEnv(base []string, tempDir string, noNet bool, proxyAddr string) []string {
	out := make([]string, 0, len(base)+8)
	scrubProxy := noNet || proxyAddr != ""
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		uk := strings.ToUpper(k)
		if uk == "TMPDIR" || uk == "TEMP" || uk == "TMP" ||
			uk == "SSH_AUTH_SOCK" || uk == "DOCKER_HOST" || uk == "CONTAINER_HOST" ||
			uk == "LD_PRELOAD" || uk == "DYLD_INSERT_LIBRARIES" ||
			uk == "BASH_ENV" || uk == "PROMPT_COMMAND" {
			continue
		}
		if scrubProxy && (uk == "HTTP_PROXY" || uk == "HTTPS_PROXY" || uk == "ALL_PROXY" || uk == "NO_PROXY" || uk == "FTP_PROXY") {
			continue
		}
		out = append(out, kv)
	}
	if tempDir != "" {
		out = append(out, "TMPDIR="+tempDir, "TEMP="+tempDir, "TMP="+tempDir)
	}
	if proxyAddr != "" {
		proxyURL := "http://" + proxyAddr
		out = append(out,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"all_proxy="+proxyURL,
		)
	}
	return out
}
