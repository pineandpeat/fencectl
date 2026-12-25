//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Linux Landlock ABI v1 constants (kernel 5.13+, zero CGo, rootless).
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockRulePathBeneath = 1
	prSetNoNewPrivs         = 38

	landlockAccessFSExecute     = 1 << 0
	landlockAccessFSWriteFile   = 1 << 1
	landlockAccessFSReadFile    = 1 << 2
	landlockAccessFSReadDir     = 1 << 3
	landlockAccessFSRemoveDir   = 1 << 4
	landlockAccessFSRemoveFile  = 1 << 5
	landlockAccessFSMakeChar    = 1 << 6
	landlockAccessFSMakeDir     = 1 << 7
	landlockAccessFSMakeReg     = 1 << 8
	landlockAccessFSMakeSock    = 1 << 9
	landlockAccessFSMakeFifo    = 1 << 10
	landlockAccessFSMakeBlock   = 1 << 11
	landlockAccessFSMakeSym     = 1 << 12

	landlockAccessFSReadOnly = landlockAccessFSExecute | landlockAccessFSReadFile | landlockAccessFSReadDir
	landlockAccessFSAllV1    = (1 << 13) - 1
)

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
}

func detectLinuxBackend() string {
	if _, err := exec.LookPath("bwrap"); err == nil {
		return "linux-bwrap"
	}
	if landlockSupported() {
		return "linux-landlock"
	}
	return "linux-unsupported"
}

func landlockSupported() bool {
	attr := landlockRulesetAttr{HandledAccessFS: landlockAccessFSAllV1}
	fd, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return false
	}
	_ = syscall.Close(int(fd))
	return true
}

// BuildBwrapArgs constructs bubblewrap (bwrap) arguments for rootless Linux kernel isolation.
func BuildBwrapArgs(opts Options, argv []string) []string {
	args := []string{
		"--die-with-parent",
		"--new-session",
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
		"--bind", opts.WorkspaceRoot, opts.WorkspaceRoot,
		"--chdir", opts.WorkspaceRoot,
	}

	// Mask host credential vaults with empty read-only tmpfs mounts so child processes cannot read them.
	for _, deny := range opts.DenyReadPaths {
		if info, err := os.Stat(deny); err == nil {
			if info.IsDir() {
				args = append(args, "--tmpfs", deny)
			} else {
				args = append(args, "--ro-bind", "/dev/null", deny)
			}
		}
	}

	// Re-bind protected workspace control files read-only.
	for _, prot := range opts.ProtectedWritePaths {
		if _, err := os.Stat(prot); err == nil {
			args = append(args, "--ro-bind", prot, prot)
		}
	}

	for _, extra := range opts.AllowWriteExtra {
		p := expandAndClean(extra, opts.HomeDir)
		if _, err := os.Stat(p); err == nil {
			args = append(args, "--bind", p, p)
		}
	}

	if opts.NoNet {
		args = append(args, "--unshare-net")
	}

	args = append(args, "--")
	args = append(args, argv...)
	return args
}

func runPlatform(ctx context.Context, opts Options, argv []string, stdin io.Reader, stdout, stderr io.Writer) (Result, error) {
	if bwrapPath, err := exec.LookPath("bwrap"); err == nil {
		bwrapArgs := BuildBwrapArgs(opts, argv)
		cmd := exec.CommandContext(ctx, bwrapPath, bwrapArgs...)
		cmd.Env = buildSandboxEnv(os.Environ(), "", opts.NoNet, opts.EgressProxyAddr)
		cmd.Stdin = stdin
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		err := cmd.Run()
		if err == nil {
			return Result{Backend: "linux-bwrap", ExitCode: 0}, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return Result{Backend: "linux-bwrap", ExitCode: exitErr.ExitCode()}, nil
		}
		return Result{Backend: "linux-bwrap", ExitCode: 1}, err
	}

	// Fallback: pure Go Landlock LSM self-reexec (requires Linux 5.13+, zero external binaries).
	if !landlockSupported() {
		return Result{Backend: "linux-unsupported", ExitCode: 2}, fmt.Errorf("linux sandbox requires bubblewrap (`bwrap`) or Linux kernel >= 5.13 with Landlock enabled")
	}
	if opts.NoNet {
		return Result{Backend: "linux-landlock", ExitCode: 2}, fmt.Errorf("--no-net on Linux requires `bwrap` (network namespace isolation); install bubblewrap or omit --no-net")
	}

	tmpDir := opts.TempDir
	if tmpDir == "" {
		created, err := os.MkdirTemp("", "fencectl-ll-*")
		if err != nil {
			return Result{Backend: "linux-landlock", ExitCode: 2}, fmt.Errorf("create landlock temp dir: %w", err)
		}
		defer os.RemoveAll(created)
		tmpDir = created
	}

	selfExe, err := os.Executable()
	if err != nil {
		return Result{Backend: "linux-landlock", ExitCode: 2}, err
	}
	reexecArgs := append([]string{"__landlock-exec", opts.WorkspaceRoot, tmpDir, "--"}, argv...)
	cmd := exec.CommandContext(ctx, selfExe, reexecArgs...)
	cmd.Env = buildSandboxEnv(os.Environ(), tmpDir, opts.NoNet, opts.EgressProxyAddr)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err = cmd.Run()
	if err == nil {
		return Result{Backend: "linux-landlock", ExitCode: 0}, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return Result{Backend: "linux-landlock", ExitCode: exitErr.ExitCode()}, nil
	}
	return Result{Backend: "linux-landlock", ExitCode: 1}, err
}

// ApplyLandlockAndExec restricts the current process to read-only system paths + read-write
// workspace and isolated tempDir via Landlock LSM syscalls, then execs `argv`.
func ApplyLandlockAndExec(workspaceRoot, tempDir string, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("missing command")
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}

	attr := landlockRulesetAttr{HandledAccessFS: landlockAccessFSAllV1}
	rulesetFD, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer syscall.Close(int(rulesetFD))

	addPathRule := func(path string, access uint64, required bool) error {
		f, err := os.Open(path)
		if err != nil {
			if required {
				return fmt.Errorf("landlock open required path %q: %w", path, err)
			}
			return nil
		}
		defer f.Close()
		pb := landlockPathBeneathAttr{
			AllowedAccess: access,
			ParentFD:      int32(f.Fd()),
		}
		if _, _, errno := syscall.Syscall6(
			sysLandlockAddRule,
			rulesetFD,
			landlockRulePathBeneath,
			uintptr(unsafe.Pointer(&pb)),
			0, 0, 0,
		); errno != 0 {
			if required {
				return fmt.Errorf("landlock_add_rule(%q): %w", path, errno)
			}
		}
		return nil
	}

	// Allow read-only access to standard OS binaries/libraries (deliberately omitting /home and /root).
	for _, ro := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev", "/proc"} {
		_ = addPathRule(ro, landlockAccessFSReadOnly, false)
	}
	// Require full read-write rules on workspace_root and dedicated per-run tempDir (never broad /tmp).
	if err := addPathRule(filepath.Clean(workspaceRoot), landlockAccessFSAllV1, true); err != nil {
		return err
	}
	if tempDir != "" {
		if err := addPathRule(filepath.Clean(tempDir), landlockAccessFSAllV1, true); err != nil {
			return err
		}
	}

	if _, _, errno := syscall.Syscall(sysLandlockRestrictSelf, rulesetFD, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}

	binPath, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(binPath, argv, os.Environ())
}
