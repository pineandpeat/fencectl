//go:build windows

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

func detectLinuxBackend() string { return "none" }

var (
	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW     = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObj = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJob   = modKernel32.NewProc("AssignProcessToJobObject")
	procOpenProcess          = modKernel32.NewProc("OpenProcess")
	procCloseHandle          = modKernel32.NewProc("CloseHandle")
)

const (
	jobObjectBasicUIRestrictions    = 4
	jobObjectExtendedLimitInfoClass = 9

	jobObjectLimitActiveProcess = 0x00000008
	jobObjectLimitKillOnJobClose = 0x00002000

	// Restrict clipboard read/write, desktop switching, display changes, global atoms,
	// window handle access, and host shutdown calls from sandboxed processes.
	jobObjectUILimitAll = 0x000000FF

	processSetQuota  = 0x0100
	processTerminate = 0x0001
)

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type jobObjectBasicUIRestrictionsInfo struct {
	UIRestrictionsClass uint32
}

func preparePlatform(ctx context.Context, opts Options, argv []string) (*PreparedCommand, error) {
	if opts.NoNet && opts.EgressProxyAddr == "" {
		// On Windows without a WFP driver, route proxy-aware clients to a dead loopback port
		// in addition to scrubbing proxy env vars.
		opts.EgressProxyAddr = "127.0.0.1:0"
	}

	var tmpCleanup func()
	if opts.TempDir == "" {
		tmpDir, err := os.MkdirTemp("", "fencectl-win-sb-*")
		if err != nil {
			return nil, fmt.Errorf("create windows sandbox temp dir: %w", err)
		}
		opts.TempDir = tmpDir
		tmpCleanup = func() { _ = os.RemoveAll(tmpDir) }
	}

	jobHandle, _, callErr := procCreateJobObjectW.Call(0, 0)
	if jobHandle == 0 {
		if tmpCleanup != nil {
			tmpCleanup()
		}
		return nil, fmt.Errorf("CreateJobObjectW failed: %w", callErr)
	}

	extInfo := jobObjectExtendedLimitInfo{
		BasicLimitInformation: jobObjectBasicLimitInfo{
			LimitFlags:         jobObjectLimitKillOnJobClose | jobObjectLimitActiveProcess,
			ActiveProcessLimit: 64,
		},
	}
	r1, _, setErr := procSetInformationJobObj.Call(
		jobHandle,
		jobObjectExtendedLimitInfoClass,
		uintptr(unsafe.Pointer(&extInfo)),
		unsafe.Sizeof(extInfo),
	)
	if r1 == 0 {
		_, _, _ = procCloseHandle.Call(jobHandle)
		if tmpCleanup != nil {
			tmpCleanup()
		}
		return nil, fmt.Errorf("SetInformationJobObject(ExtendedLimit) failed: %w", setErr)
	}

	uiInfo := jobObjectBasicUIRestrictionsInfo{
		UIRestrictionsClass: jobObjectUILimitAll,
	}
	_, _, _ = procSetInformationJobObj.Call(
		jobHandle,
		jobObjectBasicUIRestrictions,
		uintptr(unsafe.Pointer(&uiInfo)),
		unsafe.Sizeof(uiInfo),
	)

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = opts.WorkspaceRoot
	cmd.Env = buildSandboxEnv(os.Environ(), opts, opts.TempDir)

	return &PreparedCommand{
		Cmd:     cmd,
		Backend: "windows-jobobject",
		PostStart: func(pid int) error {
			procHandle, _, openErr := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
			if procHandle == 0 {
				return fmt.Errorf("OpenProcess(%d) for job assignment failed: %w", pid, openErr)
			}
			defer procCloseHandle.Call(procHandle)
			ok, _, assignErr := procAssignProcessToJob.Call(jobHandle, procHandle)
			if ok == 0 {
				return fmt.Errorf("AssignProcessToJobObject(%d) failed: %w", pid, assignErr)
			}
			return nil
		},
		Cleanup: func() {
			// Closing the job handle terminates all descendant processes via KILL_ON_JOB_CLOSE.
			_, _, _ = procCloseHandle.Call(jobHandle)
			if tmpCleanup != nil {
				tmpCleanup()
			}
		},
	}, nil
}
