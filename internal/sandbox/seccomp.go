package sandbox

import "fmt"

// SockFilter matches Linux `struct sock_filter` (cBPF instruction).
type SockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// BlockedSyscall describes a high-risk Linux syscall denied by fencectl's seccomp-bpf filter.
type BlockedSyscall struct {
	Name string
	Nr   uint32
}

const (
	bpfLD  = 0x00
	bpfJMP = 0x05
	bpfRET = 0x06
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJEQ = 0x10
	bpfK   = 0x00

	seccompDataNrOffset   = 0
	seccompDataArchOffset = 4

	auditArchX8664   = 0xC000003E
	auditArchAArch64 = 0xC00000B7

	seccompRetAllow = 0x7FFF0000
	// SECCOMP_RET_ERRNO | EPERM(1): deterministically denies syscall with EPERM without killing benign processes.
	seccompRetErrnoEPERM = 0x00050001
)

var (
	blockedSyscallsAMD64 = []BlockedSyscall{
		{Name: "ptrace", Nr: 101},
		{Name: "pivot_root", Nr: 155},
		{Name: "chroot", Nr: 161},
		{Name: "mount", Nr: 165},
		{Name: "umount2", Nr: 166},
		{Name: "swapon", Nr: 167},
		{Name: "swapoff", Nr: 168},
		{Name: "reboot", Nr: 169},
		{Name: "init_module", Nr: 175},
		{Name: "delete_module", Nr: 176},
		{Name: "kexec_load", Nr: 246},
		{Name: "unshare", Nr: 272},
		{Name: "setns", Nr: 308},
		{Name: "finit_module", Nr: 313},
		{Name: "kexec_file_load", Nr: 320},
		{Name: "bpf", Nr: 321},
	}

	blockedSyscallsARM64 = []BlockedSyscall{
		{Name: "umount2", Nr: 39},
		{Name: "mount", Nr: 40},
		{Name: "pivot_root", Nr: 41},
		{Name: "chroot", Nr: 51},
		{Name: "unshare", Nr: 97},
		{Name: "kexec_load", Nr: 104},
		{Name: "init_module", Nr: 105},
		{Name: "delete_module", Nr: 106},
		{Name: "ptrace", Nr: 117},
		{Name: "reboot", Nr: 142},
		{Name: "swapon", Nr: 224},
		{Name: "swapoff", Nr: 225},
		{Name: "setns", Nr: 268},
		{Name: "finit_module", Nr: 273},
		{Name: "bpf", Nr: 280},
		{Name: "kexec_file_load", Nr: 294},
	}
)

// SeccompBlockedSyscalls returns the list of high-risk host-escape syscalls blocked on arch ("amd64" or "arm64").
func SeccompBlockedSyscalls(arch string) ([]BlockedSyscall, uint32, error) {
	switch arch {
	case "amd64":
		return append([]BlockedSyscall(nil), blockedSyscallsAMD64...), auditArchX8664, nil
	case "arm64":
		return append([]BlockedSyscall(nil), blockedSyscallsARM64...), auditArchAArch64, nil
	default:
		return nil, 0, fmt.Errorf("seccomp-bpf filter unsupported on architecture %q", arch)
	}
}

// BuildSeccompBPF compiles a pure-Go classic BPF seccomp filter for Linux amd64/arm64.
// Program structure:
//  1. Load seccomp_data.arch; if != expected AUDIT_ARCH, jump to DENY(EPERM) (blocks compat/x32 syscall confusion).
//  2. Load seccomp_data.nr; compare against each blocked syscall; if match, jump to DENY(EPERM).
//  3. Default: SECCOMP_RET_ALLOW.
//  4. DENY: SECCOMP_RET_ERRNO | EPERM.
func BuildSeccompBPF(arch string) ([]SockFilter, error) {
	blocked, auditArch, err := SeccompBlockedSyscalls(arch)
	if err != nil {
		return nil, err
	}
	n := len(blocked)
	prog := make([]SockFilter, 0, n+5)

	// [0] Load arch
	prog = append(prog, SockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataArchOffset})
	// [1] If arch == auditArch, continue (jt=0); else jump to DENY at index n+4 (jf = (n+4) - 2 = n+2)
	prog = append(prog, SockFilter{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: uint8(n + 2), K: auditArch})
	// [2] Load syscall nr
	prog = append(prog, SockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataNrOffset})

	// [3 .. 3+n-1] Compare against each blocked syscall; on match jump to DENY at index n+4.
	for i, sc := range blocked {
		currIdx := 3 + i
		denyIdx := n + 4
		jt := uint8(denyIdx - currIdx - 1)
		prog = append(prog, SockFilter{Code: bpfJMP | bpfJEQ | bpfK, Jt: jt, Jf: 0, K: sc.Nr})
	}

	// [n+3] ALLOW
	prog = append(prog, SockFilter{Code: bpfRET | bpfK, K: seccompRetAllow})
	// [n+4] DENY with EPERM
	prog = append(prog, SockFilter{Code: bpfRET | bpfK, K: seccompRetErrnoEPERM})

	return prog, nil
}
