package sandbox

import "testing"

func TestBuildSeccompBPFAMD64AndARM64(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		prog, err := BuildSeccompBPF(arch)
		if err != nil {
			t.Fatalf("BuildSeccompBPF(%s): %v", arch, err)
		}
		blocked, auditArch, err := SeccompBlockedSyscalls(arch)
		if err != nil {
			t.Fatal(err)
		}
		if len(prog) != len(blocked)+5 {
			t.Fatalf("%s: expected %d BPF instructions, got %d", arch, len(blocked)+5, len(prog))
		}
		if prog[1].K != auditArch {
			t.Fatalf("%s: expected audit arch 0x%x, got 0x%x", arch, auditArch, prog[1].K)
		}
		if prog[len(prog)-2].K != seccompRetAllow || prog[len(prog)-1].K != seccompRetErrnoEPERM {
			t.Fatalf("%s: invalid allow/deny tail instructions: %+v %+v", arch, prog[len(prog)-2], prog[len(prog)-1])
		}
		// Verify every jump offset lands cleanly inside the program (index len(prog)-1 = DENY).
		denyIdx := len(prog) - 1
		if 1+1+int(prog[1].Jf) != denyIdx {
			t.Fatalf("%s: arch mismatch Jf does not land on DENY", arch)
		}
		for i := 0; i < len(blocked); i++ {
			idx := 3 + i
			if idx+1+int(prog[idx].Jt) != denyIdx {
				t.Fatalf("%s: syscall %s Jt does not land on DENY", arch, blocked[i].Name)
			}
		}
	}

	if _, err := BuildSeccompBPF("mips64"); err == nil {
		t.Fatal("expected unsupported arch to return error")
	}
}
