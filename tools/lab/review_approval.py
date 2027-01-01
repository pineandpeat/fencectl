"""Exercise a disposable operator terminal. Never reuse a client or human terminal."""
import json
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import sys
import time


def exercise(binary, root, env, ledger, policy, *, full=False):
    if (os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"
            or sys.flags.optimize):
        raise SystemExit("Use an ephemeral hosted VM with assertions enabled")
    assert policy.read_bytes() == b"review_edits: true\n"
    target = root / "operator-note.txt"
    draft = root / "operator-draft.txt"
    assert not target.exists() and not draft.exists()
    old, new = b"head\noperator-before\nend\n", b"head\noperator-after\nend\n"
    target.write_bytes(old)
    target.chmod(0o640)
    draft.write_bytes(new)
    cmd = [binary, "review", "--apply", "--from", draft.name, target.name]

    def run(*args):
        return subprocess.run(args, cwd=root, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=10)

    def index():
        p = run("git", "ls-files", "--stage", "-z")
        p.check_returncode()
        return p.stdout

    def blocked():
        p = run(binary, "check", "--json", "touch " + target.name)
        assert p.returncode == 10
        assert any(f["rule_id"] == "role/readonly-write-blocked"
                   for f in json.loads(p.stdout)["findings"])

    blocked()
    initial_index = index()
    start = len(ledger.read_bytes().splitlines()) if ledger.exists() else 0
    saved_answer = None
    cases = ["decline", "replay", "stale-target", "stale-draft", "stale-policy", "consent"] if full else ["consent"]
    for case in cases:
        master, slave = pty.openpty()
        try:
            with subprocess.Popen(cmd, cwd=root, env=env, stdin=slave, stdout=slave, stderr=slave) as child:
                try:
                    deadline = time.monotonic() + 10
                    out = b""
                    while b"press Enter to cancel: " not in out:
                        if time.monotonic() > deadline or child.poll() is not None or len(out) > 20000:
                            raise RuntimeError("Expected a bounded review and approval prompt")
                        if select.select([master], [], [], 0.25)[0]:
                            out += os.read(master, 4096)
                    assert b'- 2 "operator-before\\n"' in out and b'+ 2 "operator-after\\n"' in out
                    assert target.name.encode() in out and draft.name.encode() in out
                    assert target.read_bytes() == old and index() == initial_index
                    answers = re.findall(rb'Type "(apply [A-Z2-7]{8})"', out)
                    assert len(answers) == 1 and saved_answer != answers[0]
                    answer = answers[0]
                    if case == "decline":
                        saved_answer, answer = answer, b""
                    elif case == "replay":
                        answer = saved_answer
                    elif case == "stale-target":
                        target.write_bytes(b"independent edit\n")
                    elif case == "stale-draft":
                        draft.write_bytes(b"unseen proposal\n")
                    elif case == "stale-policy":
                        policy.write_bytes(b"review_edits: true\nrole: reviewer\n")
                    os.write(master, answer + b"\n")
                    code = child.wait(timeout=10)
                    expected = 0 if case == "consent" else 10 if case.startswith("stale-") else 11
                    assert code == expected, (case, code)
                finally:
                    if child.poll() is None:
                        child.kill()
        finally:
            os.close(master)
            os.close(slave)
        assert target.read_bytes() == (b"independent edit\n" if case == "stale-target"
                                       else new if case == "consent" else old)
        assert draft.read_bytes() == (b"unseen proposal\n" if case == "stale-draft" else new)
        assert target.stat().st_mode & 0o777 == 0o640
        assert index() == initial_index and not list(root.glob(".fencectl-review-*"))
        if case == "stale-target":
            target.write_bytes(old)
        if case == "stale-draft":
            draft.write_bytes(new)
        if case == "stale-policy":
            policy.write_bytes(b"review_edits: true\n")
        assert policy.read_bytes() == b"review_edits: true\n"
        blocked()
        entries = [json.loads(line) for line in ledger.read_bytes().splitlines()[start:]]
        if case != "consent":
            assert not entries
        else:
            assert [e["source"] for e in entries] == ["cli:review:approved", "cli:review:applied"]
            assert all(not e.get("command") for e in entries) and entries[1]["exit_code"] == 0
            assert not any(value in json.dumps(entries) for value in
                           (target.name, draft.name, "operator-before", "operator-after", answer.decode()))
            run(binary, "verify").check_returncode()
        print("RESULT review", case, "files, permissions, Git index, policy and audit matched")
    target.unlink()
    draft.unlink()
