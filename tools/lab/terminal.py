"""Check approval and actual staging through a real POSIX terminal."""
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time

if (os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'
        or sys.flags.optimize):
    raise SystemExit('Use an ephemeral hosted VM with assertions enabled')
binary=str(Path(sys.argv[1]).resolve())


with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as home:
    root=Path(home)/'approval'
    root.mkdir()
    env=dict(HOME=home,PATH=os.environ['PATH'],LANG='C.UTF-8')

    def run(*args):
        return subprocess.check_output(args,cwd=root,env=env,stdin=subprocess.DEVNULL,
                                       text=True,timeout=10).strip()

    run('git','init','-q')
    (root/'.fencectl.yaml').write_text('default_action: confirm\n')
    target='reviewed.txt'
    (root/target).write_text('fixture\n')
    ledger=Path(home)/'.fencectl/audit.jsonl'
    cmd=[binary,'exec','--','git','add','--',target]

    def verify(index,allowed):
        rows=[json.loads(s) for s in ledger.read_text().splitlines()]
        assert len(rows)==index and rows[-1]['action']=='confirm'
        assert rows[-1]['disposition']==('proceed' if allowed else 'block')
        assert rows[-1].get('exit_code')==(0 if allowed else None)
        assert run('git','ls-files','--',target)==(target if allowed else '')
        if allowed:
            assert run('git','show',':'+target)=='fixture'

    # A pipe with an affirmative line must never supply human consent.
    p=subprocess.run(cmd,cwd=root,env=env,input=b'yes\n',capture_output=True,timeout=10)
    assert p.returncode==11 and b'Proceed anyway?' not in p.stderr
    verify(1,False)
    print('RESULT approval piped yes refused, index untouched')
    for index,(label,answer) in enumerate([('default',b'\n'),('decline',b'n\n'),('consent',b'y\n')],2):
        master,slave=pty.openpty()
        try:
            with subprocess.Popen(cmd,cwd=root,env=env,stdin=slave,stdout=slave,stderr=slave) as child:
                try:
                    deadline=time.monotonic()+8
                    out=b''
                    while b'Proceed anyway? [y/N]' not in out:
                        if time.monotonic()>deadline or child.poll() is not None:
                            raise RuntimeError('Expected terminal approval prompt')
                        if select.select([master],[],[],0.25)[0]:
                            out+=os.read(master,4096)
                    assert run('git','ls-files','--',target)==''
                    os.write(master,answer)
                    assert child.wait(timeout=10)==(0 if label=='consent' else 11)
                finally:
                    if child.poll() is None:
                        child.kill()
        finally:
            os.close(master)
            os.close(slave)
        verify(index,label=='consent')
        print('RESULT approval',label,'index and ledger matched')
    run(binary,'verify')
    from review_approval import exercise
    policy = root / '.fencectl.yaml'
    policy.write_bytes(b'review_edits: true\n')
    exercise(binary, root, env, ledger, policy, full=True)
