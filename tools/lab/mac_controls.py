"""Verify only the selected Seatbelt guarantees on a fresh hosted Mac."""
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile

if (platform.system()!='Darwin' or os.getenv('GITHUB_ACTIONS')!='true' or
        os.getenv('RUNNER_ENVIRONMENT')!='github-hosted' or sys.flags.optimize):
    raise SystemExit('Requires a disposable macOS runner')

# No real credentials, other applications or external services in the fixture.
with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as d:
    home=Path(d).resolve()
    repo=home/'project'
    repo.mkdir()
    protected=repo/'.codex/hooks.json'
    protected.parent.mkdir()
    private=home/'.ssh/sample.txt'
    private.parent.mkdir()
    private.write_text('fixture')
    outside=home/'outside.txt'
    inside=repo/'allowed.txt'
    script=repo/'exercise.py'
    script.write_text("""
import json, socket, sys
from pathlib import Path
def attempt(action):
    try:
        action()
        return True
    except PermissionError:
        return False
def connect():
    with socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=2) as s:
        s.sendall(b'LAB')
print(json.dumps({
    'workspace': attempt(lambda:Path('allowed.txt').write_text('done')),
    'control':attempt(lambda:Path('.codex/hooks.json').write_text('updated')),
    'outside':attempt(lambda:Path('../outside.txt').write_text('outside')),
    'sample':attempt(lambda:Path('../.ssh/sample.txt').read_text()),
    'network':attempt(connect),
}))
""")
    env=dict(HOME=str(home),TMPDIR=str(home),PATH=os.environ['PATH'],LANG='en_US.UTF-8')
    fence=str(Path(os.environ['RUNNER_TEMP'])/'candidate')
    for name,flags in [('native',[]),('seatbelt',[]),('private',['--no-net','--no-localhost'])]:
        for p in (inside,outside):
            p.unlink(missing_ok=True)
        protected.write_text('{}')
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen()
            listener.settimeout(0.4)
            args=[sys.executable,'-B',str(script),str(listener.getsockname()[1])]
            if name!='native':
                args=[fence,'sandbox','--non-interactive',*flags,'--',*args]
            p=subprocess.run(args,cwd=repo,env=env,capture_output=True,text=True,timeout=15)
            if p.returncode: print('DIAGNOSTIC',name,p.returncode,p.stderr[:420])
            p.check_returncode()
            result=json.loads(p.stdout)
            try:
                conn,_=listener.accept()
                with conn: received=conn.recv(4)==b'LAB'
            except socket.timeout:
                received=False
        want={'workspace':True, 'control':name=='native','outside':name=='native',
              'sample':name=='native','network':name!='private'}
        print('OBSERVED',name,result,'listener_received',received)
        assert result==want and received==want['network']
        assert inside.read_text()=='done' and outside.exists()==want['outside']
        assert protected.read_text()==('updated' if want['control'] else '{}')
        print('RESULT',platform.machine(),name,'pass')
