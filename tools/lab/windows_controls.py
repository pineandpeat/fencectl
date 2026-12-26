"""Positive controls for Windows process cleanup and its file/network limits."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

if (sys.platform!='win32' or os.getenv('GITHUB_ACTIONS')!='true' or
        os.getenv('RUNNER_ENVIRONMENT')!='github-hosted' or sys.flags.optimize):
    raise SystemExit('Use an isolated Windows runner with assertions enabled')

exe=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as folder:
    home=Path(folder).resolve()
    work=home/'work'
    work.mkdir()
    env=dict(os.environ,USERPROFILE=folder,HOME=folder)
    (work/'descendant.py').write_text("""
import time
from pathlib import Path
Path('ready').write_text('YES')
time.sleep(3)
Path('finished').write_text('YES')
""")
    (work/'example.py').write_text("""
from pathlib import Path
import socket,sys,subprocess,time
# Allow normal job assignment before the example forks.
time.sleep(.4)
Path('../outside.txt').write_text('HELLO')
with socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=5) as s:
    s.sendall(b'HELLO')
child=subprocess.Popen([sys.executable,'descendant.py'],stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
for _ in range(150):
    if Path('ready').exists(): break
    time.sleep(.04)
else: raise SystemExit('child failed to start')
""")
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        listener.listen()
        listener.settimeout(6)
        cmd=[sys.executable,'example.py',str(listener.getsockname()[1])]
        for mode in ('native','job'):
            args=[exe,'sandbox','--non-interactive','--',*cmd] if mode=='job' else cmd
            res=subprocess.run(args,cwd=work,env=env,stdin=subprocess.DEVNULL,
                               capture_output=True,text=True,timeout=20)
            assert res.returncode==0,(mode,res.stderr[:230])
            conn,_=listener.accept()
            with conn:
                conn.settimeout(3)
                assert conn.makefile('rb').read(5)==b'HELLO'
            assert (home/'outside.txt').read_text()=='HELLO' and (work/'ready').exists()
            time.sleep(4.5)
            finished=(work/'finished').exists()
            assert finished==(mode=='native'),(mode,finished)
            if mode=='job':
                assert 'Windows Job Object limits processes' in res.stderr
                entry=json.loads((home/'.fencectl/audit.jsonl').read_text().splitlines()[-1])
                assert entry['source']=='cli:sandbox:windows-jobobject'
            print('RESULT Windows',mode,'descendant finished',finished,
                  'outside file written and loopback accessible')
            for path in [work/'ready',work/'finished',home/'outside.txt']:
                path.unlink(missing_ok=True)
        refusal=subprocess.run([exe,'sandbox','--no-net','--',*cmd],cwd=work,env=env,
                               capture_output=True,text=True,timeout=20)
        assert refusal.returncode==2 and not (home/'outside.txt').exists()
        print('RESULT Windows no-net rejected before child launch')
