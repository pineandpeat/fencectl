"""A positive and a negative filesystem control on the real standalone CLI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if (sys.platform!='linux' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'
        or os.getenv('GITHUB_ACTIONS')!='true' or sys.flags.optimize):
    raise SystemExit('Use the isolated hosted Linux runner')

binary=Path(sys.argv[1]).resolve()
worker="""
import json, sys
from pathlib import Path
msg=json.loads(sys.stdin.readline())
assert msg['method']=='ping'
Path('inside.txt').write_text('received')
try:
    Path('../outside.txt').write_text('received')
    outside=True
except PermissionError:
    outside=False
print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'outside':outside}}))
"""
with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as home:
    repo=Path(home)/'repo'
    repo.mkdir()
    outside=repo.parent/'outside.txt'
    inside=repo/'inside.txt'
    # The backend selection is driven by the presence of bwrap on PATH.
    # Use an empty search directory and absolute program names for this test.
    bindir=repo.parent/'empty'
    bindir.mkdir()
    env=dict(HOME=home,PATH=str(bindir),LANG='C.UTF-8')
    responder=['/usr/bin/python3','-I','-c',worker]
    rounds=20
    for i in range(rounds+1):
        use_policy=i!=0
        env['GOMAXPROCS']=str(1 if i%2 else 4)
        args=[str(binary),'mcp-proxy','--name','ping-fixture','--workspace',str(repo)]
        if use_policy:
            args.append('--sandbox')
        result=subprocess.run(args+['--',*responder],env=env,cwd=repo,
                              input='{"jsonrpc":"2.0","id":5,"method":"ping"}\n',
                              capture_output=True,text=True,timeout=20)
        if result.returncode:
            raise RuntimeError(result.stderr[:180])
        assert json.loads(result.stdout)=={'jsonrpc':'2.0','id':5,'result':{'outside':not use_policy}}
        assert inside.read_text()=='received'
        if use_policy:
            assert not outside.exists()
        else:
            assert outside.read_text()=='received'
        if i in (0,rounds):
            print('RESULT actual MCP proxy', 'Landlock' if use_policy else 'unrestricted reference',
                  'ping received, workspace write succeeded, outside file',outside.exists(),
                  'completed',i if use_policy else 1)
        inside.unlink()
        outside.unlink(missing_ok=True)
