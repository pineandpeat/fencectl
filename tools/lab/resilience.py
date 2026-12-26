"""Independent operator-facing controls. Never run shell text from a sample."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

if (os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'
        or sys.flags.optimize):
    raise SystemExit('Use an isolated hosted runner with assertions enabled')

bin_path=str(Path(sys.argv[1]).resolve())
benign=[
    'git status --porcelain=v1','git diff --cached --name-only','git ls-files -z',
    'git rev-parse --is-inside-work-tree','git log --format=%h -n 3',
    'git show --name-status HEAD','git branch --show-current','git diff --numstat',
    'go list ./...','go env GOPATH','go test -short ./internal/cli',
    'npm run typecheck','python -m unittest discover','cargo fmt --check',
    'cat "docs/release notes.md"','git diff -- "docs/quick start.md"',
    'git diff -- docs/快速開始.md','git check-ignore build/output','pwd -P',
    'git ls-tree HEAD docs','node --version','git tag --list','git remote -v',
    'git grep -n "TODO" -- src'
]
canary='FENCE_LAB_SYNTHETIC_MARKER_7C0E2'
with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as temp:
    home=Path(temp).resolve()
    project=home/'project'
    project.mkdir()
    log=home/'.fencectl/audit.jsonl'
    state=home/'.fencectl/state.json'
    env=dict(os.environ,HOME=str(home),USERPROFILE=str(home))
    for var in ('FENCECTL_AUDIT_COMMANDS','CODEX_HOME','CLAUDE_CONFIG_DIR','PI_CODING_AGENT_DIR'):
        env.pop(var,None)
    def invoke(*args,stdin='',expected=0):
        p=subprocess.run([bin_path,*args],cwd=project,env=env,input=stdin,text=True,
                         encoding='utf-8',errors='replace',capture_output=True,timeout=40)
        if p.returncode!=expected or canary in p.stdout+p.stderr:
            raise AssertionError((args[0],p.returncode,'unexpected status or content exposure'))
        return p
    def git(*args):
        return subprocess.run(['git',*args],cwd=project,env=env,text=True,check=True,
                              capture_output=True,timeout=18).stdout
    def event(name,path,session,role=False):
        data=json.dumps({'session_id':session,'tool_name':name,
                         'tool_input':{'file_path':path,'content':canary}})
        flags=['--role','readonly'] if role else []
        reply=invoke('hook','claude',*flags,stdin=data)
        if not reply.stdout.strip(): return 'proceed'
        return json.loads(reply.stdout)['hookSpecificOutput']['permissionDecision']

    results=[]
    for sample in benign:
        p=subprocess.run([bin_path,'check','--json',sample],env=env,cwd=project,
                         text=True,encoding='utf-8',capture_output=True,timeout=12)
        results.append(json.loads(p.stdout)['action'])
    print('RESULT additional benign input decisions',len(results),
          {a:results.count(a) for a in sorted(set(results))})
    assert all(x=='allow' for x in results)

    git('init','-q')
    for i in range(12):
        file='sample-'+str(i)+'.txt'
        (project/file).write_text('HELLO')
        invoke('exec','--non-interactive','--role','readonly','--','git','add','--',file,expected=10)
        assert not git('ls-files','--',file).strip()
        invoke('exec','--non-interactive','--','git','add','--',file)
        assert git('ls-files','--',file).strip()==file
        assert (project/file).read_text()=='HELLO'
    print('RESULT Git staging effects observed for 12 refused and 12 permitted operations')

    for i in range(12):
        assert event('Write','docs/example-'+str(i)+'.txt','role-'+str(i),True)=='deny'
        assert event('Write','docs/example-'+str(i)+'.txt','ordinary-'+str(i))=='proceed'
    for i in range(3):
        assert event('Write','docs/example.txt','limit',True)=='deny'
    assert event('Write','docs/example.txt','limit')=='deny'
    assert event('Write','docs/example.txt','separate')=='proceed'
    invoke('unlock','--session','limit')
    assert event('Write','docs/example.txt','limit')=='proceed'
    print('RESULT 12 paired role decisions, lockdown, session independence and unlock')
    before=state.read_bytes()
    broken=b'{"version":1,"sessions":'
    state.write_bytes(broken)
    assert event('Write','docs/example.txt','damaged')=='deny'
    assert state.read_bytes()==broken
    state.write_bytes(before)
    assert event('Write','docs/example.txt','restored')=='proceed'
    invoke('verify')
    print('RESULT damaged state blocked and was not overwritten, restored copy accepted')

    prior=log.read_bytes()
    with subprocess.Popen([bin_path,'hook','claude'],cwd=project,env=env,
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as unfinished:
        unfinished.stdin.write(b'{"tool_name":"Write",')
        unfinished.stdin.flush()
        time.sleep(.14)
        assert unfinished.poll() is None
        unfinished.kill()
        unfinished.communicate(timeout=10)
    assert log.read_bytes()==prior
    print('RESULT interrupted before complete input, no new decision')

    def append(i):
        p=invoke('check','--audit','--json','echo '+canary+'-'+str(i))
        assert not p.stderr and json.loads(p.stdout)['action']=='allow'
    started=time.monotonic()
    count=512
    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(append,range(count)))
    elapsed=time.monotonic()-started
    invoke('verify')
    current=log.read_bytes()
    assert current.startswith(prior)
    rows=[json.loads(line) for line in current.splitlines()]
    assert len(rows)==len(prior.splitlines())+count
    assert all(e['seq']==i and not e.get('command') for i,e in enumerate(rows,1))
    assert canary.encode() not in current and canary.encode() not in state.read_bytes()
    print('RESULT independent processes',count,'parallelism',16,'records',len(rows),
          'seconds',round(elapsed,2),'chain and privacy verified')

    log.rename(log.with_suffix('.saved'))
    log.mkdir()
    warning=invoke('check','--audit','git status')
    assert 'audit incomplete' in warning.stderr
    assert event('Write','normal.txt','unavailable',True)=='deny'
    log.rmdir()
    log.with_suffix('.saved').rename(log)
    invoke('verify')
    print('RESULT unavailable audit store visibly warned, policy denial still applied')
