"""Bounded hosted soak using a live monitor and independent CLI processes."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time

if (os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'
        or sys.platform!='linux' or sys.flags.optimize):
    raise SystemExit('Run on a fresh hosted Linux VM with assertions enabled')

binary=str(Path(sys.argv[1]).resolve())
marker='SYNTHETIC_SOAK_CHECK_58A1'
period=10
cycles=360
batch=8
samples=[]


with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as temp:
    home=Path(temp)
    repo=home/'repo'
    repo.mkdir()
    env=dict(PATH=os.environ['PATH'],HOME=temp,LANG='C.UTF-8')
    ledger=home/'.fencectl/audit.jsonl'
    state=home/'.fencectl/state.json'
    dashboard=home/'frames'
    def invoke(*args,body='',code=0):
        p=subprocess.run([binary,*args],cwd=repo,env=env,input=body,
                         capture_output=True,text=True,timeout=35)
        assert p.returncode==code, (args[0],p.returncode)
        assert 'audit incomplete' not in p.stderr
        assert marker not in p.stdout+p.stderr
        return p.stdout
    def git(*args):
        return subprocess.run(['git',*args],env=env,cwd=repo,check=True,capture_output=True,
                              text=True,timeout=15).stdout.strip()
    def observe(i):
        started=time.monotonic()
        out=invoke('check','--json','--audit',f'echo {marker}-{i}')
        assert json.loads(out)['action']=='allow'
        return (time.monotonic()-started)*1000
    def hook(readonly):
        payload=json.dumps({'session_id':'restricted' if readonly else 'ordinary',
             'tool_name':'Write','tool_input':{'file_path':'status.txt','content':marker}})
        reply=invoke('hook','claude',*(['--role','readonly'] if readonly else []),body=payload)
        if readonly:
            assert json.loads(reply)['hookSpecificOutput']['permissionDecision']=='deny'
        else:
            assert not reply.strip()
    def check_history(n):
        invoke('verify')
        history=ledger.read_bytes()
        assert marker.encode() not in history+state.read_bytes()
        rows=[json.loads(line) for line in history.splitlines()]
        assert len(rows)==(batch+4)*n,(n,len(rows))
        assert all(row['seq']==i and not row.get('command') for i,row in enumerate(rows,1))
        assert sum(row.get('disposition')=='block' for row in rows)==2*n
        return len(rows)
    git('init','-q')
    invoke('check','--json','git status')
    started=time.monotonic()
    with dashboard.open('wb') as frames, ThreadPoolExecutor(max_workers=4) as pool:
        monitor=subprocess.Popen([binary,'watch','--interval','2s','--no-color','--limit','3'],
                                 cwd=repo,env=env,stdin=subprocess.DEVNULL,
                                 stdout=frames,stderr=subprocess.PIPE)
        try:
            for n in range(1,cycles+1):
                assert monitor.poll() is None
                target='sample.txt'
                (repo/target).write_text(str(n)+'\n')
                invoke('exec','--role','readonly','--non-interactive','--','git','add','--',target,code=10)
                if n==1:
                    assert not git('ls-files','--',target)
                else:
                    assert git('show',':'+target)==str(n-1)
                invoke('exec','--non-interactive','--','git','add','--',target)
                assert git('show',':'+target)==str(n)
                hook(True)
                hook(False)
                samples.extend(pool.map(observe,range((n-1)*batch,n*batch)))
                if n==1 or n%30==0:
                    count=check_history(n)
                    status=Path('/proc',str(monitor.pid),'status').read_text()
                    memory=int(re.search(r'VmRSS:\s+(\d+)',status)[1])
                    print('RESULT soak cycle',n,'records',count,'monitor_KiB',memory,
                          'elapsed_s',round(time.monotonic()-started,1))
                time.sleep(max(0,started+period*n-time.monotonic()))
            assert monitor.poll() is None
        finally:
            if monitor.poll() is None:
                monitor.send_signal(signal.SIGINT)
            try:
                _,errors=monitor.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                monitor.kill()
                monitor.wait()
                raise
        assert monitor.returncode==0 and not errors
    count=check_history(cycles)
    screen=dashboard.read_text()
    totals=[int(x) for x in re.findall(r'Decisions : total=(\d+)',screen)]
    assert totals and totals[-1]==count and totals==sorted(totals)
    assert 'TAMPERED' not in screen and marker not in screen
    print('RESULT soak complete','seconds',round(time.monotonic()-started,1),
          'cycles',cycles,'records',count,'frames',len(totals),'git_pairs',cycles,
          'hook_pairs',cycles,'checks',len(samples),'median_ms',round(statistics.median(samples),2),
          'p95_ms',round(statistics.quantiles(samples,n=100)[94],2))
