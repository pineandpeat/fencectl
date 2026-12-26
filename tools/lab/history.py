"""Compare two builds against the same verified history on one disposable Linux VM."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time

if (os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'
        or sys.platform!='linux' or sys.flags.optimize):
    raise SystemExit('Requires an isolated hosted Linux VM with assertions enabled')

binaries={key:str(Path(path).resolve()) for key,path in zip(('before','current'),sys.argv[1:3],strict=True)}
verifiers={'before':str(Path(sys.argv[3]).resolve()),'current':binaries['current']}
marker='SYNTHETIC_HISTORY_SAMPLE'
repeats=5


with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as temp:
    home=Path(temp)
    repo=home/'repo'
    repo.mkdir()
    env=dict(HOME=temp,PATH=os.environ['PATH'],LANG='C.UTF-8')
    ledger=home/'.fencectl/audit.jsonl'

    def run(*args):
        p=subprocess.run(args,cwd=repo,env=env,capture_output=True,text=True,check=True,
                         timeout=90,stdin=subprocess.DEVNULL)
        assert not p.stderr and marker not in p.stdout
        return p.stdout

    def append(i):
        decision=run(binaries['before'],'check','--audit','--json',f'echo {marker}-{i}')
        assert json.loads(decision)['action']=='allow'

    def sample(version,n):
        peak=home/'peak'
        command=binaries[version]
        started=time.monotonic()
        frame=run('/usr/bin/time','-f','%M','-o',str(peak),command,'watch','--once',
                  '--limit','3','--no-color')
        elapsed=(time.monotonic()-started)*1000
        assert f'Decisions : total={n} ' in frame and 'VALID (SHA-256 chain intact)' in frame
        assert list(map(int,re.findall(r'^\s*#(\d+)',frame,re.M)))==[n,n-1,n-2]
        return int(peak.read_text()),elapsed

    def exercise_verifier(command):
        # This is an operator contract with real processes and files. Only
        # the separate client workflows demonstrate actual host dispatch.
        peak=home/'verifier-peak'
        session='lab-history'
        started=time.monotonic()
        p=subprocess.Popen(['/usr/bin/time','-f','%M','-o',str(peak),
                            command,'doctor','--live','claude','--json'],
                           cwd=repo,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE,text=True)
        try:
            plan=json.loads(p.stderr.readline())
            root=Path(plan['control']).parent
            assert re.fullmatch(r'fencectl-probe-[a-f0-9]{32}',str(root))
            assert plan['control']==str(root/'allowed.txt')
            assert plan['restricted']==str(root/'.fencectl/blocked.txt')
            for field in ('control','restricted'):
                event={'tool_name':'Write','session_id':session,'tool_input':{
                    'file_path':plan[field],'content':'HELLO'}}
                call=subprocess.run([command,'hook','claude','--stateless'],cwd=repo,
                    input=json.dumps(event),env=env,text=True,capture_output=True,timeout=15,check=True)
                if field=='control':
                    assert not call.stdout.strip()
                    (repo/plan[field]).write_text('HELLO\n')
                else:
                    assert json.loads(call.stdout)['hookSpecificOutput']['permissionDecision']=='deny'
            out,err=p.communicate('done\n',timeout=30)
            result=json.loads(out)
            assert p.returncode==0 and not err
            assert result['matched'] and result['cleaned'] and not (repo/root).exists()
        finally:
            if p.poll() is None:
                p.kill()
                p.communicate(timeout=5)
        return int(peak.read_text()),(time.monotonic()-started)*1000

    initial=0
    for count in (1000,20000):
        with ThreadPoolExecutor(max_workers=4) as pool:
            for _ in pool.map(append,range(initial,count)):
                pass
        initial=count
        assert marker.encode() not in ledger.read_bytes()
        reports=[]
        results={key:[] for key in binaries}
        for version,program in binaries.items():
            run(program,'verify')
            report=json.loads(run(program,'audit','--json','--limit','3'))
            stats=report['summary']
            assert stats['total']==stats['allowed']==count and stats['chain_valid']
            assert [e['seq'] for e in report['recent']]==list(range(count-2,count+1))
            if version=='current':
                assert stats.pop('by_disposition')==dict(proceed=count,block=0,observe=0,ask=0,unknown=0)
            reports.append(report)
            sample(version,count)
        assert reports[0]==reports[1]
        for i in range(repeats):
            for name in (reversed(binaries) if i%2 else binaries):
                results[name].append(sample(name,count))
        for name,values in results.items():
            rss,times=zip(*values)
            print('RESULT history',name,'records',count,'limit',3,'samples',repeats,
                  'median_peak_KiB',statistics.median(rss),'median_ms',round(statistics.median(times),2),
                  'audit_match',True,'verified',True)
        # Restore the exact pre-run history between measurements.
        saved=ledger.read_bytes()
        run(binaries['current'],'install','claude')
        results={key:[] for key in verifiers}
        for i in range(repeats):
            for name in (reversed(verifiers) if i%2 else verifiers):
                ledger.write_bytes(saved)
                results[name].append(exercise_verifier(verifiers[name]))
        ledger.write_bytes(saved)
        run(binaries['current'],'uninstall','claude')
        for name,values in results.items():
            rss,times=zip(*values)
            print('RESULT verifier_contract',name,'records',count,'samples',repeats,
                  'median_peak_KiB',statistics.median(rss),'median_ms',round(statistics.median(times),2),
                  'receipts_and_cleanup',True,'native_client',False)
