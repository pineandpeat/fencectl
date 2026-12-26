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

binaries={key:str(Path(path).resolve()) for key,path in zip(('before','current'),sys.argv[1:],strict=True)}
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
