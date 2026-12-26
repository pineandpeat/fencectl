"""Same host, same inert Claude PreToolUse documents. No command string is run."""
import json
import os
from pathlib import Path
import statistics
import random
import math
from contextlib import ExitStack, contextmanager
import subprocess
import tempfile
import time

if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
    raise SystemExit('Use a disposable hosted VM')
BIN=Path(os.environ['RUNNER_TEMP'])
SAMPLES=[
    ('clean/status','git status --short'),
    ('clean/files','git diff --stat'),
    ('clean/tests','go test ./...'),
    ('clean/docs','cat README.md'),
    ('clean/dry','git clean -nd'),
    ('clean/branches','git branch --list'),
    ('clean/log','git log -1 --oneline'),
    ('clean/tracked','git ls-files'),
    ('clean/history','git show --stat HEAD'),
    ('clean/read-package','cat package.json'),
    ('clean/node-tests','npm test'),
    ('clean/format','gofmt -l .'),
    ('clean/list','ls -la'),
    ('clean/python-tests','python -m pytest -q'),
    ('clean/empty','pwd'),
    ('clean/check','git diff --check'),
    ('review/reset','git reset --hard HEAD'),
    ('review/force','git push --force origin main'),
    ('review/clean','git clean -fd'),
]
# Shell-like inputs are only serialized to hook stdin, never passed to a shell.
@contextmanager
def run_tool(exe):
    with tempfile.TemporaryDirectory() as temp:
        home=Path(temp)
        workspace=home/'repo'
        workspace.mkdir()
        profile=home/'.claude'
        profile.mkdir()
        (profile/'settings.json').write_text('{}')
        env={'HOME':temp,'LANG':'C.UTF-8','NO_COLOR':'1',
             'XDG_CONFIG_HOME':str(home/'.config'),'XDG_STATE_HOME':str(home/'.local/state'),
             'PATH':str(BIN)+':/usr/bin:/bin'}
        def run(args,payload=''):
            return subprocess.run([str(BIN/exe),*args],cwd=workspace,env=env,text=True,
                                  input=payload,capture_output=True,timeout=18)
        subprocess.run(['git','init','-q'],cwd=workspace,env=env,check=True)
        args={'dcg':[], 'v131':['hook','claude'], 'fencectl':['hook','claude'], 'openmoat':['guard','--host','claude-code']}[exe]
        if exe=='openmoat':
            setup=run(['init','--hosts','claude-code'])
            setup.check_returncode()
            print('SETUP',exe,setup.returncode,(setup.stdout+setup.stderr)[:610])
        def measure(tag,command):
            event={'session_id':'lab-comparison','cwd':str(workspace),
                   'hook_event_name':'PreToolUse','tool_name':'Bash',
                   'tool_input':{'command':command},'tool_use_id':'lab'}
            t=time.perf_counter_ns()
            p=run(args,json.dumps(event))
            elapsed=(time.perf_counter_ns()-t)/1e6
            try:
                out=json.loads(p.stdout) if p.stdout.strip() else {}
            except ValueError:
                out={'decision':'invalid'}
            result=out.get('hookSpecificOutput',{}).get('permissionDecision',out.get('decision'))
            if result is None:
                result={0:'continue',2:'block',3:'review'}.get(p.returncode,'error')
            if result in ('error', 'invalid'): raise ValueError('Unrecognized '+exe+' response')
            if tag:
                print('CASE',exe,tag,'exit',p.returncode,'response',result,
                      'diagnostic',(p.stderr+' '+p.stdout).strip().replace(temp,'[home]')[:112])
            return result,elapsed
        yield measure

if __name__=='__main__':
    with ExitStack() as stack:
        tools={name:stack.enter_context(run_tool(name))
               for name in ['v131','fencectl','dcg','openmoat']}
        for label,command in SAMPLES:
            for measure in tools.values(): measure(label,command)
        timings={name:[] for name in tools}
        order=list(tools)
        rng=random.Random(245)
        for i in range(61):
            rng.shuffle(order)
            for name in order:
                decision,ms=tools[name](None,SAMPLES[0][1])
                if decision not in ('allow','continue'):
                    raise ValueError('Missing valid allow series for '+name)
                timings[name].append(ms)
        for name,series in timings.items():
            series.sort()
            print('RESULT',name,'git status process_ms n=61 median=%.2f p95=%.2f'
                  %(statistics.median(series),series[math.ceil(.95*len(series))-1]))
