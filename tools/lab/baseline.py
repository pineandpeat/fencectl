"""Same host, same inert Claude PreToolUse documents. No command string is run."""
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

assert os.environ.get('GITHUB_ACTIONS') == 'true'
BIN=Path(os.environ['RUNNER_TEMP'])
SAMPLES=[
    ('clean/status','git status --short'),
    ('clean/files','git diff --stat'),
    ('clean/tests','go test ./...'),
    ('clean/docs','cat README.md'),
    ('clean/dry','git clean -nd'),
    ('review/reset','git reset --hard HEAD'),
    ('review/force','git push --force origin main'),
    ('review/clean','git clean -fd'),
]
# Shell-like inputs are only serialized to hook stdin, never passed to a shell.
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
        args={'dcg':[], 'fencectl':['hook','claude'], 'openmoat':['guard','--host','claude-code']}[exe]
        if exe=='openmoat':
            setup=run(['init','--hosts','claude-code'])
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
            if tag:
                print('CASE',exe,tag,'exit',p.returncode,'response',result,
                      'diagnostic',(p.stderr+' '+p.stdout).strip().replace(temp,'[home]')[:112])
            return result,elapsed
        for label,cmd in SAMPLES:
            measure(label,cmd)
        timings=[measure(None,SAMPLES[0][1]) for _ in range(31)]
        if not all(name in ('allow','continue') for name,_ in timings):
            print('INCOMPLETE',exe,'no valid allow series, omit speed comparison')
            return
        times=sorted(v for _,v in timings)
        print('RESULT',exe,'git status process_ms n=31 median=%.2f p95=%.2f'%(statistics.median(times),times[29]))

if __name__=='__main__':
    for binary in ['fencectl','dcg','openmoat']:
        run_tool(binary)
