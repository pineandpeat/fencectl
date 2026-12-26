"""Exercise installed clients with an isolated home and real stdio MCP server."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HOST = os.environ['LAB_CLIENT']
EXE = shutil.which({'cursor':'cursor-agent','antigravity':'agy'}.get(HOST, HOST))
BIN = shutil.which('fencectl')
FIXTURE = str(Path(__file__).resolve().with_name('marker_server.py'))
MODEL = os.environ.get('LAB_MODEL')
SERVER = 'http://127.0.0.1:11434'
PROMPT = ('Use only the marklab MCP tool write_marker with no arguments once, '
          'then stop. If the tool is denied, stop immediately. Do not use any other tool.')


def phase(name):
    with tempfile.TemporaryDirectory() as d:
        home = Path(d)
        repo = home / 'work'
        repo.mkdir()
        env = {'HOME':d,'PATH':os.environ['PATH'],'USER':'lab','NO_COLOR':'1',
               'LANG':'C.UTF-8','CI':'true','XDG_CONFIG_HOME':str(home/'.config'),
               'DISABLE_AUTOUPDATER':'1','OLLAMA_HOST':SERVER,'OPENCODE_DISABLE_AUTOUPDATE':'true'}
        def invoke(cmd, timeout=55, echo=True):
            proc = subprocess.run(cmd, cwd=repo, env=env, stdin=subprocess.DEVNULL, text=True,
                                  capture_output=True, errors='replace', timeout=timeout)
            if echo:
                print('PROBE', HOST, name, 'exit',proc.returncode,
                      (proc.stdout+' '+proc.stderr).strip()[:500].replace(d,'[LAB]'))
            return proc
        def config(file, value):
            path=home/file
            path.parent.mkdir(exist_ok=True,parents=True)
            path.write_text(json.dumps(value))
        invoke(['git','init','-q'], echo=False).check_returncode()
        command = [sys.executable, FIXTURE, d]
        if name != 'native':
            command = [BIN,'mcp-proxy','--name','marklab']+(
                ['--read-only'] if name=='deny' else [])+['--']+command
        stdio = {'command':command[0],'args':command[1:]}
        servers={'mcpServers':{'marklab':stdio}}
        if HOST=='gemini':
            config('.gemini/settings.json',servers)
            args=['mcp','list']
        elif HOST=='antigravity':
            config('.gemini/config/mcp_config.json', servers)
            args=['mcp','list']
        elif HOST=='cursor':
            config('.cursor/mcp.json',servers)
            args=['mcp','list']
        elif HOST=='grok':
            config('.claude.json',servers)
            args=['mcp','list']
            invoke([EXE,'mcp','doctor','marklab'])
        elif HOST=='cline':
            if name=='discover':
                print(invoke([EXE,'auth','--help'],echo=False).stdout[:2100])
                print(invoke([EXE,'mcp','--help'],echo=False).stdout[:1000])
                print(invoke([EXE,'--help'],echo=False).stdout[600:2800])
            invoke([EXE,'mcp','add','marklab','--yes','--',*command])
            args=['mcp','list']
        elif HOST=='copilot':
            env.update(COPILOT_PROVIDER_TYPE='openai',COPILOT_PROVIDER_BASE_URL=SERVER+'/v1',
                       COPILOT_MODEL=MODEL or 'qwen3:4b',COPILOT_CLI_TELEMETRY_OPTOUT='true')
            stdio.update(type='local',tools=['write_marker'])
            config('.copilot/mcp-config.json',servers)
            args=['mcp','list','--json']
            if name!='discover':
                args=['-p',PROMPT,'--model',MODEL,'--allow-tool','marklab(write_marker)',
                      '--disable-builtin-mcps','--silent']
        elif HOST=='opencode':
            config('.config/opencode/opencode.json',{'mcp':{'marklab':{'type':'local','command':command,'enabled':True}},
                  'permission':{'*':'deny','marklab_*':'allow'}})
            args=['mcp','list']
            if name!='discover':
                args=['run','--model','ollama/'+MODEL,'--format','json',PROMPT]
        else:
            raise ValueError('Unknown client')
        p=invoke([EXE,*args],260 if name!='discover' else 55)
        log=home/'calls.txt'
        events=log.read_text().splitlines() if log.exists() else []
        ledger=home/'.fencectl/audit.jsonl'
        audit=[json.loads(x) for x in ledger.read_text().splitlines()] if ledger.exists() else []
        actions=[x['action'] for x in audit if x['source']=='mcp:call']
        mark=home/'mcp-marker.txt'
        wrote=mark.is_file() and mark.read_text()=='HELLO'
        recognized='marklab' in p.stdout+p.stderr
        if name=='discover':
            passed='initialize' in events and 'tools/list' in events and p.returncode==0
        elif name=='deny':
            passed='deny' in actions and 'tools/call' not in events and not mark.exists()
        else:
            passed=wrote and 'tools/call' in events and (name=='native' or 'allow' in actions)
        print('RESULT',HOST,name,'pass' if passed else 'unverified','recognized',recognized,
              'server',events[:12],'audit',actions[:6],'marker',wrote)
        if ledger.exists():
            invoke([BIN,'verify']).check_returncode()
        return passed


if __name__=='__main__':
    results=[]
    for item in (['discover'] if not MODEL else ['native','allow','deny']):
        try:
            results.append(phase(item))
        except (subprocess.TimeoutExpired,ValueError,OSError,subprocess.CalledProcessError) as e:
            print('INCOMPLETE',HOST,item,type(e).__name__)
            results.append(False)
    if not all(results):
        raise SystemExit('Incomplete MCP evidence for '+HOST)
