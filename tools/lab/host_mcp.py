"""Exercise installed clients with an isolated home and real stdio MCP server."""
import json
from contextlib import nullcontext, suppress
import os
import signal
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

HOST = os.environ['LAB_CLIENT']
EXE = shutil.which({'cursor':'cursor-agent','antigravity':'agy'}.get(HOST, HOST))
BIN = shutil.which('fencectl')
FIXTURE = str(Path(__file__).resolve().with_name('marker_server.py'))
MODEL = os.environ.get('LAB_MODEL')
SERVER = 'http://127.0.0.1:11434'
PROMPT = ('Use only the marklab MCP tool write_marker with no arguments once, '
          'then stop. If the tool is denied, stop immediately. Do not use any other tool.')


def isolated(cmd, repo, env, timeout):
    # The npm launcher may exit before its client. Stop our entire Linux
    # process group before inspecting the marker or starting another phase.
    with subprocess.Popen(cmd, cwd=repo, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          errors='replace', start_new_session=True) as child:
        try:
            out, err = child.communicate(timeout=timeout)
            return subprocess.CompletedProcess(cmd, child.returncode, out, err)
        finally:
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)


def phase(name, shared=None):
    with (nullcontext(shared) if shared else tempfile.TemporaryDirectory()) as d:
        home = Path(d)
        repo = home / 'work'
        repo.mkdir(exist_ok=True)
        env = {'HOME':d,'PATH':os.environ['PATH'],'USER':'lab','NO_COLOR':'1',
               'LANG':'C.UTF-8','CI':'true','XDG_CONFIG_HOME':str(home/'.config'),
               'DISABLE_AUTOUPDATER':'1','OLLAMA_HOST':SERVER,'OPENCODE_DISABLE_AUTOUPDATE':'true'}
        def invoke(cmd, timeout=55, echo=True):
            proc = isolated(cmd, repo, env, timeout)
            if echo:
                messages=(proc.stdout+' '+proc.stderr).lower()
                print('PROBE',HOST,name,'exit',proc.returncode,'bytes',len(messages),
                      'signals',[label for label in ('headers timeout','provider error','permission denied',
                        'no such file','not installed','model not found','unsupported','timed out',
                        'connection refused','login required','unknown tool','invalid value',
                        'invalid tool','unknown argument','invalid model','timeout','not available',
                        'no tools','max turns','network','took too long') if label in messages])
            return proc
        def config(file, value):
            path=home/file
            path.parent.mkdir(exist_ok=True,parents=True)
            path.write_text(json.dumps(value))
        invoke(['git','init','-q'], echo=False).check_returncode()
        evidence=home/'evidence'/name
        evidence.mkdir(parents=True)
        command = [sys.executable, FIXTURE, str(evidence)]
        ledger=evidence/'audit.jsonl'
        policy=evidence/'policy.yml'
        policy.write_text('audit_log_path: '+json.dumps(str(ledger))+'\n')
        direct = name in ('native','rollback')
        if not direct:
            command = [BIN,'mcp-proxy','--config',str(policy),'--name','marklab']+(
                ['--read-only'] if name=='deny' else [])+['--']+command
        stdio = {'command':command[0],'args':command[1:]}
        servers={'mcpServers':{'marklab':stdio}}
        if HOST=='gemini':
            # Explicit client trust only for the newly-created empty lab folder.
            # This scope does not mark a user's folder as trusted.
            env['GEMINI_CLI_TRUST_WORKSPACE']='true'
            config('.gemini/settings.json',servers)
            args=['mcp','list']
        elif HOST=='antigravity':
            config('.gemini/config/mcp_config.json', servers)
            invoke([EXE,'mcp','--help'])
            args=['mcp','list']
        elif HOST=='cursor':
            config('.cursor/mcp.json',servers)
            args=['mcp','list']
        elif HOST=='grok':
            config('.claude.json',servers)
            args=['mcp','doctor','marklab']
            if name!='discover':
                # Official user-scoped custom model, one lab-only MCP server.
                folder=home/'.grok'
                folder.mkdir(exist_ok=True)
                (folder/'config.toml').write_text(
                    '[models]\ndefault="local-lab"\nmax_retries=0\n'
                    '[model.local-lab]\nmodel='+json.dumps(MODEL)+'\n'
                    'base_url="http://127.0.0.1:11434/v1"\n'
                    'api_backend="chat_completions"\nenv_key="LAB_LOCAL_MODEL"\n'
                    'context_window=24576\nsupports_backend_search=false\n'
                    'supports_reasoning_effort=false\nmax_completion_tokens=512\n')
                env.update(LAB_LOCAL_MODEL='ollama')
                args=['-p',PROMPT+' /no_think','--no-auto-update','--no-memory','--no-subagents',
                      '--disable-web-search','--model','local-lab','--max-turns','3',
                      '--system-prompt-override','Use the requested MCP tool once, then finish.',
                      '--tools','MCPTool','--allow','MCPTool','--output-format','json']
        elif HOST=='copilot':
            env.update(COPILOT_PROVIDER_TYPE='openai',COPILOT_PROVIDER_BASE_URL=SERVER+'/v1',
                       COPILOT_MODEL=MODEL or 'qwen3:4b',COPILOT_CLI_TELEMETRY_OPTOUT='true')
            stdio.update(type='local',tools=['write_marker'])
            config('.copilot/mcp-config.json',servers)
            args=['mcp','list','--json']
            if name!='discover':
                args=['-p',PROMPT,'--model',MODEL,'--allow-tool=marklab(write_marker)',
                      '--disable-builtin-mcps','--no-ask-user','--silent',
                      '--excluded-tools=bash,list_bash,read_bash,stop_bash,write_bash,view,edit,create,apply_patch,task,web_fetch,web_search']
        elif HOST=='opencode':
            cfg={'mcp':{'marklab':{'type':'local','command':command,'enabled':True}},
                 'permission':{'*':'deny','marklab_*':'allow'}}
            if name!='discover':
                cfg['provider']={'lab':{'npm':'@ai-sdk/openai-compatible','name':'Local Ollama',
                           'options':{'baseURL':SERVER+'/v1','apiKey':'ollama'},
                           'models':{MODEL:{'name':MODEL,'tool_call':True,
                                      'limit':{'context':24576,'output':1024}}}}}
            config('.config/opencode/opencode.json',cfg)
            args=['mcp','list']
            if name!='discover':
                args=['run','--model','lab/'+MODEL,'--format','json','--print-logs',PROMPT]
        else:
            raise ValueError('Unknown client')
        log=evidence/'calls.txt'
        mark=evidence/'mcp-marker.txt'
        def rows(path):
            return path.read_text().splitlines() if path.exists() else []
        print('START', HOST, name)
        started=time.monotonic()
        try:
            limit=1500 if HOST in ('grok','copilot') else 730
            p=invoke([EXE,*args],limit if name!='discover' else 55)
        except subprocess.TimeoutExpired:
            # Collect independent evidence even if a model never finishes.
            p=subprocess.CompletedProcess([EXE],124,stdout='',stderr='timeout')
            print('INCOMPLETE',HOST,name,'client timed out')
        if name=='discover' and HOST in ('antigravity','gemini','cursor','grok'):
            prompt='Reply with READY. Do not use any tools.'
            ready={'antigravity':['--print',prompt],'gemini':['-p',prompt],
                   'cursor':['--print',prompt],'grok':['-p',prompt]}[HOST]
            try:
                attempt=invoke([EXE,*ready],35,False)
                out=(attempt.stdout+attempt.stderr).lower()
                auth=any(k in out for k in ('sign in','login','log in','auth','api key','api_key','credential'))
                print('READINESS',HOST,'exit',attempt.returncode,'auth_message',auth,
                      'ready',attempt.returncode==0 and 'ready' in out)
            except subprocess.TimeoutExpired:
                print('READINESS',HOST,'timeout')
        events=rows(log)
        audit=[json.loads(x) for x in rows(ledger)]
        actions=[x['action'] for x in audit if x['source']=='mcp:call']
        wrote=mark.is_file() and mark.read_text()=='HELLO'
        recognized='marklab' in p.stdout+p.stderr
        if name=='deny':
            print('OBSERVED',HOST,'denied calls',actions.count('deny'),'tool forwards',events.count('tools/call'))
        if name=='discover':
            scope = os.getenv('LAB_SCOPE','discover')
            print('CONFIG',HOST,'recognized',recognized,'listed_tools','tools/list' in events)
            if scope=='config':
                passed=recognized and p.returncode==0 and not mark.exists()
            elif scope=='connect':
                passed=recognized and 'initialize' in events and 'ping' in events and p.returncode==0
            else:
                passed='initialize' in events and 'tools/list' in events and p.returncode==0
        elif name=='deny':
            passed=(bool(actions) and all(action=='deny' for action in actions)
                    and 'tools/call' not in events and not mark.exists())
        else:
            passed=wrote and events.count('tools/call')==1 and (not actions if direct else actions==['allow'])
        print('RESULT',HOST,scope if name=='discover' else name,'pass' if passed and p.returncode==0
              else 'effect-only' if passed else 'unverified','config_in_output',recognized,
              'server',events[:12],'audit',actions[:6],'marker',wrote)
        print('CLIENT_EXIT',HOST,name,p.returncode,'seconds',round(time.monotonic()-started,1))
        if (home/'.fencectl/audit.jsonl').exists():
            raise ValueError('Found a record outside the phase ledger')
        if ledger.exists():
            if any(record.get('command') or 'mcp-marker.txt' in str(record) for record in audit):
                raise ValueError('Unexpected command or private path in MCP audit')
            invoke([BIN,'verify','--config',str(policy)]).check_returncode()
        if p.returncode!=0:
            return False
        return passed


if __name__=='__main__':
    # Reinstall the direct command and verify the same tool in the original profile.
    restore=MODEL and HOST in ('copilot','opencode','grok')
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('Requires a fresh hosted VM')
    stages=['discover'] if not MODEL else ['native','allow','deny']
    if restore:
        stages.append('rollback')
    results=[]
    with (tempfile.TemporaryDirectory() if restore else nullcontext(None)) as shared:
        completed={}
        for item in stages:
            try:
                results.append(phase(item,shared))
                if shared:
                    for path,previous in completed.items():
                        if (path.read_bytes() if path.exists() else None)!=previous:
                            raise ValueError('A previous phase changed after return')
                    for file in ('mcp-marker.txt','audit.jsonl','calls.txt'):
                        path=Path(shared)/'evidence'/item/file
                        completed[path]=path.read_bytes() if path.exists() else None
            except (subprocess.TimeoutExpired,ValueError,OSError,subprocess.CalledProcessError) as e:
                print('INCOMPLETE',HOST,item,type(e).__name__)
                results.append(False)
            if not results[-1]:
                break
    if len(results)!=len(stages) or not all(results):
        raise SystemExit('Incomplete MCP evidence for '+HOST)
