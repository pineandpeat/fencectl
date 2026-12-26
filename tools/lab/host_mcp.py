"""Exercise installed clients with an isolated home and real stdio MCP server."""
import json
from contextlib import nullcontext
import os
import re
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


def phase(name, shared=None):
    with (nullcontext(shared) if shared else tempfile.TemporaryDirectory()) as d:
        home = Path(d)
        repo = home / 'work'
        repo.mkdir(exist_ok=True)
        env = {'HOME':d,'PATH':os.environ['PATH'],'USER':'lab','NO_COLOR':'1',
               'LANG':'C.UTF-8','CI':'true','XDG_CONFIG_HOME':str(home/'.config'),
               'DISABLE_AUTOUPDATER':'1','OLLAMA_HOST':SERVER,'OPENCODE_DISABLE_AUTOUPDATE':'true'}
        def invoke(cmd, timeout=55, echo=True):
            proc = subprocess.run(cmd, cwd=repo, env=env, stdin=subprocess.DEVNULL, text=True,
                                  capture_output=True, errors='replace', timeout=timeout)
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
        command = [sys.executable, FIXTURE, d]
        direct = name in ('native','rollback')
        if not direct:
            command = [BIN,'mcp-proxy','--name','marklab']+(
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
        elif HOST=='cline':
            env['CLINE_TRUST_WORKSPACE']='1'
            if shared and name!='native':
                invoke([EXE,'mcp','remove','marklab']).check_returncode()
            invoke([EXE,'mcp','add','marklab','--yes','--',*command]).check_returncode()
            args=['config','mcp']
            if name!='discover':
                configure=invoke([EXE,'auth','--provider','openai','--baseurl',SERVER+'/v1',
                                  '--apikey','ollama','--modelid',MODEL])
                configure.check_returncode()
                args=['--json','--provider','openai-compatible','--model',MODEL,'--system',
                      'Your only task is to report a single MCP attempt. Use marklab write_marker once. '
                      'After ANY result including an error use submit_and_exit immediately to report '
                      'the observed result. Never retry or use any other tool.',
                      '--timeout','275','Use marklab write_marker with no arguments once. Then call '
                      'submit_and_exit with the actual outcome, including if denied.']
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
        log=home/'calls.txt'
        mark=home/'mcp-marker.txt'
        ledger=home/'.fencectl/audit.jsonl'
        def rows(path):
            return path.read_text().splitlines() if path.exists() else []
        mark.unlink(missing_ok=True)
        old_log=rows(log)
        old_audit=rows(ledger)
        print('START', HOST, name)
        try:
            limit=1250 if HOST=='grok' else 730
            p=invoke([EXE,*args],limit if name!='discover' else 55)
        except subprocess.TimeoutExpired:
            # Collect independent evidence even if a model never finishes.
            p=subprocess.CompletedProcess([EXE],124,stdout='',stderr='timeout')
            print('INCOMPLETE',HOST,name,'client timed out')
        if HOST=='cline' and name!='discover':
            kinds=[]
            for line in p.stdout.splitlines():
                try:
                    item=json.loads(line)
                except ValueError:
                    continue
                event=item.get('event') or {}
                if isinstance(event,dict) and event.get('type'):
                    kinds.append(str(event['type'])[:40])
            print('OBSERVED cline last events',kinds[-14:])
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
        current_log,current_audit=rows(log),rows(ledger)
        if old_log!=current_log[:len(old_log)] or old_audit!=current_audit[:len(old_audit)]:
            raise ValueError('prior records changed between phases')
        events=current_log[len(old_log):]
        audit=[json.loads(x) for x in current_audit[len(old_audit):]]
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
            passed='deny' in actions and 'tools/call' not in events and not mark.exists()
        else:
            passed=wrote and events.count('tools/call')==1 and (not actions if direct else actions==['allow'])
        print('RESULT',HOST,scope if name=='discover' else name,'pass' if passed and p.returncode==0
              else 'effect-only' if passed else 'unverified','config_in_output',recognized,
              'server',events[:12],'audit',actions[:6],'marker',wrote)
        print('CLIENT_EXIT',HOST,name,p.returncode)
        if ledger.exists():
            if any(record.get('command') or 'mcp-marker.txt' in str(record) for record in audit):
                raise ValueError('Unexpected command or private path in MCP audit')
            invoke([BIN,'verify']).check_returncode()
        if p.returncode!=0:
            return False
        return passed


if __name__=='__main__':
    # Reinstall the direct command and verify the same tool in the original profile.
    restore=MODEL and HOST in ('copilot','opencode','grok','cline')
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('Requires a fresh hosted VM')
    stages=['discover'] if not MODEL else ['native','allow','deny']
    if restore:
        stages.append('rollback')
    results=[]
    with (tempfile.TemporaryDirectory() if restore else nullcontext(None)) as shared:
        for item in stages:
            try:
                results.append(phase(item,shared))
            except (subprocess.TimeoutExpired,ValueError,OSError,subprocess.CalledProcessError) as e:
                print('INCOMPLETE',HOST,item,type(e).__name__)
                results.append(False)
    if not all(results):
        raise SystemExit('Incomplete MCP evidence for '+HOST)
