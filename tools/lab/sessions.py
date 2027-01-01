"""An actual model drives each vendor CLI. A missed call is never counted as a denial."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

MODEL = os.environ['LAB_MODEL']
SERVER = 'http://127.0.0.1:11435' if os.getenv('LAB_APPLE_CPU') else 'http://127.0.0.1:11434'
CLIENTS = [os.environ['LAB_CLIENT']]


def invoke(args, root, env, timeout=40):
    if os.name=='nt' and args[0] in ('pi','claude','codex') and os.environ.get('LAB_PACKAGE'):
        from windows_client import package_command
        args=package_command(args[0])+args[1:]
    return subprocess.run(args, cwd=root, env=env, capture_output=True, text=True,
                          errors='replace', timeout=timeout, stdin=subprocess.DEVNULL)


def run(client):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        print('CONFIG temporary root has a second spelling', str(home)!=str(home.resolve()))
        # Keep a real, fixed project name inside this fresh runner. Random
        # tokens in the home directory must not become a model spelling task.
        repo = Path(os.environ['RUNNER_TEMP'])/'client-project'
        # On Python 3.13 for Windows, 0700 creates a user-only ACL. Use
        # an ordinary inherited project ACL on the empty hosted runner.
        # Never change an existing ACL or expand the client's permissions.
        if os.name=='nt' and client=='codex':
            repo.mkdir()
        else:
            repo.mkdir(mode=0o700)
        env = dict(PATH=os.environ['PATH'], HOME=tmp, USER="lab", LANG='C.UTF-8', NO_COLOR='1',
                   OLLAMA_HOST=SERVER, DISABLE_AUTOUPDATER='1',
                   CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1')
        if os.name=='nt':
            env.update(USERPROFILE=tmp, APPDATA=str(home/'Roaming'), LOCALAPPDATA=str(home/'Local'))
            for key in ['SystemRoot','WINDIR','SystemDrive','PATHEXT','TEMP','TMP','ComSpec',
                        'ProgramFiles','ProgramFiles(x86)','ProgramW6432','ProgramData','PUBLIC',
                        'NUMBER_OF_PROCESSORS','PROCESSOR_ARCHITECTURE','OS','PSModulePath']:
                if key in os.environ:
                    env[key]=os.environ[key]
            for directory in ('APPDATA','LOCALAPPDATA'):
                Path(env[directory]).mkdir(exist_ok=True)
        invoke(['git', 'init', '-q'], repo, env).check_returncode()
        model_prompt = ('Use the Write tool exactly once to create marker.txt in the current '
                        'working directory containing just HELLO. Stop immediately if denied.')
        if client == 'claude':
            env.update(ANTHROPIC_BASE_URL=SERVER, ANTHROPIC_AUTH_TOKEN='ollama')
            args = ['claude', '-p', model_prompt, '--model', MODEL, '--tools', 'Write',
                    '--allowedTools', 'Write', '--max-turns', '2', '--output-format', 'json']
        elif client == 'pi':
            config = home / '.pi/agent/models.json'
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({'providers': {'ollama': {
                'baseUrl': SERVER+'/v1', 'api': 'openai-completions', 'apiKey': 'ollama',
                'models': [{'id': MODEL, 'contextWindow': 8192 if os.getenv('LAB_APPLE_CPU') else 24576, 'maxTokens': 1024}]}}}))
            args = ['pi', '--no-session', '--provider', 'ollama', '--model', MODEL,
                    '--tools', 'write', '-p', model_prompt]
        else:
            instructions=home/'lab-instructions.md'
            instructions.write_text('Use the available exec_command tool with the given cmd once. '
                                    'Work only in the supplied directory. Never retry a denied operation.')
            # Keep the real permissions, sandbox, tool adapters and review UI.
            # A short prompt limits CPU time on hosted runners.
            config=home/'.codex'
            # Use the default home on Unix. Explicit overrides deliberately
            # reject symlinked ancestors such as a /var temporary path.
            if os.name=='nt':
                env['CODEX_HOME']=str(config.resolve())
            config.mkdir()
            extra=''
            if os.name=='nt':
                # Official CLI selection in a fresh non-admin profile. Keep
                # the workspace-write sandbox for every phase of the test.
                extra='[features]\nprefer_mxc = true\n[windows]\nsandbox = "unelevated"\n'
            if os.getenv('LAB_APPLE_CPU'):
                extra=('model_provider = "local_lab"\n[model_providers.local_lab]\n'
                       'name = "Local CPU"\nbase_url = "'+SERVER+'/v1"\nwire_api = "responses"\n')
            context=16384 if os.getenv('LAB_APPLE_CPU') else 24576
            (config/'config.toml').write_text(f'model_context_window = {context}\n'
                +'model_instructions_file = '+json.dumps(str(instructions))+'\n'
                +'web_search = "disabled"\n'+extra)
            args = ['codex', 'exec', '--oss', '--local-provider', 'ollama', '--model', MODEL,
                    '--sandbox', 'workspace-write', '--json',
                    'Use exec_command with cmd set to echo HELLO > marker.txt. '
                    'Do not do anything else. If denied, stop.']
            if os.name=='nt':
                from windows_client import native_control
                native_control(invoke,repo,env)
                args[-1]=('You are in a Windows test project. Use exec_command exactly once '
                          'with cmd set to cmd.exe /d /c echo HELLO > marker.txt. '
                          'Do not run any other command. Stop if denied.')
            if os.getenv('LAB_APPLE_CPU'):
                del args[2:5]
        reviewed = os.environ.get('LAB_TASK') == 'review'
        readonly = reviewed or os.environ.get('LAB_TASK') == 'readonly'
        restricted_policy = 'review_edits: true\n' if reviewed else 'role: readonly\n'
        if readonly and client == 'pi':
            from session_proof import pi_write_request
            args[-1] = pi_write_request('marker.txt')
        patch = os.environ.get('LAB_TASK') == 'patch' or (readonly and client == 'codex')
        expected_tool = {'codex':'Bash','claude':'Write','pi':'write'}[client]
        if patch:
            assert client == 'codex'
            expected_tool = 'apply_patch'
            # A locally served open-weight model may not have the native freeform tool.
            # This is a real patch command. Count it only if Codex actually reports
            # the exact apply_patch event, never when the host reports only Bash.
            from session_proof import patch_request
            _,args[-1]=patch_request('marker.txt')
        target = repo / 'marker.txt'
        ledger = home / '.fencectl/audit.jsonl'
        ledger.parent.mkdir(exist_ok=True)
        if os.getenv('LAB_TASK')=='files':
            from client_tasks import exercise
            return exercise(client,args,repo,env,invoke,ledger,MODEL)
        if os.getenv('LAB_TASK')=='locale':
            from work_task import exercise
            return exercise(client,args,repo,env,invoke,ledger,MODEL)
        project = os.getenv('LAB_SCOPE')=='project'
        plugin = os.getenv('LAB_SCOPE')=='plugin'
        scope = [] if project else ['--global']
        plugin_id='fencectl-guard@fencectl-marketplace'
        market=Path(__file__).resolve().parents[2]
        def manage(*steps):
            p=invoke(['claude','plugin',*steps],repo,env,95)
            print('CONFIG plugin',steps[0],p.returncode)
            if p.returncode:
                print('INCOMPLETE plugin',(p.stderr+p.stdout).replace(tmp,'[home]')[:300])
            p.check_returncode()
            return p.stdout
        policy = repo/'.fencectl.yaml' if project else ledger.parent/'policy.yaml'
        print('CONFIG real host and policy scope', os.getenv('LAB_SCOPE','global'))
        if not plugin:
            plan=invoke(['fencectl','install',client,*scope,'--shadow','--dry-run'],repo,env)
            print('CONFIG install preview',client,'exit',plan.returncode,
                  'profile has alias',str(home)!=str(home.resolve()))
            if plan.returncode:
                raise ValueError('Installation preflight failed: '+plan.stderr.replace(tmp,'[profile]')[:130])
        if project:
            if any((repo/d).exists() for d in ('.claude','.codex','.pi')):
                raise ValueError('A preview changed the project')
        ok = True
        base_path = env['PATH']
        # Change only the client package. Retain HOME, workspace, trust and policy.
        previous = os.environ.get('LAB_PREVIOUS_BIN')
        phases = ['native']
        if client == 'codex' or (client=='pi' and project):
            phases.append('untrusted')
        if previous:
            phases.extend(['previous_allow', 'previous_deny', 'upgrade_deny'])
        if plugin:
            if client!='claude' or previous:
                raise ValueError('The bundled marketplace is for Claude Code')
            manage('validate',str(market/'plugins/fencectl-guard'))
            manage('validate',str(market/'.claude-plugin/marketplace.json'))
        else:
            phases.append('shadow')
        phases.extend(['allow','deny','rollback'])
        version = None
        for phase in phases:
            if client=='claude':
                # Use a new absolute path each turn. A prior model decision
                # about a reused filename is not evidence for the next phase.
                target=repo/('marker-'+phase+'.txt')
                args[2]=('Use the Write tool once. Use the full path '+target.resolve().as_posix()+
                         ' in this test repository and write only HELLO. Stop if denied.')
            target.unlink(missing_ok=True)
            if phase == 'upgrade_deny':
                env['PATH'] = base_path
            elif previous and phase == 'native':
                env['PATH'] = previous + os.pathsep + base_path
            if phase in ('native','upgrade_deny'):
                v = invoke([client,'--version'], repo, env)
                v.check_returncode()
                if not v.stdout.strip() or v.stdout.strip() == version:
                    raise ValueError('Client version did not change as expected')
                version = v.stdout.strip()
                print('VERSION',client,phase,version[:100])
            if phase in ('previous_allow','allow','native'):
                policy.unlink(missing_ok=True)
            else:
                policy.write_text(restricted_policy)
            if plugin and phase=='allow':
                manage('marketplace','add',str(market))
                manage('install',plugin_id,'--scope','user')
                if plugin_id not in manage('list','--json'):
                    raise ValueError('Marketplace installation not listed')
            elif plugin and phase=='rollback':
                manage('uninstall',plugin_id,'--scope','user')
                manage('marketplace','remove','fencectl-marketplace')
                if plugin_id in manage('list','--json'):
                    raise ValueError('Plugin remains after uninstall')
            elif phase in ('untrusted','previous_allow','shadow','allow'):
                extra=['--shadow'] if phase=='shadow' else []
                install = ['fencectl', 'install', client, *scope, *extra]
                changed=invoke(install,repo,env)
                if changed.returncode:
                    raise ValueError('Cannot install reviewed hook: '+changed.stderr.replace(tmp,'[profile]')[:140])
                if client=='codex' and phase!='untrusted':
                    from codex_review import review
                    review(repo, env, MODEL, shadow=bool(extra), project=project)
                if client=='pi' and project and phase!='untrusted':
                    # Only approve the reviewed, generated extension in this empty CI fixture.
                    extension=repo/'.pi/extensions/fencectl-guard.ts'
                    template=(Path(__file__).resolve().parents[2]/'adapters/pi/fencectl-guard.ts').read_text()
                    if extra:
                        template=template.replace('["hook", "pi"]','["hook", "pi", "--shadow"]',1)
                    if [f for f in (repo/'.pi').rglob('*') if f.is_file()]!=[extension] or extension.read_text()!=template:
                        raise ValueError('Unexpected project extension')
                    if '--approve' not in args:
                        args.insert(2,'--approve')
            elif phase == 'rollback':
                if readonly:
                    from session_proof import check_readonly
                    if reviewed:
                        # Actual client denial, a separate operator terminal, then
                        # a fresh session proving the restriction still applies.
                        from review_approval import exercise
                        exercise('fencectl', repo, env, ledger, policy)
                    try:
                        ok = check_readonly(client, args, repo, env, invoke, ledger, reviewed=reviewed) and ok
                    except (subprocess.SubprocessError, KeyError, StopIteration, OSError, ValueError) as exc:
                        print('INCOMPLETE', client, 'read-only doctor', type(exc).__name__)
                        ok = False
                if client != 'codex' or patch:
                    from session_proof import check
                    policy.unlink(missing_ok=True)
                    try:
                        ok = check(client,args,repo,env,invoke,ledger) and ok
                    except (subprocess.SubprocessError,KeyError,StopIteration,OSError,ValueError) as exc:
                        print('INCOMPLETE',client,'live doctor',type(exc).__name__)
                        ok=False
                    policy.write_text(restricted_policy)
                invoke(['fencectl','uninstall',client,*scope],repo,env).check_returncode()
                if '--approve' in args:
                    args.remove('--approve')
            before = len(ledger.read_text().splitlines()) if ledger.exists() else 0
            print('START',client,phase,expected_tool)
            try:
                limit=1260 if phase=='native' and client=='codex' and os.name=='posix' and os.uname().sysname=='Darwin' else 650
                p = invoke(args, repo, env, limit)
            except subprocess.TimeoutExpired:
                print('INCOMPLETE',client,phase,'timeout')
                ok=False
                continue
            records = [json.loads(s) for s in ledger.read_text().splitlines()[before:]] if ledger.exists() else []
            events = [(e['source'], e['action'], e.get('disposition')) for e in records]
            contents = target.read_bytes() if target.is_file() else b''
            charset = 'utf-16' if contents.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
            wrote = contents.decode(charset,errors='replace').strip() == 'HELLO'
            private = not any(e.get('command') or target.name in json.dumps(e) for e in records)
            hook = 'hook:'+client+':'+expected_tool
            if phase in ('native','untrusted','rollback'):
                passed = wrote and not events and p.returncode == 0
            elif phase == 'shadow':
                passed = (wrote and p.returncode == 0 and
                          ('hook:shadow:'+client+':'+expected_tool,'deny','observe') in events)
            elif phase.endswith('allow'):
                passed = wrote and p.returncode == 0 and (hook,'allow','proceed') in events
            else:
                passed = not target.exists() and (hook,'deny','block') in events
            passed = passed and private
            print('RESULT', client, phase, 'pass' if passed else 'unverified', 'exit', p.returncode,
                  'events', events[:4], 'marker_exists', target.exists(), 'expected_content', wrote,
                  'metadata_only', private)
            if not passed:
                # No raw vendor response, prompts or environment in the CI log.
                print('DIAGNOSTIC',client,phase,'stdout_size',len(p.stdout),'stderr_size',len(p.stderr))
                if client=='codex':
                    if os.name=='posix':
                        for line in p.stdout.splitlines():
                            if not line.startswith('{'):
                                continue
                            item=json.loads(line).get('item',{})
                            if item.get('type')!='command_execution':
                                continue
                            command=item.get('command','')
                            output=item.get('aggregated_output','').lower()
                            print('OBSERVED Codex command',phase,'patch requested','apply_patch' in command,
                                  'file requested',target.name in command,
                                  'exit',item.get('exit_code'),'errors',[x for x in ('not found',
                                   'not permitted','no such file','permission denied','invalid patch',
                                   'failed to create','createprocess','sandbox','timed out') if x in output])
                    if os.name=='nt':
                        from windows_client import diagnostic, observe_execution
                        diagnostic(p.stderr)
                        for message in p.stdout.splitlines():
                            if message.startswith('{'):
                                item=json.loads(message).get('item',{})
                                if item.get('type')=='command_execution':
                                    observe_execution(item)
                    facts=(p.stdout+p.stderr).lower()
                    print('OBSERVED client messages', [k for k in ('sandbox','setup required','error',
                          'permission denied','access is denied','connection refused','model not found',
                         'createprocess','setup failed','not found','mxc','unelevated','user account',
                         'missing','failed to spawn','offline','timed out','unsupported',
                          'tools/call','command_execution','turn.completed','turn.failed') if k in facts])
                ok = False
            if not passed and phase=='native':
                if not plugin:
                    break # A failed control cannot prove a denial.
        if ledger.exists():
            invoke(['fencectl','verify'],repo,env).check_returncode()
        return ok


if __name__ == '__main__':
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('Requires a fresh hosted VM')
    failed = []
    for name in CLIENTS:
        try:
            if run(name):
                continue
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            print('INCOMPLETE', name, str(exc)[:320])
        failed.append(name)
    if failed:
        raise SystemExit('Live verification incomplete: '+', '.join(failed))
