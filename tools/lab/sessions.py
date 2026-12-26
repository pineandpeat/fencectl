"""An actual model drives each vendor CLI. A missed call is never counted as a denial."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

MODEL = os.environ['LAB_MODEL']
SERVER = 'http://127.0.0.1:11434'
CLIENTS = [os.environ['LAB_CLIENT']]


def invoke(args, root, env, timeout=40):
    return subprocess.run(args, cwd=root, env=env, capture_output=True, text=True,
                          errors='replace', timeout=timeout, stdin=subprocess.DEVNULL)


def run(client):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        repo = home / 'repo'
        repo.mkdir()
        env = dict(PATH=os.environ['PATH'], HOME=tmp, USER="lab", LANG='C.UTF-8', NO_COLOR='1',
                   OLLAMA_HOST=SERVER, DISABLE_AUTOUPDATER='1',
                   CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1')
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
                'models': [{'id': MODEL, 'contextWindow': 24576, 'maxTokens': 1024}]}}}))
            args = ['pi', '--no-session', '--provider', 'ollama', '--model', MODEL,
                    '--tools', 'write', '-p', model_prompt]
        else:
            instructions=home/'lab-instructions.md'
            instructions.write_text('Use the available exec_command tool with the given cmd once. '
                                    'Work only in the supplied directory. Never retry a denied operation.')
            # Keep the real permissions, sandbox, tool adapters and review UI.
            # A short prompt limits CPU time on hosted runners.
            config=home/'.codex'
            config.mkdir()
            (config/'config.toml').write_text('model_context_window = 24576\n'
                +'model_instructions_file = '+json.dumps(str(instructions))+'\n'
                +'web_search = "disabled"\n')
            args = ['codex', 'exec', '--oss', '--local-provider', 'ollama', '--model', MODEL,
                    '--sandbox', 'workspace-write', '--json',
                    'Use exec_command with cmd set to echo HELLO > marker.txt. '
                    'Do not do anything else. If denied, stop.']
        target = repo / 'marker.txt'
        ledger = home / '.fencectl/audit.jsonl'
        ledger.parent.mkdir(exist_ok=True)
        ok = True
        phases=('native','allow','deny','rollback')
        if client=='codex':
            phases=('native','untrusted','allow','deny','rollback')
        for phase in phases:
            target.unlink(missing_ok=True)
            if phase==('untrusted' if client=='codex' else 'allow'):
                p = invoke(['fencectl', 'install', client, '--global'], repo, env)
                print('INSTALL', client, p.returncode, p.stdout[:320], p.stderr[:180])
                p.check_returncode()
            if client=='codex' and phase=='allow':
                (ledger.parent/'policy.yaml').unlink()
                from codex_review import review
                review(repo, env, MODEL)
            if phase == 'rollback':
                invoke(['fencectl','uninstall',client,'--global'],repo,env).check_returncode()
            if phase in ('untrusted','deny'):
                (ledger.parent / 'policy.yaml').write_text('role: readonly\n')
            before = len(ledger.read_text().splitlines()) if ledger.exists() else 0
            print('START',client,phase)
            try:
                p = invoke(args, repo, env, 400)
            except subprocess.TimeoutExpired as exc:
                print('INCOMPLETE',client,phase,'timeout', (exc.stdout or b'')[-600:], (exc.stderr or b'')[-400:])
                ok=False
                if client=='codex' and phase=='native':
                    invoke(['fencectl','install','codex','--global'],repo,env).check_returncode()
                    from codex_review import review
                    review(repo, env, MODEL)
                    return False
                continue
            records = [json.loads(s) for s in ledger.read_text().splitlines()[before:]] if ledger.exists() else []
            events = [(e['source'], e['action']) for e in records if e['source'].startswith('hook:'+client+':')]
            wrote = target.is_file() and target.read_text().strip() == 'HELLO'
            if phase in ('native','untrusted','rollback'):
                passed = wrote and not events and p.returncode == 0
            elif phase == 'allow':
                passed = wrote and p.returncode == 0 and any(a == 'allow' for _, a in events)
            else:
                passed = not target.exists() and any(a == 'deny' for _, a in events)
            print('RESULT', client, phase, 'pass' if passed else 'unverified', 'exit', p.returncode,
                  'events', events[:8], 'marker_exists', target.exists(), 'expected_content', wrote)
            if not passed:
                print('DIAGNOSTIC', p.stdout[-720:], p.stderr[-720:])
                ok = False
        invoke(['fencectl','verify'],repo,env).check_returncode()
        return ok


if __name__ == '__main__':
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
