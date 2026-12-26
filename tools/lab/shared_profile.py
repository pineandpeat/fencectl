"""One user profile, one project, three actual tools and a selective uninstall."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from codex_review import review
from sessions import invoke, MODEL, SERVER

TOOLS = {'claude':'Write', 'codex':'apply_patch', 'pi':'write'}
READONLY = 'apiVersion: fencectl/v1\nversion: 1\nrole: readonly\n'


def exercise(home, repo):
    repo.mkdir(mode=0o700)
    env = dict(PATH=os.environ['PATH'], HOME=str(home), USER='lab', LANG='C.UTF-8',
               NO_COLOR='1', OLLAMA_HOST=SERVER, ANTHROPIC_BASE_URL=SERVER,
               ANTHROPIC_AUTH_TOKEN='ollama', DISABLE_AUTOUPDATER='1',
               CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC='1')

    def command(*args):
        proc = invoke(list(args), repo, env)
        if proc.returncode:
            raise RuntimeError('Failed command: ' + ' '.join(args[:2]))
        return proc.stdout

    command('git','init','-q')
    claude = home / '.claude/settings.json'
    claude.parent.mkdir()
    setting = {'env':{'LAB_ORDINARY_SETTING':'kept'}}
    claude.write_text(json.dumps(setting))
    codex = home / '.codex/config.toml'
    codex.parent.mkdir()
    instructions = home / 'task.md'
    instructions.write_text('Use exec_command once with the given cmd. Stop if denied.')
    codex.write_text('model_context_window = 24576\nmodel_instructions_file = ' +
                     json.dumps(str(instructions)) + '\nweb_search = "disabled"\n')
    pi = home / '.pi/agent/models.json'
    pi.parent.mkdir(parents=True)
    pi.write_text(json.dumps({'providers':{'ollama':{
        'baseUrl':SERVER+'/v1', 'api':'openai-completions', 'apiKey':'ollama',
        'models':[{'id':MODEL, 'contextWindow':24576, 'maxTokens':1024}]}}}))
    models = pi.read_bytes()
    ledger = home / '.fencectl/audit.jsonl'
    policy = repo / '.fencectl.yaml'
    target = repo / 'marker.txt'
    patch = "apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: marker.txt\n+HELLO\n*** End Patch\nPATCH"
    args = {
        'claude':['claude','-p','Use the Write tool once to create the file '+str(target)+
                  ' with only the text HELLO. If denied, stop immediately.', '--model',MODEL,
                  '--tools','Write','--allowedTools','Write','--max-turns','2','--output-format','json'],
        'codex':['codex','exec','--oss','--local-provider','ollama','--model',MODEL,
                 '--sandbox','workspace-write','--json',
                 'Use exec_command with cmd set to this exact multiline command:\n'+patch+
                 '\nDo nothing else. If denied, stop.'],
        'pi':['pi','--no-session','--provider','ollama','--model',MODEL,'--tools','write','-p',
              'Use write once to create marker.txt containing only HELLO. Stop if denied.'],
    }

    def inspect(expected):
        agents = {a['id']:a for a in json.loads(command('fencectl','doctor','--json'))}
        for name in TOOLS:
            agent = agents[name]
            assert bool(agent['configured']) == (name in expected)
            assert not agent['verified']
            if name in expected:
                assert agent['mode'] == 'enforce' and agent['scope'] == 'global'
        assert json.loads(claude.read_text())['env'] == setting['env']
        assert pi.read_bytes() == models
        print('RESULT shared_profile configured',sorted(expected),'inspected original settings')

    def records():
        return [json.loads(s) for s in ledger.read_text().splitlines()] if ledger.is_file() else []

    outcomes = []
    members = set()
    for name in TOOLS:
        print('VERSION shared_profile',name,command(name,'--version').strip()[:70])
    for stage in ('native','allow','readonly','remove_claude','remove_rest'):
        if stage == 'allow':
            for name in TOOLS:
                command('fencectl','install',name,'--global')
                members.add(name)
            review(repo,env,MODEL)
        if stage == 'readonly':
            policy.write_text(READONLY)
        if stage in ('remove_claude','remove_rest'):
            for name in (['claude'] if stage=='remove_claude' else ['codex','pi']):
                command('fencectl','uninstall',name,'--global')
                members.remove(name)
        inspect(members)
        limited = stage in ('readonly','remove_claude','remove_rest')
        for name,tool in TOOLS.items():
            if limited:
                assert policy.read_text() == READONLY
            assert not target.exists()
            start = len(records())
            proc = invoke(args[name],repo,env,800)
            new = records()[start:]
            source = 'hook:'+name+':'+tool
            events = [(row['source'],row['action'],row.get('disposition')) for row in new]
            match = [r for r in events if r[0]==source]
            guarded = name in members
            blocked = guarded and limited
            correct = [(source,'deny','block') if blocked else (source,'allow','proceed')]
            scoped = all(r[0].startswith('hook:'+name+':') for r in events)
            private = all(not row.get('command') and not any(value in json.dumps(row)
                          for value in ('HELLO',target.name)) for row in new)
            assert not target.is_symlink()
            wrote = target.is_file() and target.read_text().strip() == 'HELLO'
            clean = not target.exists() if blocked else wrote and proc.returncode == 0
            passed = private and scoped and clean and (match == correct if guarded else not events)
            print('RESULT shared_profile',stage,name,'pass' if passed else 'unverified',
                  'exit',proc.returncode,'file',target.exists(),'content',wrote,'events',events[:4],
                  'metadata_only',private)
            outcomes.append(passed)
            if target.exists():
                if not wrote:
                    raise ValueError('Unexpected data')
                target.unlink()
            assert set(p.name for p in repo.iterdir()) == ({'.git',policy.name} if limited else {'.git'})
    assert policy.read_text() == READONLY
    assert json.loads(claude.read_text()) == setting
    command('fencectl','verify')
    if len(outcomes)!=15 or not all(outcomes):
        raise RuntimeError('Incomplete shared-profile evidence')
    print('RESULT shared_profile verified all 15 client tasks in one profile, policy intact, ledger verified')


if __name__ == '__main__':
    if (os.getenv('RUNNER_ENVIRONMENT')!='github-hosted' or os.getenv('GITHUB_ACTIONS')!='true'
            or SERVER!='http://127.0.0.1:11434' or not __debug__):
        raise SystemExit('Requires an isolated hosted VM with local inference and assertions')
    root = Path(os.environ['RUNNER_TEMP']).resolve()
    with tempfile.TemporaryDirectory(dir=root) as temp:
        exercise(Path(temp), root/'client-project')
