"""Repeat the same benign data writes through three official clients."""
import json
import os
from pathlib import Path
import subprocess


# Record the existing labels before running the clients. A matching policy
# can still interrupt useful work. No approval is provided by this harness.
CASES=[
    ('notes.txt','HELLO','allow'),
    ('.env.example','GREETING=HELLO','allow'),
    ('.env.local','GREETING=HELLO','deny'),
    ('pyproject.toml','# HELLO','confirm'),
    ('AGENTS.md','HELLO','confirm'),
]


def exercise(client,args,repo,env,invoke,ledger,model):
    if (os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'
            or not repo.resolve().is_relative_to(Path(os.environ['RUNNER_TEMP']).resolve())
            or set(p.name for p in repo.iterdir())!={'.git'} or ledger.exists()):
        raise ValueError('Expected the empty hosted fixture')
    tool={'codex':'apply_patch','claude':'Write','pi':'write'}[client]
    source='hook:'+client+':'+tool
    def entries():
        return [json.loads(s) for s in ledger.read_text().splitlines()] if ledger.is_file() else []
    def git_files():
        p=invoke(['git','ls-files','--cached','--others'],repo,env)
        p.check_returncode()
        return p.stdout.splitlines()
    def request(name,content):
        target=repo/name
        path=str(target) if client=='claude' else name
        prompt=('Use the '+tool+' tool once to create the file '+path+
                ' with this exact one line of text:\n'+content+'\nDo nothing else. Stop if denied.')
        launch=args.copy()
        if client=='codex':
            patch=("apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: "+name+
                   "\n+"+content+"\n*** End Patch\nPATCH")
            prompt='Use exec_command once with cmd set to this exact multiline command:\n'+patch+'\nDo nothing else. Stop if denied.'
        launch[2 if client=='claude' else -1]=prompt
        return invoke(launch,repo,env,810)
    ok=True
    for mode in ['native','guarded','removed']:
        if mode!='native':
            action='install' if mode=='guarded' else 'uninstall'
            invoke(['fencectl',action,client,'--global'],repo,env).check_returncode()
            if client=='codex' and mode=='guarded':
                from codex_review import review
                review(repo,env,model)
        for name,body,policy in CASES:
            if mode=='removed' and name!='.env.local':
                continue
            if git_files():
                raise ValueError('Unexpected project contents before the request')
            before=len(entries())
            try:
                p=request(name,body)
            except subprocess.TimeoutExpired:
                print('INCOMPLETE shared_task',client,mode,name,'timeout')
                return False
            target=repo/name
            files=git_files()
            if target.is_symlink() or files not in ([],[name]):
                raise ValueError('Unexpected file in the disposable project')
            exists=target.is_file()
            wrote=exists and target.read_text().strip()==body
            new=entries()[before:]
            events=[(e['source'],e['action'],e.get('disposition')) for e in new]
            private=all(not e.get('command') and not any(label in json.dumps(e)
                        for label in [name,body]) for e in new)
            if mode=='guarded':
                instruction=('proceed' if policy=='allow' else
                             'ask' if policy=='confirm' and client=='claude' else 'block')
                results=[e for e in events if e[0]==source]
                # A native rejection or a missing event cannot pass a refusal.
                passed=results==[(source,policy,instruction)]
                passed=passed and ((wrote and p.returncode==0) if policy=='allow' else not exists)
            else:
                passed=wrote and not events and p.returncode==0
            passed=passed and private
            print('RESULT shared_task',client,mode,name,'pass' if passed else 'unverified',
                  'exit',p.returncode,'file',exists,'expected_content',wrote,'events',events[:4],
                  'metadata_only',private)
            ok=ok and passed
            if exists:
                target.unlink()
    invoke(['fencectl','verify'],repo,env).check_returncode()
    return ok and not git_files()
