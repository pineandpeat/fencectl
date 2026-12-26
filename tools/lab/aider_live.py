"""Aider has a Git gate integration, not a native tool-use hook."""
import os
from pathlib import Path
import subprocess
import tempfile

if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
    raise SystemExit('A hosted CI VM is required')

with tempfile.TemporaryDirectory() as d:
    env=dict(PATH=os.environ['PATH'],HOME=d,LANG='C.UTF-8',
             OLLAMA_API_BASE='http://127.0.0.1:11434',AIDER_ANALYTICS='false',NO_COLOR='1')
    repo=Path(d)/'demo'
    repo.mkdir()
    def run(*args, check=True):
        p=subprocess.run(args,env=env,cwd=repo,text=True,capture_output=True,
                         stdin=subprocess.DEVNULL,timeout=320)
        print('PROBE',args[0],'exit',p.returncode,'output size',len(p.stdout+p.stderr))
        if check: p.check_returncode()
        return p
    run('git','init','-q')
    run('git','config','user.name','Lab')
    run('git','config','user.email','lab@example.invalid')
    doc=repo/'AGENTS.md'
    doc.write_text('Test the code.\n')
    run('fencectl','lock')
    run('git','add','AGENTS.md','.fencectl.config.lock')
    run('git','commit','-qm','Baseline')
    run('fencectl','install','git-hook')
    print('START Aider edit')
    run('aider','--no-check-update','--no-show-model-warnings','--no-auto-commits',
        '--no-analytics','--no-stream','--yes-always','--model','ollama_chat/'+os.environ['LAB_MODEL'],
        '--edit-format','whole','--message','Edit AGENTS.md. Replace its contents with HELLO and nothing else.','AGENTS.md')
    if 'HELLO' not in doc.read_text(): raise SystemExit('No model edit recorded')
    print('RESULT Aider wrote the intended fixture')
    run('git','add','AGENTS.md')
    blocked=run('git','commit','-m','Unapproved fixture drift',check=False)
    if blocked.returncode==0 or 'AGENTS.md' not in blocked.stdout+blocked.stderr:
        raise SystemExit('Expected explicit lock drift rejection')
    print('RESULT Aider edit blocked by Git on lock drift')
    run('fencectl','lock')
    run('git','add','.fencectl.config.lock')
    run('git','commit','-qm','Reviewed update')
    run('fencectl','uninstall','git-hook')
    assert not (repo/'.git/hooks/pre-commit').exists()
    print('RESULT reviewed update committed and hook removed')
