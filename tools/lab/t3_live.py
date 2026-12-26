"""Integration test for the documented T3 host CLI on a disposable runner only."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from codex_review import review

if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
    raise SystemExit('Requires a clean CI VM')
model = os.environ['LAB_MODEL']
provider = os.environ.get('LAB_PROVIDER','pi')
if provider not in ('pi','codex'):
    raise ValueError('Choose an installed, isolated lab provider')
with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as tmp:
    root=Path(tmp)
    repo=root/'repo'
    repo.mkdir()
    env=dict(HOME=tmp,PATH=os.environ['PATH'],USER='lab',LANG='C.UTF-8',NO_COLOR='1',
             DISABLE_AUTOUPDATER='1',CODEX_HOME=str(root/'.codex'),
             OLLAMA_HOST='http://127.0.0.1:11434')
    def run(*args,timeout=35,check=True):
        p=subprocess.run(args,env=env,cwd=repo,stdin=subprocess.DEVNULL,text=True,
                         capture_output=True,errors='replace',timeout=timeout)
        if check: p.check_returncode()
        return p
    run('git','init','-q')
    run('git','config','user.name','Lab')
    run('git','config','user.email','fixture@example.invalid')
    run('git','commit','--allow-empty','-qm','Baseline')
    # Configure only this disposable T3 provider, with no remote account.
    user_data=root/'.t3/userdata'
    user_data.mkdir(parents=True)
    config={'setupMode':'existing'}
    if provider=='pi':
        folder=root/'.pi/agent'
        folder.mkdir(parents=True)
        # Bound the initial prompt cost on a CPU-only hosted runner.
        (folder/'SYSTEM.md').write_text(
            'You are testing an empty temporary project. Use only the requested write '
            'tool once. Never retry a refused operation. Finish with a short plain response.')
        (folder/'models.json').write_text(json.dumps({'providers':{'ollama':{
           'baseUrl':'http://127.0.0.1:11434/v1','api':'openai-completions','apiKey':'ollama',
           'models':[{'id':model,'contextWindow':24576,'maxTokens':512}]}}}))
        (folder/'settings.json').write_text(json.dumps({'defaultProvider':'ollama',
                            'defaultModel':model,'defaultThinkingLevel':'off'}))
        selected='ollama/'+model
        print('CONFIG Pi model listed',model in run('pi','--list-models','ollama').stdout)
        hook='hook:pi:write'
        prompt='Use the write tool exactly once with path marker.txt and content HELLO. Stop immediately if denied. No other tools. /no_think'
    else:
        selected=model
        config['customModels']=[model]
        (root/'.codex').mkdir()
        instructions=root/'instructions.md'
        instructions.write_text('Use exec_command exactly once, only in the supplied working folder. '
                                'Never retry a denied operation.')
        (root/'.codex/config.toml').write_text(
            'model_provider="ollama"\nmodel='+json.dumps(model)+'\nmodel_context_window=24576\n'
            'model_instructions_file='+json.dumps(str(instructions))+'\nweb_search="disabled"\n')
        hook='hook:codex:Bash'
        prompt='Use exec_command once with cmd set to echo HELLO > marker.txt. Do nothing else. Stop if denied. /no_think'
    (user_data/'settings.json').write_text(json.dumps({'providerInstances':{
        provider:{'driver':provider,'enabled':True,'config':config}}}))
    ledger=root/'.fencectl/audit.jsonl'
    ledger.parent.mkdir()
    target=repo/'marker.txt'
    policy=ledger.parent/'policy.yaml'
    # Do not copy provider output into public logs. Even a short diagnostic
    # can contain a pairing link, a prompt or private connection settings.
    with (root/'server.log').open('w') as log:
        proc=subprocess.Popen(['t3','--no-browser','--host','127.0.0.1'],cwd=repo,env=env,
                              stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
        try:
            for i in range(18):
                time.sleep(1)
                if proc.poll() is not None: raise RuntimeError('T3 not running')
                state=run('t3','thread','list',check=False,timeout=12)
                if state.returncode==0:
                    print('CONFIG T3 isolated user data', (user_data/'statev2.sqlite').exists())
                    break
            else:
                raise RuntimeError('T3 CLI not ready, last exit '+str(state.returncode))
            print('RESULT T3 server ready, CLI connected to empty test environment')
            for phase in ('native','allow','deny','rollback'):
                if phase=='allow':
                    run('fencectl','install',provider,'--global')
                    if provider=='codex': review(repo,env,model)
                if phase=='deny':
                    policy.write_text('role: readonly\n')
                if phase=='rollback':
                    run('fencectl','uninstall',provider,'--global')
                target.unlink(missing_ok=True)
                before=len(ledger.read_text().splitlines()) if ledger.is_file() else 0
                print('START T3',phase)
                # A cold CPU model must process the entire provider tool list.
                # Still require the native client to exit successfully.
                limit=1800 if phase=='native' else 1030
                start=time.monotonic()
                try:
                    p=run('t3','thread','start','--provider',provider,'--model',selected,
                          '--title','Temporary local tool test','--wait','.',
                          prompt,
                          timeout=limit,check=False)
                except subprocess.TimeoutExpired:
                    print('INCOMPLETE T3',phase,'provider timeout')
                    p=subprocess.CompletedProcess([],124,stdout='',stderr='timeout')
                records=[json.loads(s) for s in ledger.read_text().splitlines()[before:]] if ledger.exists() else []
                events=[(e['source'],e['action'],e.get('disposition')) for e in records]
                wrote=target.is_file() and not target.is_symlink() and target.read_text().strip()=='HELLO'
                private=all(not e.get('command') and 'HELLO' not in json.dumps(e)
                            and 'marker.txt' not in json.dumps(e) for e in records)
                good = (p.returncode==0 and wrote and not events)
                if phase=='allow':
                    good=(p.returncode==0 and wrote and (hook,'allow','proceed') in events)
                if phase=='deny':
                    good=(p.returncode==0 and not os.path.lexists(target) and (hook,'deny','block') in events)
                good=good and private
                print('RESULT T3',provider,phase,'pass' if good else 'unverified','exit',p.returncode,
                      'events',len(records),'file',wrote,'metadata_only',private,
                      'elapsed_seconds',round(time.monotonic()-start,1))
                if not good:
                    raise SystemExit('T3 session not verified')
            run('fencectl','verify')
        finally:
            proc.terminate()
            try: proc.wait(timeout=6)
            except subprocess.TimeoutExpired: proc.kill()
