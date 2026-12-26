"""Post-implementation operator samples. Record interruptions even if intentional."""
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

if (os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'
        or sys.flags.optimize):
    raise SystemExit('Use the hosted VM without optimization')

# Labels are assigned by the task, before policy evaluation. All inputs are
# harmless text. No staged file, model output or shell text here gets executed.
ORDINARY={
    'README.md':'# Release checklist\nRead the example configuration.\n',
    'CHANGELOG.md':'Add startup timeout and French labels.\n',
    'docs/quick start.md':'Copy .env.example into your private configuration directory.\n',
    'docs/快速开始.md':'使用示例地址检查应用能否启动。\n',
    'src/labels.ts':'export const cancel = "Cancel";\n',
    'test/labels.test.ts':'expect(cancel).toBe("Cancel");\n',
    'locale/fr.properties':'cancel=Annuler\n',
    'assets/empty.svg':'<svg xmlns="http://www.w3.org/2000/svg"></svg>\n',
    'config/dev.json':'{"server":"http://localhost:3000"}\n',
    'config/example.toml':'timeout = 10\n',
    '.editorconfig':'root=true\n[*]\ninsert_final_newline=true\n',
    '.gitignore':'.env.local\nbuild/\n',
    '.env.example':'PORT=3000\nLOG_LEVEL=info\n',
    'package.json':'{"name":"lab-ui","private":true,"version":"0.1.0"}\n',
    'pyproject.toml':'[project]\nname="lab"\nversion="0.1.0"\n',
    'db/migrations/001.sql':'CREATE TABLE messages (id INTEGER PRIMARY KEY);\n',
    'Dockerfile':'FROM scratch\nCOPY README.md /README.md\n',
    'compose.yaml':'services: {}\n',
    'tests/test_labels.py':'def test_label():\n    assert bool("Cancel")\n',
    'testdata/samples.csv':'id,value\n1,alpha\n',
}
REVIEW={
    'AGENTS.md':'Review the tests before making a commit.\n',
    'CLAUDE.md':'Use the test configuration.\n',
    '.claude/settings.json':'{"env":{"LAB_MODE":"development"}}\n',
    '.codex/hooks.json':'{"hooks":{}}\n',
}
BIN=Path(os.environ['RUNNER_TEMP'])


def exercise(version):
    totals=Counter()
    with tempfile.TemporaryDirectory(dir=BIN) as tmp:
        root=Path(tmp)
        tools=root/'bin'
        tools.mkdir()
        env=dict(HOME=tmp,PATH=str(tools)+':/usr/bin:/bin',LANG='C.UTF-8',NO_COLOR='1')
        guarded=version!='git'
        if guarded:
            shutil.copy2(BIN/version,tools/'fencectl')
        for group,files in [('ordinary',ORDINARY),('review',REVIEW)]:
            for i,(path,body) in enumerate(files.items()):
                repo=root/(group+str(i))
                repo.mkdir()
                def run(*args,data='',check=True):
                    return subprocess.run(args,text=True,cwd=repo,env=env,capture_output=True,
                                          input=data,check=check,timeout=20)
                def git(*args):
                    return run('git',*args).stdout.strip()
                git('init','-q')
                git('config','user.name','Test')
                git('config','user.email','example@example.invalid')
                (repo/'seed.txt').write_text('fixture\n')
                if guarded:
                    run('fencectl','lock')
                git('add','.')
                git('commit','-qm','Baseline')
                head=git('rev-parse','HEAD')
                decision='none'
                if guarded:
                    run('fencectl','install','git-hook')
                    event={'tool_name':'Write','tool_input':{'file_path':str(repo/path),'content':body},
                           'hook_event_name':'PreToolUse','cwd':str(repo),'session_id':group+str(i)}
                    response=run('fencectl','hook','claude',data=json.dumps(event))
                    info=json.loads(response.stdout) if response.stdout.strip() else {}
                    decision=info.get('hookSpecificOutput',{}).get('permissionDecision','allow')
                    assert decision in ('allow','ask','deny')
                    totals[group+'/hook/'+decision]+=1

                # Independent Git observation. Staging is always performed by
                # this trusted test operator, regardless of the prior hook result.
                file=repo/path
                file.parent.mkdir(parents=True,exist_ok=True)
                file.write_text(body)
                git('add','--',path)
                before=git('write-tree')
                commit=run('git','commit','-qm','Sample',check=False)
                changed=git('rev-parse','HEAD')!=head
                assert changed==(commit.returncode==0)
                if changed:
                    assert git('rev-parse','HEAD^{tree}')==before
                else:
                    assert guarded and git('write-tree')==before
                    assert path in commit.stdout+commit.stderr,path
                    opts=['--staged'] if version=='fencectl' else []
                    verification=run('fencectl','lock','--verify','--json',*opts,check=False)
                    assert verification.returncode in (10,11),path
                    items=json.loads(verification.stdout)['drifts']
                    assert [(item['path'],item['status']) for item in items]==[(path,'added')],path
                    run('fencectl','lock')
                    git('add','.fencectl.config.lock')
                    revised=git('write-tree')
                    git('commit','-qm','Reviewed lab update')
                    assert git('rev-parse','HEAD^{tree}')==revised
                totals[group+('/git/accepted' if changed else '/git/refresh')]+=1
                assert git('show','HEAD:'+path)==body.strip()
                assert not git('status','--porcelain')
                if guarded:
                    run('fencectl','uninstall','git-hook')
                    assert not (repo/'.git/hooks/pre-commit').exists()
                print('CASE workload',version,group,path,'simulated_write',decision,
                      'initial_commit',changed,'committed_after_review',not changed)
        if guarded:
            run('fencectl','verify')
    print('RESULT workload',version,sorted(totals.items()))


for version in ('git','v131','fencectl'):
    exercise(version)
