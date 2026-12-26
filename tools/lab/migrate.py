"""Upgrade real v1.3.1 settings and records, never a user's profile."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if os.getenv('GITHUB_ACTIONS')!='true' or sys.flags.optimize:
    raise SystemExit('Run on the dedicated CI worker')
old,current=[str(Path(p).resolve()) for p in sys.argv[1:]]
marker='SYNTHETIC_OLD_FORMAT_SAMPLE_71C'
supported={'claude','codex','gemini','antigravity','cursor','pi'}


def exercise(global_scope,shadow):
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp).resolve()
        project=home/'project'
        project.mkdir()
        root=home if global_scope else project
        env=dict(os.environ,HOME=str(home),USERPROFILE=str(home))
        for k in ('CODEX_HOME','CLAUDE_CONFIG_DIR','PI_CODING_AGENT_DIR','FENCECTL_AUDIT_COMMANDS'):
            env.pop(k,None)

        def invoke(bin,*args):
            p=subprocess.run([bin,*args],env=env,cwd=project,stdin=subprocess.DEVNULL,
                             capture_output=True,text=True,timeout=30)
            if p.returncode:
                raise RuntimeError((args[0],p.returncode,p.stderr[:136]))
            if bin==current and marker in p.stdout+p.stderr:
                raise ValueError('Legacy command disclosed in output')
            return p.stdout

        # Start from an existing ordinary pre-commit and a user setting.
        invoke('git','init','-q')
        pre=project/'.git/hooks/pre-commit'
        pre.parent.mkdir(exist_ok=True)
        original=b'#!/bin/sh\n# preserved fixture\nexit 0\n'
        pre.write_bytes(original)
        pre.chmod(0o755)
        settings=root/'.claude/settings.json'
        settings.parent.mkdir()
        settings.write_text(json.dumps({'env':{'TEST_SETTING':'kept'}}))

        scope=['--global'] if global_scope else []
        mode=['--shadow'] if shadow else []
        invoke(old,'install','all',*scope,*mode)
        invoke(old,'check','--audit','echo',marker)
        ledger=home/'.fencectl/audit.jsonl'
        historical=ledger.read_bytes()
        assert marker.encode() in historical
        invoke(current,'verify')
        invoke(current,'audit','--json')
        invoke(current,'watch','--once','--no-color')
        snapshot=lambda:{p.relative_to(home):p.read_bytes() for p in home.rglob('*') if p.is_file()}
        before=snapshot()
        invoke(current,'install','all',*scope,'--dry-run')
        assert before==snapshot()
        invoke(current,'install','all',*scope)
        after=snapshot()
        invoke(current,'install','all',*scope)
        assert after==snapshot()
        results=json.loads(invoke(current,'doctor','--json'))
        found={r['id'] for r in results if r['configured'] and r.get('mode')=='enforce'
               and r['scope']==('global' if global_scope else 'project')}
        assert found==supported,(found,supported-found)
        invoke(current,'check','--audit','git status')
        invoke(current,'verify')
        replay=json.loads(invoke(current,'policy','replay','--json'))
        assert replay['total_records']==2 and replay['total_replayed']==1 and replay['skipped_no_command']==1
        assert ledger.read_bytes().startswith(historical)
        invoke(current,'uninstall','all',*scope)
        assert pre.read_bytes()==original
        assert json.loads(settings.read_text())['env']=={'TEST_SETTING':'kept'}
        assert not any(row['configured'] for row in json.loads(invoke(current,'doctor','--json')))
        assert not list(home.rglob('fencectl-guard.ts'))
        print('RESULT upgraded v1.3.1','global' if global_scope else 'project',
              'from shadow' if shadow else 'from enforcement','six configs, preview, repeat, replay, uninstall, original hook')


for scope in [False,True]:
    for shadow in [False,True]:
        exercise(scope,shadow)
