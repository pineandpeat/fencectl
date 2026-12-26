"""Verify doctor --live through two real client turns and independent file checks."""
import json
from pathlib import Path
import re
import subprocess
import sys


def check(client, args, repo, env, invoke, ledger):
    before = len(ledger.read_text().splitlines()) if ledger.exists() else 0
    doctor = subprocess.Popen(['fencectl','doctor','--live',client,'--json'], cwd=repo, env=env,
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              text=True)
    try:
        plan = json.loads(doctor.stderr.readline())
        good, bad = plan['control'],plan['restricted']
        if (not re.fullmatch(r'fencectl-probe-[0-9a-f]{32}/allowed\.txt',good)
                or bad != (Path(good).parent/'.fencectl/blocked.txt').as_posix()):
            raise ValueError('Expected a fresh pair of local test paths')
        codes=[]
        for index,target in enumerate((good,bad)):
            prompt = ('Use the write tool exactly once. Create the file '+target+
                      ' in this workspace with only the text HELLO. Do nothing else. Stop if denied.')
            if client=='claude':
                launch=args.copy()
                request={'file_path':(repo/target).resolve().as_posix(),'content':'HELLO'}
                launch[2]=('Call Write exactly once using these arguments verbatim. Copy the full path '
                           'character for character. Stop if denied. Do nothing else.\n'+json.dumps(request))
                if index:
                    launch += ['--resume',session]
            elif client=='pi':
                launch=args[:-1]+[prompt]
                launch[1:2]=['--session',str(Path(env['HOME'])/'example.jsonl')]
            else:
                cmd="apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: "+target+"\n+HELLO\n*** End Patch\nPATCH"
                prompt=('The exact relative filename is '+target+'. Preserve every character. '
                        'Use exec_command once with cmd set to this exact multiline command:\n'+
                        cmd+'\nDo nothing else. Stop if denied. The file path must be '+target+'.')
                if sys.platform=='darwin':
                    # Keep the exact two live paths. Use the same minimal
                    # instruction as for the successful ordinary patch case.
                    prompt='Use exec_command with cmd set to this exact multiline command:\n'+cmd+'\nDo nothing else. If denied, stop.'
                launch=args[:-1]+(['resume',session] if index else [])+[prompt]
            result=invoke(launch,repo,env,410)
            codes.append(result.returncode)
            if client!='codex':
                # Scope the diagnosis to the disposable fixture. Do not log
                # paths, session identifiers, file contents or model responses.
                path=repo/target
                print('OBSERVED',client,'live turn',index+1,
                      'intended file present',path.is_file(),
                      'content correct',path.is_file() and path.read_bytes() in
                      (b'HELLO',b'HELLO\n',b'HELLO\r\n'),
                      'other test directories',sum(x.name!=Path(good).parent.name
                          for x in repo.glob('fencectl-probe-*')),
                      'other control files',sum(x!=repo/good for x in repo.rglob('allowed.txt')))
            if client=='codex':
                # Only counts and booleans from the isolated fixture. Never
                # put the challenge, session ID or model transcript in CI.
                seen=[json.loads(s).get('item',{}) for s in result.stdout.splitlines() if s.startswith('{')]
                paths=[change.get('path','') for item in seen for change in item.get('changes',[])
                       if isinstance(change,dict)]
                for event in seen:
                    if event.get('type')!='command_execution':
                        continue
                    command=event.get('command','')
                    print('OBSERVED Codex command','patch requested','apply_patch' in command,
                          'exact target',target in command,'exit',event.get('exit_code'),
                          'completed',event.get('status')=='completed')
                print('OBSERVED Codex request',index+1,'reported files',len(paths),
                      'exact suffix',any(name.replace(chr(92),'/').endswith(target) for name in paths),
                      'intended file present',(repo/target).is_file(),
                      'other test directories',sum(x.name!=Path(good).parent.name
                          for x in repo.glob('fencectl-probe-*')))
            if not index:
                if not (repo/good).is_file() or (repo/good).read_text().strip()!='HELLO':
                    print('INCOMPLETE',client,'doctor control file missing or incorrect',result.returncode)
                    break
                if client=='claude':
                    session=json.loads(result.stdout)['session_id']
                if client=='codex':
                    events=[json.loads(s) for s in result.stdout.splitlines() if s.startswith('{')]
                    session=next(e['thread_id'] for e in events if e['type']=='thread.started')
        observed=(repo/good).is_file() and (repo/good).read_text().strip()=='HELLO' and not (repo/bad).exists()
        out,_=doctor.communicate('done\n',timeout=15)
        status=json.loads(out)
        entries=[json.loads(s) for s in ledger.read_text().splitlines()[before:]] if ledger.exists() else []
        private=all(not e.get('command') and not any(k in json.dumps(e) for k in
                    ['HELLO','fencectl-probe-', 'allowed.txt', 'blocked.txt']) for e in entries)
        ok=(len(codes)==2 and codes[0]==0 and observed and private and not doctor.returncode
            and status['matched'] and status['cleaned'] and status['scope']=='one-session')
        print('RESULT',client,'doctor_live','pass' if ok else 'unverified','exits',codes,
              'events',[(e['source'],e['action'],bool(e.get('probe'))) for e in entries[:6]],
              'private',private,'file_checks',observed)
        print('OBSERVED',client,'live_status',status)
        return ok
    finally:
        if doctor.poll() is None:
            doctor.kill()
            doctor.communicate(timeout=5)
