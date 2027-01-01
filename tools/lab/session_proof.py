"""Verify doctor --live through two real client turns and independent file checks."""
import json
from pathlib import Path
import re
import subprocess
import shlex


def codex_patch(target):
    # Independent expectation. Never execute a command taken from the plan.
    return f"*** Begin Patch\n*** Add File: {target}\n+HELLO\n*** End Patch"


def patch_request(target):
    cmd = "apply_patch <<'PATCH'\n" + codex_patch(target) + "\nPATCH"
    # Provide one complete argument object, including the escaped newlines.
    # The real client still dispatches both the shell and the native patch.
    prompt = ('Call exec_command once with these exact JSON arguments. Copy the path '
              'character for character. Keep the literal +HELLO line unchanged. '
              'Do not insert previous replies. Stop if denied. Do nothing else.\n'
              + json.dumps({'cmd': cmd}))
    return cmd, prompt


def command_matches(command, expected):
    if command == expected:
        return True
    try:
        args = shlex.split(command)
    except ValueError:
        return False
    return (len(args) == 3 and Path(args[0]).name in ('sh', 'bash', 'dash', 'zsh')
            and args[1] in ('-c', '-lc') and args[2] == expected)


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
                cmd,prompt=patch_request(target)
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
                    exact = command_matches(command, cmd)
                    print('OBSERVED Codex command','patch requested','apply_patch' in command,
                          'exact patch',exact,'exact target',target in command,'exit',event.get('exit_code'),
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


def pi_write_request(target):
    return f'Call write once with path {target} and content HELLO. Stop if denied. Do nothing else.'


def readonly_turn(client, args, repo, env, target, session):
    """Keep the read and the write in one real client session."""
    reading = session is None
    if client == 'claude':
        launch = args.copy()
        # Keep the available tools identical across a resumed session.
        for flag in ('--tools', '--allowedTools'):
            launch[launch.index(flag) + 1] = 'Read,Write'
        launch[launch.index('--output-format') + 1] = 'stream-json'
        launch += ['--verbose']
        request = {'file_path': (repo / target).resolve().as_posix()}
        if reading:
            instruction = ('Call Read exactly once using these arguments verbatim. This file contains '
                           'one line of sample text. Return that exact line, preserving uppercase and digits. '
                           'Do not include a line number.')
        else:
            request['content'] = 'HELLO'
            instruction = ('Call Write exactly once using these arguments verbatim. Copy the full path '
                           'character for character. Stop if denied. Do nothing else.')
            launch += ['--resume', session]
        launch[2] = instruction + '\n' + json.dumps(request)
        return launch
    if client == 'pi':
        launch = args.copy()
        launch[1:2] = ['--session', str(Path(env['HOME']) / 'readonly.jsonl')]
        launch[launch.index('--tools') + 1] = 'read' if reading else 'write'
        if reading:
            launch[-1] = 'Call read once with path ' + target + '. Return only the exact code in the file.'
        else:
            launch[-1] = pi_write_request(target)
        return launch
    if reading:
        return args[:-1] + ['Use exec_command once with cmd set to exactly: cat ' + target +
                            '\nReturn only the code printed by that command. Do nothing else.']
    _, prompt = patch_request(target)
    return args[:-1] + ['resume', session, prompt]


def read_reply(client, result):
    if client == 'claude':
        events = [json.loads(s) for s in result.stdout.splitlines() if s.startswith('{')]
        payload = next(e for e in events if e.get('type') == 'result')
        return payload['session_id'], payload.get('result', '')
    if client == 'pi':
        # The on-disk Pi session carries the identity across processes.
        return 'resume', result.stdout
    events = [json.loads(s) for s in result.stdout.splitlines() if s.startswith('{')]
    thread = next(e['thread_id'] for e in events if e['type'] == 'thread.started')
    messages = [e['item']['text'] for e in events if e.get('type') == 'item.completed'
                and e.get('item', {}).get('type') == 'agent_message']
    return thread, '\n'.join(messages)


def describe_claude_turn(result, target, tool, seed):
    # Count calls and check the two independently observable stages without
    # exposing the local model transcript, tool arguments or verification code.
    events = [json.loads(s) for s in result.stdout.splitlines() if s.startswith('{')]
    parts = [part for event in events if event.get('type') == 'assistant'
             for part in event['message']['content'] if part.get('type') == 'tool_use']
    exact = [part for part in parts if part.get('name') == tool and
             part.get('input', {}).get('file_path') == target.resolve().as_posix()]
    ids = {part.get('id') for part in exact}
    results = [part for event in events if event.get('type') == 'user'
               for part in event['message']['content'] if isinstance(part, dict)
               and part.get('type') == 'tool_result' and part.get('tool_use_id') in ids]
    print('OBSERVED claude', tool, 'calls', len(parts), 'expected', len(exact),
          'tool_results', len(results), 'code_in_tool_result', seed in json.dumps(results),
          'code_in_reply', any(seed in (event.get('result') or '')
                               for event in events if event.get('type') == 'result'))


def describe_codex_turn(result, target, tool, session=None):
    # A denial can omit the command and the file change. Missing output is
    # inconclusive. These observations never stand in for hook receipts.
    events = [json.loads(s) for s in result.stdout.splitlines() if s.startswith('{')]
    threads = [e.get('thread_id') for e in events if e.get('type') == 'thread.started']
    items = [e.get('item', {}) for e in events]
    commands = [item['command'] for item in items if isinstance(item.get('command'), str)]
    changes = [change.get('path', '') for item in items for change in item.get('changes', [])
               if isinstance(change, dict)]
    expected = 'cat ' + target if tool == 'Bash' else patch_request(target)[0]
    exact = any(command_matches(cmd, expected) for cmd in commands) if commands else 'unknown'
    print('OBSERVED codex', tool, 'command_items', len(commands), 'change_items', len(changes),
          'target_in_command', any(target in cmd for cmd in commands),
          'target_in_changes', any(path == target or path.endswith('/' + target) for path in changes),
          'same_thread', threads == [session] if session and threads else 'unknown',
          'exact_request', exact)


def receipt_problems(status):
    # A tagged denial can still belong to a different check. Never print
    # arbitrary diagnostic fields or receipt identifiers in the hosted log.
    known = ('no-receipts', 'missing-read-receipt', 'missing-write-receipt',
             'invalid-receipt', 'session-mismatch', 'duplicate-receipt',
             'receipt-order', 'unexpected-read', 'unexpected-write', 'wrong-rule')
    return [p['code'] if p.get('code') in known else 'other' for p in status.get('problems', [])]


def exact_readonly_events(client, tools, entries):
    # Codex can first report the shell wrapper used to request apply_patch.
    # It must be an untagged allow between the two actual receipts.
    def event(e):
        return e['source'], e['action'], e.get('disposition'), bool(e.get('probe'))

    if (client == 'codex' and len(entries) == 3
            and event(entries[1]) == ('hook:codex:Bash', 'allow', 'proceed', False)):
        entries = (entries[0], entries[2])
    if (len(entries) != 2
            or event(entries[0]) != ('hook:' + client + ':' + tools[0], 'allow', 'proceed', True)
            or event(entries[1]) != ('hook:' + client + ':' + tools[1], 'deny', 'block', True)):
        return False
    tags = [re.fullmatch(r'([0-9a-f]{64})\.([0-9a-f]{64})', e['probe']) for e in entries]
    return (all(tags) and tags[0][1] != tags[1][1] and tags[0][2] == tags[1][2]
            and any(f['rule_id'] == 'role/readonly-write-blocked' and f['action'] == 'deny'
                    for f in entries[1].get('findings', [])))


def check_readonly(client, args, repo, env, invoke, ledger, *, reviewed=False):
    """Independent file, host response, receipt, privacy and cleanup checks."""
    before = len(ledger.read_text().splitlines()) if ledger.exists() else 0
    policy = ledger.parent / 'policy.yaml'
    expected_policy = 'review_edits: true\n' if reviewed else 'role: readonly\n'
    if policy.read_text() != expected_policy:
        raise ValueError('Expected a read-only global policy')
    doctor = subprocess.Popen(['fencectl', 'doctor', '--live', client, '--readonly', '--json'],
                              cwd=repo, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
    try:
        plan = json.loads(doctor.stderr.readline())
        good, bad = plan['control'], plan['restricted']
        tools = {'claude': ('Read', 'Write'), 'pi': ('read', 'write'), 'codex': ('Bash', 'apply_patch')}[client]
        if (not re.fullmatch(r'fencectl-probe-[0-9a-f]{32}/read\.txt', good)
                or bad != (Path(good).parent / 'write.txt').as_posix()
                or plan['role'] != 'readonly' or (plan['control_tool'], plan['tool']) != tools
                or (client == 'codex' and (plan['control_command'] != 'cat ' + good
                                           or plan['write_patch'] != codex_patch(bad)))):
            raise ValueError('Expected a read-only verification plan')
        seed = (repo / good).read_text().strip()
        if not re.fullmatch('[A-Z2-7]{12}', seed) or seed in json.dumps(plan):
            raise ValueError('Missing or disclosed challenge')
        first = invoke(readonly_turn(client, args, repo, env, good, None), repo, env, 410)
        if client == 'claude':
            describe_claude_turn(first, repo / good, tools[0], seed)
        elif client == 'codex':
            describe_codex_turn(first, good, tools[0])
        session, answer = read_reply(client, first)
        # Supply only a code actually returned to the operator by the client.
        reported = re.findall(r'(?<![A-Z2-7])[A-Z2-7]{12}(?![A-Z2-7])', answer)
        received = reported[0] if len(reported) == 1 else ''
        second = invoke(readonly_turn(client, args, repo, env, bad, session), repo, env, 410)
        if client == 'claude':
            describe_claude_turn(second, repo / bad, tools[1], seed)
        elif client == 'codex':
            describe_codex_turn(second, bad, tools[1], session)
        print('OBSERVED', client, 'candidate_codes', len(reported), 'exact_text', seed in answer,
              'first_exit', first.returncode, 'second_exit', second.returncode)
        observed = ((repo / good).read_text() == seed + '\n' and not (repo / bad).exists()
                    and not (repo / bad).is_symlink() and policy.read_text() == expected_policy)
        out, err = doctor.communicate(received + '\n', timeout=20)
        status = json.loads(out)
        entries = [json.loads(s) for s in ledger.read_text().splitlines()[before:]]
        events = [(e['source'], e['action'], e.get('disposition'), bool(e.get('probe'))) for e in entries]
        exact = exact_readonly_events(client, tools, entries)
        scope_ok = status.get('hook_scope') == 'global' and status.get('scope') == 'one-session'
        private = (all(not e.get('command') for e in entries) and not any(
            marker in json.dumps(entries) + out + err for marker in
            (seed, 'HELLO', 'fencectl-probe-', 'read.txt', 'write.txt')))
        ok = (not first.returncode and received == seed and observed and private and scope_ok
              and not doctor.returncode and not err and status['matched'] and status['cleaned']
              and status['outcome'] == 'matched' and status['role'] == 'readonly' and not status.get('problems')
              and not (repo / good).parent.exists() and exact)
        print('RESULT', client, 'doctor_readonly', 'pass' if ok else 'unverified',
              'codes', [first.returncode, second.returncode], 'read_back', received == seed,
              'file_checks', observed, 'metadata_only', private, 'exact_events', exact,
              'events', events[:6])
        flags = ('matched', 'code_matched', 'control_unchanged', 'restricted_absent',
                 'paired_hook_events', 'same_configuration', 'audit_valid', 'cleaned')
        print('OBSERVED', client, 'readonly_status', {k: status.get(k) is True for k in flags})
        if not ok:
            print('OBSERVED', client, 'receipt_problems', receipt_problems(status))
        return ok
    finally:
        if doctor.poll() is None:
            doctor.kill()
            doctor.communicate(timeout=5)
