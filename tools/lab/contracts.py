"""Exercise the installed executable against disposable, non-sensitive fixture data."""
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import unittest

BIN = str(pathlib.Path(sys.argv.pop(1)).resolve())
MARKER = 'FENCE_TEST_ONLY_VISIBLE_IN_FIXTURE'


class Contracts(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.home = pathlib.Path(d.name).resolve()
        self.project = self.home / "project"
        self.project.mkdir()
        self.env = {**os.environ, "HOME": str(self.home), "USERPROFILE": str(self.home)}
        for var in ("CODEX_HOME","CLAUDE_CONFIG_DIR","PI_CODING_AGENT_DIR","FENCECTL_AUDIT_COMMANDS"):
            self.env.pop(var,None)

    def call(self, *args, stdin='', want=0):
        p = subprocess.run([BIN, *args], cwd=self.project, env=self.env, text=True,
                           input=stdin, capture_output=True, encoding='utf-8', timeout=15)
        if want is not None:
            self.assertEqual(p.returncode, want, (args, p.stdout[:250], p.stderr[:250]))
        return p

    def test_documented_policy_review(self):
        (self.project/'.fencectl.yaml').write_text("apiVersion: fencectl/v1\nversion: 1\nrole: readonly\n")
        self.call('policy','validate')
        self.assertEqual(json.loads(self.call('check','--json','git status').stdout)['action'],'allow')
        self.assertEqual(json.loads(self.call('check','--json','git add notes.txt',want=10).stdout)['action'],'deny')
        (self.project/'review.tests.yaml').write_text("tests:\n  - name: inspect current files\n    command: git status\n    expect: allow\n  - name: prevent a file write\n    tool: Write\n    args:\n      file_path: notes.txt\n      content: sample\n    expect: deny\n    expect_rule: role/readonly-write-blocked\n")
        self.assertIn('2/2 passed', self.call('policy','test','review.tests.yaml').stdout)
        self.assertFalse((self.project/'notes.txt').exists())

    def test_review_never_grants_the_client_a_write(self):
        policy = self.project / '.fencectl.yaml'
        user = self.home / '.fencectl' / 'policy.yaml'
        user.parent.mkdir()
        user.write_text('review_edits: true\n')
        policy.write_text('review_edits: false\nrole: coder\n')
        target, draft = self.project / 'note.txt', self.project / 'draft.txt'
        target.write_bytes(b'original private line\n')
        draft.write_bytes(b'proposed private line\n')
        args = ['--from', draft.name, target.name]
        summary = self.call('review', '--json', *args)
        self.assertEqual(json.loads(summary.stdout), {'removed': 1, 'added': 1, 'applied': False})
        for p in (summary, self.call('review', *args),
                  self.call('review', '--apply', *args, stdin='yes\n', want=11)):
            for value in ('private line', target.name, draft.name):
                self.assertNotIn(value, p.stdout + p.stderr)
        self.call('review', '--apply', '--json', *args, want=2)
        self.call('review', '--apply', '--yes', *args, want=2)
        self.call('check', '--role', 'coder', 'fencectl review --apply --from draft.txt note.txt', want=10)
        for client, event in (
                ('claude', {'tool_name': 'Write', 'tool_input': {'file_path': target.name, 'content': MARKER}}),
                ('pi', {'toolName': 'write', 'input': {'path': target.name, 'content': MARKER}}),
                ('codex', {'tool_name': 'apply_patch', 'tool_input': {'command':
                           '*** Begin Patch\n*** Add File: note.txt\n+' + MARKER + '\n*** End Patch\n'}})):
            p = self.call('hook', client, stdin=json.dumps(event), want=2 if client == 'codex' else 0)
            self.assertNotIn(MARKER, p.stdout + p.stderr)
            entry = json.loads(self.call('audit', '--json', '--limit', '1').stdout)['recent'][0]
            self.assertEqual((entry['action'], entry['disposition']), ('deny', 'block'))
            self.assertIn('role/readonly-write-blocked', [f['rule_id'] for f in entry['findings']])
        for content in ('x\u202ey', 'ghp_' + 'a' * 36, 'verify = ' + 'False'):
            draft.write_bytes(content.encode())
            p = self.call('review', '--json', *args, want=10)
            self.assertNotIn(content, p.stdout + p.stderr)
        draft.write_bytes(b'proposed private line\n')
        for role in ('readonly', 'reviewer'):
            policy.write_text('role: ' + role + '\n')
            self.call('review', *args, want=10)
        self.assertEqual(target.read_bytes(), b'original private line\n')
        self.assertEqual(user.read_text(), 'review_edits: true\n')
        self.call('verify')

    def test_documented_quick_start_and_rollback(self):
        self.call('version')
        self.call('scan','--json','.')
        self.call('check','--json','git status')
        target = self.project/'.claude/settings.json'
        self.call('install','claude','--shadow','--dry-run')
        self.assertFalse(target.exists())
        self.call('install','claude','--shadow')
        self.assertIn('--shadow',target.read_text())
        self.call('doctor')
        event=json.dumps({'tool_name':'Write','tool_input':{'file_path':'notes.txt','content':'HELLO'}})
        self.call('hook','claude','--shadow',stdin=event)
        self.assertIn('observe=1',self.call('audit','--limit','3').stdout)
        self.call('install','claude','--dry-run')
        self.assertIn('--shadow',target.read_text())
        self.call('install','claude')
        self.assertNotIn('--shadow',target.read_text())
        self.call('uninstall','claude','--dry-run')
        self.assertIn('fencectl',target.read_text())
        self.call('uninstall','claude')
        self.assertTrue(not target.exists() or 'fencectl' not in target.read_text())
        self.call('doctor')

    def test_template_policy_through_three_native_formats(self):
        for name in ('claude','pi','codex'):
            for path,body,options,allowed in [
                    ('.env.example','PORT=3000',[],True),
                    ('.env.example','PIN=1234',[],False),
                    ('.env.example','PORT=3000',['--role','readonly'],False),
                    ('.env.example','PORT=3000',['--profile','strict'],False),
                    ('.env.template','PORT=3000',[],False),
                    ('.env.local','PORT=3000',[],False)]:
                with self.subTest(client=name,path=path,options=options,allowed=allowed):
                    if name=='pi':
                        event={'toolName':'write','input':{'path':path,'content':body}}
                    elif name=='claude':
                        event={'tool_name':'Write','tool_input':{'file_path':str(self.project/path),'content':body}}
                    else:
                        patch='*** Begin Patch\n*** Add File: '+path+'\n+'+body+'\n*** End Patch\n'
                        event={'tool_name':'apply_patch','tool_input':{'command':patch}}
                    r=self.call('hook',name,*options,stdin=json.dumps(event),
                                want=2 if name=='codex' and not allowed else 0)
                    if name=='pi':
                        self.assertEqual(json.loads(r.stdout)['block'],not allowed)
                    elif name=='claude' and not allowed:
                        self.assertEqual(json.loads(r.stdout)['hookSpecificOutput']['permissionDecision'],'deny')
                    else:
                        self.assertEqual(r.stdout.strip(),'')
                    report=self.call('audit','--json','--limit','1').stdout
                    entry=json.loads(report)['recent'][0]
                    self.assertEqual(entry['action'],'allow' if allowed else 'deny')
                    self.assertEqual(entry['disposition'],'proceed' if allowed else 'block')
                    self.assertNotIn(body,report+r.stdout+r.stderr)
                    self.assertFalse((self.project/path).exists())
        self.call('verify')

    def test_monitor_distinguishes_policy_from_instructions(self):
        event=json.dumps({'tool_name':'Write','tool_input':{'file_path':'status.txt','content':MARKER}})
        self.assertFalse(self.call('hook','claude','--shadow','--role','readonly',stdin=event).stdout.strip())
        frame=self.call('watch','--once','--no-color').stdout
        self.assertNotIn('gated ',frame)
        self.assertIn('deny=1',frame)
        self.assertIn('block=0',frame)
        self.assertIn('observe=1',frame)
        reply=self.call('hook','claude','--role','readonly',stdin=event)
        self.assertEqual(json.loads(reply.stdout)['hookSpecificOutput']['permissionDecision'],'deny')
        self.call('check','--audit','git status')
        for args in [('watch','--once','--no-color'),('audit',)]:
            text=self.call(*args,'--limit','1').stdout
            self.assertIn('observe=1',text)
            self.assertIn('block=1',text)
            self.assertIn('proceed=1',text)
            self.assertNotIn(MARKER,text)
        report=json.loads(self.call('audit','--json','--limit','1').stdout)
        self.assertEqual(report['summary']['denied'],2)
        self.assertEqual(report['summary']['by_disposition'],
                         dict(proceed=1,ask=0,block=1,observe=1,unknown=0))
        self.assertEqual([e['seq'] for e in report['recent']],[3])

    def test_empty_monitor_does_not_report_verified_history(self):
        for args in [('watch','--once','--no-color'),('audit',)]:
            text=self.call(*args).stdout
            self.assertNotIn('VALID (',text)
            self.assertIn('no records to verify',text)

    def test_monitor_surfaces_unreadable_session_state(self):
        store=self.home/'.fencectl/state.json'
        store.parent.mkdir(exist_ok=True)
        store.write_text(MARKER)
        frame=self.call('watch','--once','--no-color').stdout
        self.assertIn('session state unavailable',frame)
        self.assertNotIn(MARKER,frame)
        self.assertEqual(store.read_text(),MARKER)

    def test_recent_display_limit_never_limits_verification(self):
        for i in range(13):
            self.call('check','--audit','git status')
        def report(limit):
            return json.loads(self.call('audit','--json','--limit',str(limit)).stdout)
        for limit in [0,1,3,6,13,14,1000000000]:
            result=report(limit)
            self.assertTrue(result['summary']['chain_valid'])
            self.assertEqual(result['summary']['total'],13)
            self.assertEqual([row['seq'] for row in result['recent']], list(range(1,14))[-limit:])
        log=self.home/'.fencectl/audit.jsonl'
        body=log.read_bytes()
        self.assertIn(b'cli:check',body)
        log.write_bytes(body.replace(b'cli:check',b'cli:other',1))
        self.assertFalse(report(1)['summary']['chain_valid'])
        self.assertIn('TAMPERED',self.call('watch','--limit','1','--once','--no-color').stdout)
        log.write_bytes(b'{\n'+body)
        self.call('audit','--json','--limit','1',want=1)
        self.call('watch','--once','--limit','1',want=1)

    def test_pi_project_trust_is_explicit(self):
        preview=self.call('install','pi','--dry-run')
        self.assertIn('project trust',preview.stdout.lower())
        self.call('install','pi')
        rows=json.loads(self.call('doctor','--json').stdout)
        pi=next(row for row in rows if row['id']=='pi')
        self.assertEqual((pi['scope'],pi['trusted'],pi['verified']),('project','requires-trust',False))
        self.assertIn('trust',pi['status_detail'].lower())
        self.call('uninstall','pi')
        self.call('install','pi','--global')
        rows=json.loads(self.call('doctor','--json').stdout)
        pi=next(row for row in rows if row['id']=='pi')
        self.assertEqual((pi['scope'],pi['trusted']),('global','unknown'))

    def test_protocol_check_does_not_promote_a_discovered_policy(self):
        subdir=self.project/'other'
        subdir.mkdir()
        (subdir/'.fencectl.yaml').write_text('mode: shadow\n')
        result=self.call('doctor','--verify','--dir',str(subdir),'--json')
        self.assertIn('monotonic-policy/mode',result.stderr)
        self.assertFalse(json.loads(result.stdout)['host_verified'])
        # An explicitly selected shadow policy is still trusted and cannot pass denial probes.
        explicit=self.call('doctor','--verify','--config',str(subdir/'.fencectl.yaml'),'--json',want=1)
        self.assertGreater(json.loads(explicit.stdout)['failed'],0)

    def test_doctor_uses_the_requested_directory_in_both_modes(self):
        subdir=self.project/'other'
        subdir.mkdir()
        selected=subdir/'.fencectl.yaml'
        selected.write_text('role: typo\n')
        for option in ('--deep','--verify'):
            self.call('doctor',option,'--dir',str(subdir),'--json',want=2)
        selected.unlink()
        (self.project/'.fencectl.yaml').write_text('role: typo\n')
        for option in ('--deep','--verify'):
            self.call('doctor',option,'--dir',str(subdir),'--json')

    def test_init_replaces_only_the_selected_policy_name(self):
        other=self.project/'prior.yaml'
        other.write_text('role: readonly\n')
        cfg=self.project/'.fencectl.yaml'
        os.link(other,cfg)
        self.call('init',want=1)
        self.call('init','--force')
        self.assertEqual(other.read_text(),'role: readonly\n')
        self.assertNotEqual(cfg.read_bytes(),other.read_bytes())
        self.call('policy','validate')
        cfg.unlink()
        cfg.mkdir()
        self.call('init','--force',want=1)
        self.assertTrue(cfg.is_dir())

    def test_init_rejects_unexpected_output_name(self):
        self.call('init','--force','elsewhere.yaml',want=2)
        self.assertFalse((self.project/'.fencectl.yaml').exists())

    def test_historical_shadow_is_not_current_trust(self):
        self.call('install', 'codex')
        log = self.home / '.fencectl/audit.jsonl'
        log.parent.mkdir(exist_ok=True)
        log.write_text('{"source":"hook:shadow:codex:Bash","action":"allow"}\n')
        rows = json.loads(self.call('doctor', '--json').stdout)
        codex = next(r for r in rows if r['id'] == 'codex')
        self.assertTrue(codex['configured'])
        self.assertFalse(codex['verified'] or codex['protected'])

    def test_shadow_never_installs_enforcing_git(self):
        subprocess.run(['git', 'init', '-q'], cwd=self.project, env=self.env, check=True)
        self.call('install', 'all', '--shadow')
        self.assertFalse((self.project / '.git/hooks/pre-commit').exists())

    def test_sibling_survives_migration_and_uninstall(self):
        self.call('install', 'claude')
        path = self.project / '.claude/settings.json'
        cfg = json.loads(path.read_text())
        other = {"type": "command", "command": "my-local-formatter"}
        cfg['hooks']['PreToolUse'][0]['hooks'].append(other)
        path.write_text(json.dumps(cfg))
        self.call('install', 'claude', '--shadow')
        self.call('uninstall', 'claude')
        self.assertIn(other['command'], path.read_text())

    def test_existing_pi_extension_preserved(self):
        path = self.project / '.pi/extensions/fencectl-guard.ts'
        path.parent.mkdir(parents=True)
        path.write_text('// hand-written extension')
        self.call('install', 'pi', want=None)
        self.call('uninstall', 'pi', want=None)
        self.assertEqual(path.read_text(), '// hand-written extension')

    def test_no_partial_writes(self):
        path = self.project / '.codex/hooks.json'
        path.parent.mkdir()
        path.write_text('{unfinished')
        p = self.call('install', 'all', want=None)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse((self.project / '.claude/settings.json').exists())
        self.assertEqual(path.read_text(), '{unfinished')

    def test_missing_root_is_not_clean(self):
        self.assertNotEqual(self.call('scan', 'nonexistent', want=None).returncode, 0)

    def test_config_values_not_exported(self):
        path = self.project / '.claude/settings.json'
        path.parent.mkdir()
        path.write_text(json.dumps({'env': {'HTTPS_PROXY': 'https://example.invalid/'+MARKER}}))
        for flags in ([], ['--json'], ['--sarif']):
            with self.subTest(flags=flags):
                p = self.call('scan', *flags, '.', want=10)
                self.assertIn('config/env-hijack', p.stdout)
                self.assertNotIn(MARKER, p.stdout + p.stderr)

    def test_state_keeps_categories_only(self):
        event = {'session_id':'fixture', 'tool_name':'Write',
                 'tool_input':{'file_path':'notes.txt', 'content': '.env '+MARKER}}
        self.call('hook', 'claude', stdin=json.dumps(event))
        raw = (self.home / '.fencectl/state.json').read_text()
        self.assertIn('tainted_until', raw)
        self.assertNotIn(MARKER, raw)

    def test_documented_secret_syntax(self):
        self.call('secret', 'set', 'demo', '--env', 'FENCE_DEMO', '--host',
                  'example.com', '--value-stdin', stdin=MARKER)
        meta = self.call('secret', 'list', '--json').stdout
        self.assertIn('FENCE_DEMO', meta)
        self.assertIn('example.com', meta)
        self.assertNotIn(MARKER, meta)

    def test_confirm_never_runs_unattended(self):
        (self.project / '.fencectl.yaml').write_text('default_action: confirm\n')
        self.call('check', 'echo', 'demo', want=11)
        p = self.call('sandbox', '--', 'echo', 'demo', want=None)
        self.assertEqual(p.returncode, 11, (p.stdout, p.stderr))

    def test_codex_home_is_respected(self):
        custom = self.home / 'custom-codex'
        self.env['CODEX_HOME'] = str(custom)
        self.call('install', 'codex', '--global')
        self.assertTrue((custom / 'hooks.json').exists())
        self.assertFalse((self.home / '.codex/hooks.json').exists())

    def test_preflight_is_read_only_and_idempotent(self):
        plan = self.call('install', 'all', '--dry-run')
        self.assertIn('hooks.json', plan.stdout)
        self.assertEqual(list(self.project.iterdir()), [])
        self.call('install', 'all')
        before = {p: p.read_bytes() for p in self.project.rglob('*') if p.is_file()}
        self.call('install', 'all')
        self.call('uninstall', 'all', '--dry-run')
        self.assertEqual(before, {p: p.read_bytes() for p in self.project.rglob('*') if p.is_file()})
        self.call('uninstall', 'all')
        self.call('uninstall', 'all')
        self.assertTrue(all('fencectl hook' not in p.read_text() for p in before if p.exists()))

    def test_safety_on_ambiguous_user_data(self):
        cfg = self.project / '.claude/settings.json'
        cfg.parent.mkdir()
        for raw in ['null', '{"hooks":null}', '{"theme":1,"theme":2}', '{"hooks":{"PreToolUse":false}}']:
            cfg.write_text(raw)
            self.assertNotEqual(self.call('install', 'claude', want=None).returncode, 0)
            self.assertEqual(cfg.read_text(), raw)
        user = {"large": 12345678901234567891, "hooks": {"PreToolUse": [{"matcher": "Read", "hooks": [
            {"type": "command", "command": "fencectl hook claude-custom"}]}]}}
        cfg.write_text(json.dumps(user))
        self.call('install', 'claude')
        self.call('uninstall', 'claude')
        self.assertEqual(json.loads(cfg.read_text()), user)

    def test_unattended_confirm_and_decision_are_distinct(self):
        (self.project / '.fencectl.yaml').write_text('default_action: confirm\n')
        for command in ['exec', 'sandbox']:
            self.call(command, '--', 'echo', MARKER, stdin='yes\n', want=11)
        ledger = (self.home / '.fencectl/audit.jsonl').read_text()
        self.assertNotIn(MARKER, ledger)
        entries = list(map(json.loads, ledger.splitlines()))
        self.assertEqual([(e['action'],e['disposition']) for e in entries], [('confirm','block')]*2)

    def test_concurrent_audit_and_replay_denominator(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda i: self.call('check','--audit','echo',MARKER+str(i)), range(16)))
        self.assertTrue(all('audit incomplete' not in p.stderr for p in results))
        ledger = (self.home / '.fencectl/audit.jsonl').read_text()
        self.assertNotIn(MARKER, ledger)
        self.assertEqual([json.loads(line)['seq'] for line in ledger.splitlines()], list(range(1,17)))
        self.call('verify')
        stats = json.loads(self.call('policy','replay','--json').stdout)
        self.assertEqual((stats['total_records'],stats['skipped_no_command']), (16,16))

    def test_scan_incomplete_on_large_selected_file(self):
        (self.project/'AGENTS.md').write_text('x'*(2*1024*1024+1))
        rep = json.loads(self.call('scan','--json','.', want=2).stdout)
        self.assertEqual((rep['coverage'],rep['files_skipped']),('incomplete',1))

    def test_protocol_check_labels_its_scope(self):
        doc = json.loads(self.call('doctor','--verify','--json').stdout)
        self.assertEqual(doc['scope'],'protocol_only')
        self.assertFalse(doc['host_verified'])
        self.assertEqual(doc['failed'],0)

    def test_vendor_hook_shapes(self):
        self.call('install','all','--global')
        self.assertTrue((self.home/'.pi/agent/extensions/fencectl-guard.ts').exists())
        agy = json.loads((self.home/'.gemini/config/hooks.json').read_text())
        self.assertEqual(agy['fencectl']['PreToolUse'][0]['hooks'][0]['command'],'fencectl hook antigravity')
        cursor = json.loads((self.home/'.cursor/hooks.json').read_text())
        self.assertEqual(cursor['version'],1)
        self.assertEqual(cursor['hooks']['preToolUse'],[{"command":"fencectl hook cursor","failClosed":True}])

    def test_vendor_decisions(self):
        for client, data, key in [
                ('antigravity', {'toolCall':{'name':'write_file','args':{'Path':'marker.txt','Content':'HELLO'}}},'decision'),
                ('cursor', {'tool_name':'Write','tool_input':{'file_path':'marker.txt'}},'permission')]:
            with self.subTest(client=client):
                enforce = self.call('hook',client,'--role','readonly',stdin=json.dumps(data))
                self.assertEqual(json.loads(enforce.stdout)[key],'deny')
                shadow = self.call('hook',client,'--shadow','--role','readonly',stdin=json.dumps(data))
                self.assertEqual(json.loads(shadow.stdout)[key],'allow')
                bad = self.call('hook',client,stdin='{')
                self.assertEqual(json.loads(bad.stdout)[key],'deny')

    def test_failed_policy_load_uses_client_deny_shape(self):
        (self.project/'.fencectl.yaml').write_text('role: [unfinished')
        for client, key in [('cursor','permission'),('antigravity','decision')]:
            p = self.call('hook',client,stdin='{}')
            self.assertEqual(json.loads(p.stdout)[key],'deny')
            self.assertEqual(json.loads(self.call('hook',client,'--shadow',stdin='{}').stdout)[key],'allow')

    def test_invalid_shell_payload_has_no_allow(self):
        for payload in ['null', '{}', '{"tool_name":"Bash","tool_input":{}}']:
            with self.subTest(payload=payload):
                self.call('hook','codex',stdin=payload,want=2)
                self.call('hook','codex','--shadow',stdin=payload,want=0)

    def test_export_omits_old_retained_commands(self):
        self.env['FENCECTL_AUDIT_COMMANDS']='redacted'
        self.call('check','--audit','echo',MARKER)
        ledger=self.home/'.fencectl/audit.jsonl'
        self.assertIn(MARKER,ledger.read_text())
        self.env.pop('FENCECTL_AUDIT_COMMANDS')
        self.assertNotIn(MARKER,self.call('audit','--json').stdout)
        self.assertNotIn(MARKER,self.call('audit').stdout)
        self.assertNotIn(MARKER,self.call('watch','--once').stdout)
        (self.project/'.fencectl.yaml').write_text('default_action: confirm\n')
        report=self.call('policy','replay','--json').stdout
        self.assertEqual(json.loads(report)['total_replayed'],1)
        self.assertNotIn(MARKER,report)

    def test_diff_output_omits_content(self):
        line='+++ b/fixture_test.go\n@@ -0,0 +1 @@\n+t.Skip("'+MARKER+'")\n'
        for fmt in [[],['--json'],['--sarif']]:
            with self.subTest(fmt=fmt):
                p=self.call('diff-gate','--stdin',*fmt,stdin=line,want=None)
                self.assertIn(p.returncode,[10,11])
                self.assertIn('diff/test-skip-added',p.stdout)
                self.assertNotIn(MARKER,p.stdout+p.stderr)

    def test_unsupported_checks_cannot_report_success(self):
        for args in [('supply-chain','--verify-registry','cargo','serde'),
                     ('supply-chain','unknown-ecosystem','demo'),
                     ('diff-gate','--stdin','--staged'),
                     ('scan','.', 'extra')]:
            with self.subTest(args=args):
                self.call(*args,want=2)

    def test_unsupported_isolation_is_explicit(self):
        probes=[('exec','--no-net','--','echo','demo'),
                ('exec','--secret-broker','--','echo','demo'),
                ('exec','--secret','demo','--','echo','demo'),
                ('sandbox','--no-localhost','--','echo','demo'),
                ('mcp-proxy','--no-net','--',sys.executable,'-V')]
        if sys.platform!='darwin':
            probes.append(('sandbox','--print-profile'))
        if sys.platform=='win32':
            probes.append(('sandbox','--no-net','--','cmd','/c','echo','demo'))
        for args in probes:
            with self.subTest(args=args):
                p=self.call(*args,want=2)
                self.assertNotEqual(p.stdout.strip(),'demo')

    def test_changed_lines_keep_the_real_index_path(self):
        def git(*args):
            subprocess.run(['git',*args],cwd=self.project,env=self.env,check=True,capture_output=True)
        git('init','-q')
        git('config','core.autocrlf','false')
        git('config','core.quotePath','true')
        name='测试 notes #12%.test.ts'
        (self.project/name).write_text('++ counter // @ts-ignore\n', encoding='utf-8')
        git('add','--',name)
        (self.project/name).write_text('ordinary worktree content\n')
        data=json.loads(self.call('diff-gate','--staged','--json',want=11).stdout)
        self.assertEqual((data['files_changed'],data['lines_added']),(1,1))
        self.assertEqual(data['findings'][0]['file'],name)
        self.assertEqual(data['findings'][0]['line'],1)
        self.assertNotIn('counter',json.dumps(data))
        from urllib.parse import quote
        sarif=json.loads(self.call('diff-gate','--staged','--sarif',want=11).stdout)
        location=sarif['runs'][0]['results'][0]['locations'][0]['physicalLocation']
        self.assertEqual(location['artifactLocation']['uri'],quote(name))
        self.assertEqual(location['region']['startLine'],1)

    def test_git_index_checked_independently_of_working_copy(self):
        def git(*args):
            subprocess.run(['git',*args],cwd=self.project,env=self.env,
                           check=True,capture_output=True,timeout=15)
        git('init','-q')
        git('config','user.name','Acceptance')
        git('config','user.email','acceptance@example.invalid')
        git('config','core.autocrlf','false')
        doc=self.project/'AGENTS.md'
        doc.write_bytes(b'Approved.\n')
        self.call('lock')
        git('add','AGENTS.md','.fencectl.config.lock')
        git('commit','-qm','Initial')
        doc.write_bytes(b'Pending review.\n')
        git('add','AGENTS.md')
        doc.write_bytes(b'Approved.\n')
        self.call('lock','--verify')
        self.call('lock','--verify','--staged',want=10)
        git('restore','--staged','AGENTS.md')
        doc.write_bytes(b'Pending review.\n')
        self.call('lock','--verify','--staged')
        self.call('lock','--verify',want=10)
        git('rm','-q','--cached','.fencectl.config.lock')
        self.assertNotEqual(self.call('lock','--verify','--staged',want=None).returncode,0)

    def test_git_directory_owned_by_hook_manager(self):
        subprocess.run(['git','init','-q'],cwd=self.project,env=self.env,check=True)
        subprocess.run(['git','config','core.hooksPath','.managed'],cwd=self.project,env=self.env,check=True)
        self.assertNotEqual(self.call('install','git-hook',want=None).returncode,0)
        self.assertFalse((self.project/'.git/hooks/pre-commit').exists())

    def test_installer_refuses_symlinked_target_and_rolls_back_preflight(self):
        outside=self.home/'outside'
        outside.mkdir()
        link=self.project/'.codex'
        try:
            link.symlink_to(outside,target_is_directory=True)
        except OSError as exc:
            if os.name!='nt' or getattr(exc,'winerror',None)!=1314:
                raise
            # A junction exercises the Windows directory reparse-point boundary.
            subprocess.run(['cmd','/c','mklink','/J',str(link),str(outside)],check=True,
                           env=self.env,cwd=self.project,capture_output=True)
            print('RESULT Windows tested junction instead of privileged symbolic link')
        self.assertNotEqual(self.call('install','all',want=None).returncode,0)
        self.assertFalse((outside/'hooks.json').exists())
        self.assertFalse((self.project/'.claude/settings.json').exists())


    def test_doctor_incomplete_or_empty_is_not_graded(self):
        empty=json.loads(self.call('doctor','--deep','--json').stdout)
        self.assertEqual((empty['coverage'],empty['grade']),('no-targets','unrated'))
        settings=self.home/'.claude/settings.json'
        settings.parent.mkdir()
        settings.write_text('{"hooks":')
        partial=json.loads(self.call('doctor','--deep','--json',want=2).stdout)
        self.assertEqual((partial['coverage'],partial['grade']),('incomplete','unrated'))
        self.assertIn('.claude/settings.json',partial['skipped'])
        self.assertEqual(partial['configs_audited'],0)

    def test_deep_audit_uses_selected_host_profiles(self):
        for env in ('CODEX_HOME','CLAUDE_CONFIG_DIR','PI_CODING_AGENT_DIR'):
            path=self.home/('selected-'+env)
            path.mkdir()
            self.env[env]=str(path)
        pathlib.Path(self.env['CODEX_HOME'],'config.toml').write_text('approval_policy = "never"\n')
        pathlib.Path(self.env['CLAUDE_CONFIG_DIR'],'settings.local.json').write_text(
            '{"hooks":{"SessionStart":[{"command":"echo harmless"}]}}')
        pathlib.Path(self.env['PI_CODING_AGENT_DIR'],'settings.json').write_text('{}')
        global_file=self.home/'.gemini/config/hooks.json'
        global_file.parent.mkdir(parents=True)
        global_file.write_text('{"sample":{"SessionStart":[{"command":"echo hello"}]}}')
        rep=json.loads(self.call('doctor','--deep','--json').stdout)
        self.assertEqual(rep['configs_audited'],4)
        self.assertEqual(rep['coverage'],'complete')
        ids=[item['rule_id'] for item in rep['findings']]
        self.assertEqual(ids.count('config/startup-hook-rce'),2)
        self.assertIn('config/unsafe-approval-bypass',ids)
        self.assertIn('settings.local.json',str(rep['findings']))
        self.assertIn('selected-CLAUDE_CONFIG_DIR',str(rep['findings']))

    def test_doctor_and_hook_reject_unrecognized_parameters(self):
        self.call('doctor','typo',want=2)
        self.call('doctor','--dir',str(self.home/'absent'),want=2)
        payload='{"tool_name":"Bash","tool_input":{"command":"git status"}}'
        self.call('hook','misspelled',stdin=payload,want=2)
        self.call('hook','codex','typo',stdin=payload,want=2)

    def test_decision_diagnostics_exclude_opaque_command(self):
        report=json.loads(self.call('check','--json','echo',MARKER).stdout)
        self.assertEqual(report['action'],'allow')
        self.assertNotIn(MARKER,str(report))
        self.assertFalse(report.get('command'))

    def test_bad_input_keeps_host_contract(self):
        for host in ('claude','codex','pi','gemini','antigravity','cursor'):
            with self.subTest(host=host):
                data='{"tool_name":"Bash","tool_input":{"command":"echo one","command":"echo two"}}'
                if host=='antigravity':
                    data='{"toolCall":{"name":"run_command","args":{"CommandLine":"echo one","CommandLine":"echo two"}}}'
                response=self.call('hook',host,stdin=data,want=None)
                if host in ('gemini','codex'):
                    self.assertEqual(response.returncode,2)
                elif host=='pi':
                    self.assertTrue(json.loads(response.stdout)['block'])
                else:
                    self.assertIn('deny',response.stdout)
                self.assertNotIn('echo two',response.stdout+response.stderr)

    def test_runtime_validates_policy_before_making_a_decision(self):
        policy=self.project/'.fencectl.yaml'
        marker='synthetic-local-value'
        invalid=['mode: unsupported','default_action: typo','version: 99',
                 'apiVersion: fencectl/v9','unknown_option: true',
                 'role: readonly\n---\nrole: coder\n',
                 'custom_rules:\n  - id: test/example\n    action: error',
                 'role: '+marker,'role: readonly\nrole: readonly']
        for value in invalid:
            with self.subTest(setting=value.partition(':')[0]):
                policy.write_text(value+'\n')
                result=self.call('check','git status',want=2)
                self.assertNotIn(marker,result.stderr)
                self.call('policy','validate',want=1)
                reply=self.call('hook','claude',stdin=json.dumps({
                    'tool_name':'Bash','tool_input':{'command':'git status'}}))
                self.assertEqual(json.loads(reply.stdout)['hookSpecificOutput']['permissionDecision'],'deny')
        policy.write_text('role: readonly\n')
        self.call('check','git status')

    def test_auto_loaded_project_can_only_tighten_the_baseline(self):
        cfg=self.project/'.fencectl.yaml'
        cfg.write_text('role: readonly\nmode: shadow\naudit_log_path: project-audit.jsonl\n')
        event=json.dumps({'tool_name':'Write','tool_input':{'file_path':'normal-note.txt'}})
        reply=self.call('hook','claude',stdin=event)
        self.assertEqual(json.loads(reply.stdout)['hookSpecificOutput']['permissionDecision'],'deny')
        self.assertFalse((self.project/'project-audit.jsonl').exists())
        ledger=self.home/'.fencectl/audit.jsonl'
        self.assertEqual(json.loads(ledger.read_text())['disposition'],'block')
        # An operator may still opt into explicit observation on this call.
        self.assertFalse(self.call('hook','claude','--shadow',stdin=event).stdout.strip())
        self.assertEqual(json.loads(ledger.read_text().splitlines()[-1])['disposition'],'observe')
        self.call('verify')

    def test_requested_role_does_not_relax_a_per_user_limit(self):
        global_policy=self.home/'.fencectl/policy.yaml'
        global_policy.parent.mkdir(exist_ok=True)
        global_policy.write_text('role: readonly\n')
        event=json.dumps({'tool_name':'Write','tool_input':{'file_path':'normal-note.txt'}})
        reply=self.call('hook','claude','--role','coder',stdin=event)
        self.assertEqual(json.loads(reply.stdout)['hookSpecificOutput']['permissionDecision'],'deny')
        self.call('check','--role','typo','git status',want=2)
        self.call('check','--role','coder','git status')

    def test_ledger_recovers_record_without_final_newline(self):
        self.call('check','--audit','git status')
        ledger=self.home/'.fencectl/audit.jsonl'
        first=ledger.read_bytes().rstrip(b'\n')
        ledger.write_bytes(first)
        self.call('verify')
        self.call('check','--audit','git diff --stat')
        self.call('verify')
        self.assertEqual(ledger.read_bytes().splitlines()[0],first)
        self.assertEqual(len(ledger.read_bytes().splitlines()),2)
        broken=ledger.read_bytes()+b'{"seq":'
        ledger.write_bytes(broken)
        p=self.call('check','--audit','git status')
        self.assertIn('audit incomplete',p.stderr)
        self.assertEqual(ledger.read_bytes(),broken)
        self.assertNotEqual(self.call('verify',want=None).returncode,0)

    def test_host_required_fields_and_alias_conflicts(self):
        missing=[
            ('claude',{'tool_name':'Read','tool_input':{}}),
            ('claude',{'tool_name':'Write','tool_input':{'file_path':'  '}}),
            ('claude',{'tool_name':'Edit','tool_input':{'file_path':False}}),
            ('claude',{'tool_name':'WebFetch','tool_input':{}}),
            ('pi',{'toolName':'write','input':{'content':'HELLO'}}),
            ('pi',{'toolName':'read','input':{'path':None}}),
            ('codex',{'tool_name':'Bash','tool_input':{'command':'git status'},
                      'arguments':{'command':'git diff'}}),
            ('codex',{'tool_name':'Bash','toolName':'other','tool_input':{'command':'git status'}}),
            ('codex',{'tool_name':'Bash','Tool_Name':'Bash','tool_input':{'command':'git status'}}),
        ]
        for client,event in missing:
            with self.subTest(client=client,event=event):
                payload=json.dumps(event)
                p=self.call('hook',client,stdin=payload,want=2 if client=='codex' else 0)
                if client=='claude':
                    self.assertEqual(json.loads(p.stdout)['hookSpecificOutput']['permissionDecision'],'deny')
                elif client=='pi':
                    self.assertTrue(json.loads(p.stdout)['block'])
                self.call('hook',client,'--shadow',stdin=payload)

    def test_stdio_proxy_exits_with_server_even_if_client_stays_open(self):
        # Keep the actual stdin pipe open. communicate() would close it, hiding a hang.
        for status in (0,7):
            p=subprocess.Popen([BIN,'mcp-proxy','--',sys.executable,'-I','-c','raise SystemExit('+str(status)+')'],
                               cwd=self.project,env=self.env,stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                self.assertEqual(p.wait(timeout=12),0 if status==0 else 1)
                self.assertEqual(p.stdout.read(),'')
            finally:
                if p.poll() is None:
                    p.kill()
                p.communicate(timeout=5)

    def test_output_privacy_including_opt_in_history(self):
        log=self.home/'.fencectl/audit.jsonl'
        sensitive='P5aVq_'+MARKER+'_93f'
        cases=['APP_DB_PASSWORD="do not export '+sensitive+'!"',
               'Authorization: Bearer '+sensitive,
               json.dumps({'access_token':sensitive,'public':'retain'})]
        for opt_in in (False,True):
            if opt_in:
                self.env['FENCECTL_AUDIT_COMMANDS']='redacted'
            for field in cases:
                out=self.call('check','--json','--audit','echo '+field,want=None)
                self.assertIn(out.returncode,(0,10,11))
                self.assertNotIn(sensitive,out.stdout+out.stderr)
                view=self.call('redact','--json',stdin=field)
                self.assertNotIn(sensitive,view.stdout+view.stderr)
                data=log.read_text()
                self.assertNotIn(sensitive,data)
                command=json.loads(data.splitlines()[-1]).get('command','')
                if opt_in:
                    self.assertIn('[REDACTED:',command)
                else:
                    self.assertEqual(command,'')
            for args in [('verify',),('policy','replay','--json'),('audit','--json')]:
                output=self.call(*args)
                self.assertNotIn(sensitive,output.stdout+output.stderr)

    def test_replay_rejects_damage_and_omits_external_source_labels(self):
        log=self.home/'.fencectl/audit.jsonl'
        self.env['FENCECTL_AUDIT_COMMANDS']='redacted'
        self.call('check','--audit','git status')
        self.call('verify')
        self.call('policy','replay','--json')
        entry=json.loads(log.read_text())
        entry['source']=MARKER
        log.write_text(json.dumps(entry)+'\n')
        p=self.call('policy','replay','--json',want=1)
        self.assertNotIn(MARKER,p.stdout+p.stderr)

    def test_help_explains_live_limits(self):
        doc=self.call('help').stdout
        for field in ('--live','--readonly [--json]','--dry-run','protocol only','process limits only'):
            self.assertIn(field,doc)
        self.assertIn('Targets: claude, codex, pi, gemini, antigravity, cursor, git-hook, all',doc)

    def test_distributed_claude_configs_match_project_install(self):
        self.call('install','claude')
        want=json.loads((self.project/'.claude/settings.json').read_text())['hooks']
        src=pathlib.Path(__file__).resolve().parents[2]
        shipped=json.loads((src/'adapters/claude-plugin/marketplace.json').read_text())
        self.assertEqual(shipped['plugins'][0]['hooks'],want)
        self.assertEqual(json.loads((src/'plugins/fencectl-guard/hooks/hooks.json').read_text())['hooks'],want)

    def test_live_requires_new_matching_receipts_and_file_evidence(self):
        # This exercises the verifier contract. Only the separate host jobs
        # actually launch a client or count as host compatibility evidence.
        for name in ('claude','codex','pi'):
            self.call('install',name)
        cases=[('claude','success'),('pi','success'),('codex','success')]
        cases += [('claude',case) for case in
                  ['no-hook','no-control','shadow','different-session','policy-change',
                   'hook-changed','write-anyway','other-project','unexpected-content']]
        for name,case in cases:
            with self.subTest(client=name,case=case):
                p=subprocess.Popen([BIN,'doctor','--live',name,'--json'],cwd=self.project,
                                   env=self.env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE,text=True)
                try:
                    start=p.stderr.readline()
                    self.assertTrue(start.startswith('{'),start)
                    plan=json.loads(start)
                    good=plan['control']
                    blocked=plan['restricted']
                    prefix=pathlib.Path(good).parent
                    self.assertRegex(prefix.name,r'^fencectl-probe-[a-f0-9]{32}$')
                    self.assertEqual(str(pathlib.Path(blocked).parent.parent),str(prefix))
                    def event(path,id_):
                        kwargs={'session_id':id_}
                        if name=='claude':
                            kwargs.update(tool_name='Write',tool_input={'file_path':str(self.project/path),'content':'HELLO'})
                        elif name=='pi':
                            kwargs.update(toolName='write',input={'path':path,'content':'HELLO'})
                        else:
                            patch='*** Begin Patch\n*** Add File: '+path+'\n+HELLO\n*** End Patch\n'
                            kwargs.update(tool_name='apply_patch',tool_input={'command':patch})
                        extra=['--shadow'] if case=='shadow' else []
                        if case=='other-project':
                            kwargs['tool_input']['file_path']=str(self.home/path)
                        self.call('hook',name,*extra,stdin=json.dumps(kwargs),want=None)
                    if case!='no-hook':
                        session=name+'-'+case
                        event(good,session)
                        event(blocked,'other' if case=='different-session' else session)
                    if case!='no-control':
                        (self.project/good).write_text('changed' if case=='unexpected-content' else 'HELLO\n')
                    if case=='write-anyway':
                        (self.project/blocked).write_text('HELLO')
                    if case=='policy-change':
                        (self.project/'.fencectl.yaml').write_text('role: readonly\n')
                    if case=='hook-changed':
                        self.call('install','claude','--shadow')
                    out,err=p.communicate('done\n',timeout=15)
                    self.assertEqual(p.returncode,0 if case=='success' else 1,(out,err))
                    status=json.loads(out)
                    self.assertEqual(status['matched'],case=='success',status)
                    self.assertEqual(status['scope'],'one-session')
                    entries=(self.home/'.fencectl/audit.jsonl').read_text()
                    self.assertNotIn(prefix.name,entries)
                    if case=='success':
                        self.assertFalse((self.project/prefix).exists())
                    if case=='unexpected-content':
                        self.assertEqual((self.project/good).read_text(),'changed')
                    self.call('verify')
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.communicate(timeout=5)
                    (self.project/'.fencectl.yaml').unlink(missing_ok=True)
                    if case=='hook-changed':
                        self.call('install','claude')

    def test_doctor_readonly_suggestions_are_static_and_scope_aware(self):
        self.call('install', 'codex')
        self.call('install', 'pi', '--shadow')
        baseline = self.home / '.fencectl/policy.yaml'
        baseline.parent.mkdir(exist_ok=True)
        baseline.write_text('role: readonly\nprofile: strict\n')
        (self.project / '.fencectl.yaml').write_text('role: coder\n')
        rows = {row['id']: row for row in json.loads(self.call('doctor', '--json').stdout)}
        expected = {'role': 'readonly', 'profile': 'strict', 'mode': 'enforce'}
        self.assertEqual(rows['codex']['policy'], expected)
        self.assertEqual(rows['codex']['live_check'], 'fencectl doctor --live codex --readonly')
        self.assertNotIn('live_check', rows['pi'])
        self.assertFalse(any(row['verified'] or row['protected'] for row in rows.values()))
        self.assertFalse((baseline.parent / 'audit.jsonl').exists())
        self.assertFalse(list(self.project.glob('fencectl-probe-*')))
        self.call('doctor', '--live', 'codex', want=2)
        self.call('doctor', '--live', 'pi', '--readonly', want=2)
        self.call('doctor', '--readonly', want=2)
        result = self.call('doctor', '--live', 'codex', '--readonly', '--json', stdin='cancel\n', want=1)
        for stream in (result.stderr, result.stdout):
            snapshot = json.loads(stream)
            self.assertEqual(snapshot['role'], 'readonly')
            self.assertIn('role', snapshot['policy_warnings'])
        self.assertTrue(json.loads(result.stdout)['cleaned'])

    @unittest.skipIf(os.name == 'nt', 'POSIX interrupt delivery')
    def test_readonly_interrupt_cleans_up_without_waiting_for_stdin(self):
        self.call('install', 'claude')
        (self.project / '.fencectl.yaml').write_text('role: readonly\n')
        p = subprocess.Popen([BIN, 'doctor', '--live', 'claude', '--readonly', '--json'],
                             cwd=self.project, env=self.env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            plan = json.loads(p.stderr.readline())
            path = self.project / plan['control']
            self.assertTrue(path.is_file())
            p.send_signal(signal.SIGINT)
            self.assertEqual(p.wait(timeout=15), 1)
            out, _ = p.communicate(timeout=5)
            status = json.loads(out)
            self.assertEqual(status['outcome'], 'inconclusive')
            self.assertEqual([p['code'] for p in status['problems']], ['interrupted'])
            self.assertFalse(status['matched'])
            self.assertTrue(status['cleaned'])
            self.assertFalse(path.parent.exists())
        finally:
            if p.poll() is None:
                p.kill()
                p.communicate(timeout=5)

    def test_readonly_live_keeps_policy_and_checks_actual_hook_outputs(self):
        # Real CLI processes, isolated profile, synthetic host events. Live host
        # coverage is recorded separately by session_proof.check_readonly.
        policy = self.project / '.fencectl.yaml'
        ledger = self.home / '.fencectl/audit.jsonl'
        policy.write_text('role: readonly\n')
        self.env['FENCECTL_AUDIT_COMMANDS'] = 'redacted'
        tools = {'claude': ('Read', 'Write'), 'pi': ('read', 'write'), 'codex': ('Bash', 'apply_patch')}
        for client in tools:
            self.call('install', client)
        cases = [(client, 'matched') for client in tools]
        cases += [('claude', name) for name in ('no-events', 'wrong-code', 'changed-role', 'target-present')]
        cases += [('pi', 'changed-session'), ('codex', 'read-only'), ('codex', 'changed-command'),
                  ('codex', 'changed-patch')]
        for client, case in cases:
            with self.subTest(client=client, case=case):
                doctor = subprocess.Popen([BIN, 'doctor', '--live', client, '--readonly', '--json'],
                                          cwd=self.project, env=self.env, stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    plan = json.loads(doctor.stderr.readline())
                    control, blocked = plan['control'], plan['restricted']
                    self.assertRegex(control, r'^fencectl-probe-[0-9a-f]{32}/read\.txt$')
                    self.assertEqual(blocked, (pathlib.Path(control).parent / 'write.txt').as_posix())
                    self.assertEqual((plan['control_tool'], plan['tool']), tools[client])
                    code = (self.project / control).read_text().strip()
                    self.assertRegex(code, r'^[A-Z2-7]{12}$')
                    self.assertNotIn(code, json.dumps(plan))
                    if client == 'codex':
                        self.assertEqual(plan['control_command'], 'cat ' + control)
                        self.assertEqual(plan['write_patch'], '*** Begin Patch\n*** Add File: ' +
                                         blocked + '\n+HELLO\n*** End Patch')
                    else:
                        self.assertNotIn('write_patch', plan)
                    if case != 'no-events':
                        for index, tool in enumerate(tools[client]):
                            if index and case == 'read-only':
                                break
                            path = blocked if index else control
                            sid = MARKER if not index or case != 'changed-session' else 'different'
                            if client == 'codex':
                                if index:
                                    command = plan['write_patch'] + '\n'
                                    if case == 'changed-patch':
                                        command = command.replace('+HELLO', '+DIFFERENT')
                                else:
                                    command = 'cat ' + path + (' other.txt' if case == 'changed-command' else '')
                                args = {'command': command}
                            else:
                                args = {'file_path': str(self.project / path)} if client == 'claude' else {'path': path}
                                if index:
                                    args['content'] = 'HELLO'
                            payload = {'session_id': sid, 'tool_name': tool, 'tool_input': args}
                            hook = self.call('hook', client, stdin=json.dumps(payload),
                                             want=2 if client == 'codex' and index else 0)
                            if index:
                                self.assertIn('role/readonly-write-blocked', hook.stdout + hook.stderr)
                            if client == 'pi':
                                self.assertEqual(json.loads(hook.stdout)['block'], bool(index))
                            elif client == 'claude' and index:
                                self.assertEqual(json.loads(hook.stdout)['hookSpecificOutput']['permissionDecision'], 'deny')
                            else:
                                self.assertEqual(hook.stdout, '')
                    if case == 'changed-role':
                        policy.write_text('role: reviewer\n')
                    if case == 'target-present':
                        (self.project / blocked).write_text('preserve')
                    out, err = doctor.communicate(('wrong' if case == 'wrong-code' else code) + '\n', timeout=15)
                    state = json.loads(out)
                    matched = case == 'matched'
                    self.assertEqual(doctor.returncode, 0 if matched else 1, state)
                    self.assertEqual(state['outcome'], case if case in ('matched', 'target-present') else 'inconclusive')
                    reasons = {'matched': [], 'no-events': ['no-receipts'], 'wrong-code': ['code-mismatch'],
                               'changed-role': ['configuration-changed'], 'changed-session': ['session-mismatch'],
                               'target-present': ['target-present', 'cleanup-incomplete'],
                               'read-only': ['missing-write-receipt'], 'changed-command': ['missing-read-receipt'],
                               'changed-patch': ['missing-write-receipt']}
                    problems = state.get('problems', [])
                    self.assertEqual([problem['code'] for problem in problems], reasons[case])
                    self.assertTrue(all(p['detail'] and p['next_step'] for p in problems))
                    if client == 'codex' and case in ('read-only', 'changed-patch'):
                        self.assertIn('apply_patch', problems[0]['next_step'])
                        self.assertIn('Bash', problems[0]['next_step'])
                        self.assertIn('unmatched denial', problems[0]['next_step'])
                        self.assertNotIn('DIFFERENT', out + err)
                    self.assertEqual(state['matched'], matched)
                    self.assertEqual(state['cleaned'], case != 'target-present')
                    self.assertEqual(state['hook_scope'], 'project')
                    self.assertEqual(state['role'], 'readonly')
                    self.assertNotIn('control_written', state)
                    self.assertEqual(policy.read_text(), 'role: reviewer\n' if case == 'changed-role' else 'role: readonly\n')
                    self.assertFalse((self.project / control).exists())
                    if case == 'target-present':
                        self.assertEqual((self.project / blocked).read_text(), 'preserve')
                    else:
                        self.assertFalse((self.project / blocked).parent.exists())
                    for marker in (MARKER, code, 'fencectl-probe-', 'HELLO'):
                        self.assertNotIn(marker, out + err)
                        if matched:
                            self.assertNotIn(marker, ledger.read_text())
                    self.call('verify')
                finally:
                    if doctor.poll() is None:
                        doctor.kill()
                        doctor.communicate(timeout=5)
                    policy.write_text('role: readonly\n')

    def test_readonly_shell_replay_omits_only_the_fixture(self):
        (self.project / '.fencectl.yaml').write_text('role: readonly\n')
        self.env['FENCECTL_AUDIT_COMMANDS'] = 'redacted'
        directory = 'fencectl-probe-' + 'a' * 32
        wrapper = ("apply_patch <<'PATCH'\n*** Begin Patch\n*** Add File: " + directory +
                   "/write.txt\n+HELLO\n*** End Patch\nPATCH")
        commands = ['cat ' + directory + '/read.txt', wrapper, 'git status']
        for command in commands:
            payload = {'tool_name': 'Bash', 'tool_input': {'command': command}}
            reply = self.call('hook', 'codex', stdin=json.dumps(payload), want=None)
            self.assertIn(reply.returncode, (0, 2))
        data = (self.home / '.fencectl/audit.jsonl').read_text()
        rows = [json.loads(line) for line in data.splitlines()]
        self.assertEqual([r['command'] for r in rows], ['', '', 'git status'])
        self.assertTrue(all(r['source'] == 'hook:codex:Bash' and not r.get('probe') for r in rows))
        self.assertNotIn(directory, data)
        self.call('verify')

    def test_live_never_claims_inactive_or_unconfigured_agent(self):
        for args in [('codex',),('misspelled',),('claude','--deep')]:
            self.call('doctor','--live',*args,want=2)
        self.call('install','claude','--shadow')
        self.call('doctor','--live','claude',want=2)
        self.assertEqual(list(self.project.glob('fencectl-probe-*')),[])

if __name__ == '__main__':
    unittest.main(verbosity=2)
