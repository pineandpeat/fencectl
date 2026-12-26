"""Exercise the installed executable against disposable, non-sensitive fixture data."""
import json
import os
import pathlib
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
        self.env.pop("CODEX_HOME", None)

    def call(self, *args, stdin='', want=0):
        p = subprocess.run([BIN, *args], cwd=self.project, env=self.env, text=True,
                           input=stdin, capture_output=True, timeout=15)
        if want is not None:
            self.assertEqual(p.returncode, want, (args, p.stdout[:250], p.stderr[:250]))
        return p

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


if __name__ == '__main__':
    unittest.main(verbosity=2)
