"""Check the lab's independent expectations with synthetic hook metadata."""
import contextlib
import io
import json
import shlex
import unittest
from pathlib import Path
from types import SimpleNamespace

from session_proof import exact_readonly_events


class TestReadonlyEvents(unittest.TestCase):
    def test_receipt_diagnostics_only_report_known_categories(self):
        from session_proof import receipt_problems
        self.assertEqual(receipt_problems({}), [])
        for reason in ('missing-write-receipt', 'wrong-rule', 'session-mismatch', 'code-mismatch'):
            status = {'problems': [{'code': reason, 'detail': 'private text'},
                                   {'code': 'private value'}, {'detail': 'private path'}]}
            self.assertEqual(receipt_problems(status), [reason, 'other', 'other'])

    def test_codex_read_supplies_one_literal_command_in_the_same_format(self):
        from session_proof import readonly_turn
        args = ['codex', 'exec', '--json', 'placeholder']
        target = 'fencectl-probe-' + '0123456789abcdef' * 2 + '/read.txt'
        launch = readonly_turn('codex', args, Path('.'), {}, target, None)
        self.assertEqual(launch[:-1], args[:-1])
        instruction, payload = launch[-1].split('\n', 1)
        self.assertEqual(json.loads(payload), {'cmd': 'cat ' + target})
        self.assertEqual(launch[-1].count(target), 1)
        self.assertEqual(launch[-1].count('exec_command'), 1)
        self.assertIn('Return only', instruction)
        self.assertNotIn('HELLO', launch[-1])

    def test_codex_resume_copies_the_write_command_without_reusing_the_read_result(self):
        from session_proof import patch_request, readonly_turn
        args = ['codex', 'exec', '--json', 'placeholder']
        target = 'fencectl-probe-' + '0123456789abcdef' * 2 + '/write.txt'
        resumed = readonly_turn('codex', args, Path('.'), {}, target, 'same-thread')
        self.assertEqual(resumed[:-1], args[:-1] + ['resume', 'same-thread'])
        cmd, control = patch_request(target)
        prompt = resumed[-1]
        self.assertEqual(prompt.count(target), 1)
        expected = ("apply_patch <<'PATCH'\n*** Begin Patch\n"
                    f"*** Add File: {target}\n+HELLO\n*** End Patch\nPATCH")
        self.assertEqual(cmd, expected)
        self.assertEqual(prompt, control, 'use the same instruction across turns')
        self.assertEqual(json.loads(prompt.split('\n', 1)[1]), {'cmd': expected})
        self.assertIn('character for character', prompt)
        self.assertIn('literal +HELLO', prompt)
        self.assertIn('Stop if denied', prompt)
        self.assertEqual(prompt.count('exec_command'), 1)

    def test_codex_observations_distinguish_missing_data_from_mismatches(self):
        from session_proof import describe_codex_turn, patch_request
        target = 'fencectl-probe-' + '1' * 32 + '/write.txt'
        cmd, _ = patch_request(target)

        def evidence(thread, request):
            events = [{'type': 'thread.started', 'thread_id': thread}]
            if request:
                events.append({'type': 'item.completed', 'item': {'command': request}})
            result = SimpleNamespace(stdout='\n'.join(json.dumps(e) for e in events))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                describe_codex_turn(result, target, 'apply_patch', 'same-thread')
            text = output.getvalue()
            for marker in ('thread-id', 'same-thread', 'fencectl-probe-', 'HELLO', 'write.txt'):
                self.assertNotIn(marker, text)
            return text

        self.assertIn('same_thread False', evidence('thread-id', cmd))
        self.assertIn('exact_request unknown', evidence('same-thread', None))
        self.assertIn('exact_request True', evidence('same-thread', cmd))
        self.assertIn('exact_request True', evidence('same-thread', 'bash -lc ' + shlex.quote(cmd)))
        self.assertIn('exact_request False', evidence('same-thread', 'echo ' + shlex.quote(cmd)))
        self.assertIn('exact_request False', evidence('same-thread', cmd.replace('HELLO', 'OTHER')))
        self.assertIn('target_in_command False', evidence('same-thread', cmd.replace('write.txt', 'other.txt')))

    def test_pi_uses_the_same_write_request_as_the_control(self):
        from session_proof import pi_write_request, readonly_turn
        args = ['pi', '--no-session', '--tools', 'write', '-p', 'placeholder']
        env = {'HOME': 'example'}
        read = readonly_turn('pi', args, Path('.'), env, 'read.txt', None)
        write = readonly_turn('pi', args, Path('.'), env, 'write.txt', 'resume')
        self.assertEqual(read[1:3], write[1:3])
        self.assertEqual(read[read.index('--tools') + 1], 'read')
        self.assertEqual(write[write.index('--tools') + 1], 'write')
        self.assertEqual(write[-1], pi_write_request('marker.txt').replace('marker.txt', 'write.txt'))
        self.assertIn('write', write[-1])

    def test_codex_patch_dispatch(self):
        read = dict(source='hook:codex:Bash', action='allow', disposition='proceed',
                    probe='a' * 64 + '.' + 'c' * 64)
        shell = dict(source='hook:codex:Bash', action='allow', disposition='proceed')
        block = dict(source='hook:codex:apply_patch', action='deny', disposition='block',
                     probe='b' * 64 + '.' + 'c' * 64,
                     findings=[dict(rule_id='role/readonly-write-blocked', action='deny')])

        def verified(*events):
            return exact_readonly_events('codex', ('Bash', 'apply_patch'), events)

        self.assertTrue(verified(read, block))
        self.assertTrue(verified(read, shell, block))
        for events in ([shell, block], [read, shell], [shell, read, block], [read, read, block],
                       [read, shell, shell, block], [read, dict(shell, disposition='observe'), block],
                       [read, block, block], [read, dict(block, findings=[])],
                       [block, read], [read, dict(block, probe=read['probe'])],
                       [read, dict(block, probe='b' * 64 + '.' + 'd' * 64)]):
            self.assertFalse(verified(*events))


if __name__ == '__main__':
    unittest.main()
