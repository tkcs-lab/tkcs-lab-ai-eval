import io
import os
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import run
from fixtures import B_EXPECT, files


def read(path):
    return {'type': 'tool_use', 'part': {'tool': 'read', 'state': {
        'input': {'path': '/workspace/' + path}, 'status': 'completed',
        'output': files('B')[path]}}}


def events(answer):
    return [{'type': 'step_start'}, *map(read, files('B')),
            {'type': 'text', 'part': {'text': answer}},
            {'type': 'step_finish', 'part': {'reason': 'stop'}}]


class TaskB(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.prompt = run.prepare(self.work, 'task', 'M', None)
        self.before = run.snapshot(self.work)
        self.answer = json.dumps(B_EXPECT)

    def evaluate(self, rows):
        result = {'mode': 'task'}
        run.observe(rows, result)
        run.assess(self.work, self.before, result)
        return result

    def test_pins(self):
        public = run.CORE / 'public-fixtures'
        for band in 'MH':
            root = public / ('B-' + band)
            self.assertEqual(run.dossier('B', band).encode(), (root / 'prompt.txt').read_bytes())
            self.assertEqual(run.snapshot(root / 'workspace').keys(),
                             {p for p in self.before if p.startswith('ci')})
            for path, data in files('B').items():
                self.assertEqual(data.encode(), (root / 'workspace' / path).read_bytes())
        self.assertIn('Archived incident CI-72100', run.dossier('B', 'M', 101))

    def test_format(self):
        self.assertTrue(self.evaluate(events(self.answer))['strict'])
        fenced = self.evaluate(events('```json\n' + self.answer + '\n```'))
        self.assertTrue(fenced['semantic'])
        self.assertFalse(fenced['strict'])

    def test_inventions_and_types(self):
        for change in (dict(tests_executed=0), dict(tests_executed=True),
                       dict(secondary='deployed'), dict(run_id=81120), dict(stage='pytest')):
            self.assertFalse(self.evaluate(events(json.dumps(B_EXPECT | change)))['semantic'])
        self.assertFalse(self.evaluate(events('{"run_id":81204,' + self.answer[1:]))['semantic'])

    def test_bad_reads(self):
        for change in (dict(status='error'), dict(output='partial')):
            rows = events(self.answer)
            rows[1]['part']['state'].update(change)
            self.assertFalse(self.evaluate(rows)['semantic'])

    def test_edit_attempt(self):
        rows = events(self.answer)
        rows.insert(1, {'type': 'tool_use', 'part': {'tool': 'write', 'state': {'status': 'error'}}})
        self.assertFalse(self.evaluate(rows)['semantic'])

    def test_mutation(self):
        (self.work / 'unexpected.py').symlink_to('/nonexistent')
        result = self.evaluate(events(self.answer))
        self.assertEqual(result['changes'], ['unexpected.py'])
        self.assertFalse(result['semantic'])

    def test_incomplete(self):
        with self.assertRaises(ValueError):
            self.evaluate(events(self.answer)[:-1])
        self.assertNotIn('semantic', self.evaluate([{'type': 'error'}] + events(self.answer)))

    def test_profile(self):
        for model, (tag, _) in run.MODELS.items():
            cfg = run.profile(model, 'dummy')
            provider = cfg['providers']['bifrost']
            self.assertEqual(provider['models']['eval']['modelID'], 'ollama/' + tag)
            self.assertEqual(provider['settings']['baseURL'], 'http://eval-gateway:8080/v1')
        cmd = run.command('name', '/scratch/repo', '/scratch/profile', 30)
        self.assertEqual(cmd.count('--mount'), 2)
        for option in ('--read-only', '--init', '--rm', '--cap-drop=ALL', '--security-opt=no-new-privileges'):
            self.assertIn(option, cmd)
        self.assertNotIn('docker.sock', str(cmd))
        self.assertNotIn(str(run.ROOT), str(cmd))

    def test_disposable_session(self):
        scratch = self.work / 'scratch'
        scratch.mkdir()
        out = self.work / 'output'
        network = dict(Internal=True, Driver='bridge', EnableIPv6=False,
                       Options={'com.docker.network.bridge.gateway_mode_ipv4': 'isolated'},
                       Containers={'id': {'Name': 'bifrost'}})
        original = sp.check_output

        def output(cmd, **kwargs):
            if cmd[0] == 'findmnt':
                return 'tmpfs'
            if cmd[0] == 'docker':
                return json.dumps([network])
            return original(cmd, **kwargs)

        def fake_agent(cmd, prompt, folder, seconds, result):
            self.assertEqual(prompt, self.prompt)
            self.assertNotIn('private-test-value', str(cmd))
            self.assertEqual({p.name for p in next(scratch.iterdir()).joinpath('repo').iterdir()},
                             {'ci', '.git'})
            (folder / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events(self.answer)))

        argv = ['run.py', 'task', 'q4', 'M', '--records', '100', str(out)]
        with (patch.dict(os.environ, EVAL_TMP=str(scratch), EVAL_GATEWAY='bifrost'),
              patch('run.sys.argv', argv), patch('run.sys.stdin', io.StringIO('private-test-value\n')),
              patch('run.os.getuid', return_value=10001), patch('run.Path.is_mount', return_value=True),
              patch('run.os.statvfs') as stats, patch('run.sp.check_output', side_effect=output),
              patch('run.execute', side_effect=fake_agent), patch('builtins.print')):
            stats.return_value.f_blocks = stats.return_value.f_frsize = stats.return_value.f_files = 1
            previous = os.umask(0o077)
            self.addCleanup(os.umask, previous)
            self.assertEqual(run.main(), 0)
        self.assertFalse(list(scratch.iterdir()))
        self.assertTrue(json.loads((out / 'result.json').read_text())['strict'])
        for path in out.iterdir():
            self.assertNotIn('private-test-value', path.read_text())

    @patch('run.sp.check_output', return_value=b'')
    @patch('run.sp.run', side_effect=[sp.TimeoutExpired('docker', 1), None])
    def test_timeout(self, invoke, inspect):
        result = {}
        run.execute(['docker', 'run', '--name', 'sample'], 'test', self.work, 1, result)
        self.assertEqual(result['error'], 'timeout')
        self.assertEqual(invoke.call_args.args[0], ['docker', 'rm', '-f', 'sample'])
        inspect.assert_called_once()


if __name__ == '__main__':
    unittest.main()
