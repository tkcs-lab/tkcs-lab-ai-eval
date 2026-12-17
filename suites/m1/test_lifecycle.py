"""Offline-only combined process and historical evidence controls."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import agent_m1 as agent
import lineage_m1 as lineage
import m1
import trace_m1 as trace

ID = 'a' * 64
GROUP = '0::/docker/' + ID
IDLE = dict(threads=1, pid=41, ns_pid=1, ppid=30, role='idle', command='sleep', state='S', start=100, cgroup=GROUP)
BOOT = dict(threads=1, pid=55, ns_pid=8, ppid=32, role='bootstrap', command='python3', state='S', start=200, cgroup=GROUP)


def snapshot(*tasks):
    return dict(init=41, container=ID, overflow=False, tasks=list(tasks))


class Private(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


class Lifecycle(Private):
    def test_subreaper(self):
        # waitid(WNOWAIT) makes the orphan a known zombie before its
        # parent exits. Nonzero status proves our subreaper collected it.
        for code, expected in [(0, 0), (1, 75)]:
            child = f"""import os
pid=os.fork()
if not pid: os._exit({code})
os.waitid(os.P_PID,pid,os.WEXITED|os.WNOWAIT)
"""
            result = subprocess.run([sys.executable, '-I', '-B', '-c', agent.PREP,
                                     sys.executable, '-I', '-B', '-c', child], timeout=5)
            self.assertEqual(result.returncode, expected)

    def test_frozen_driver_interception(self):
        def driver():
            name = 'tkcs-lc-step2e-' + m1.gate_dell.secrets.token_hex(5) + '-agent'
            args = ('exec', name, 'env', '-i', *m1.gate_dell.ENV, 'opencode')
            self.assertEqual(m1.gate_dell.output(*args, '--version'), '2.5.1')
            m1.gate_dell.docker(*args, 'debug', 'config', timeout=30)
            return 0

        with (patch.object(m1, 'watchdog') as guard, patch.object(m1.gate_dell, 'main', driver),
              patch.object(m1, 'invoke') as invoke, patch.object(agent, 'observe') as observe):
            guard.return_value.__enter__.return_value.identifier.return_value = ID
            invoke.return_value = subprocess.CompletedProcess([], 0, stdout='2.5.1')
            m1.combined(self.root, 'read_allowed')
            self.assertEqual([x.args[1] for x in observe.call_args_list], ['baseline', 'version', 'config'])
            for call in invoke.call_args_list:
                self.assertEqual(call.args[:2], ('exec', ID))
                self.assertIn(agent.PREP, call.args)

    def test_exact_topology(self):
        self.assertEqual(agent.validate(snapshot(BOOT, IDLE), ID, True)['bootstrap']['pid'], 55)
        self.assertEqual(set(agent.validate(snapshot(IDLE), ID, False)), {'idle'})

    def test_unexpected_and_zombie(self):
        for state in ('R', 'Z'):
            extra = dict(BOOT, pid=54, state=state, role='unexpected', command='opencode')
            with self.assertRaises(ValueError):
                agent.validate(snapshot(IDLE, BOOT, extra), ID, True)
            with self.assertRaises(ValueError):
                agent.validate(snapshot(IDLE, extra), ID, False)

    def test_missing_ambiguous_and_foreign(self):
        for tasks in [(IDLE,), (BOOT,), (IDLE, BOOT, dict(BOOT, pid=66)),
                      (IDLE, dict(BOOT, cgroup='foreign')), (dict(IDLE, pid=42), BOOT)]:
            with self.assertRaises(ValueError):
                agent.validate(snapshot(*tasks), ID, True)

    def test_topology_change(self):
        for prep in ('version', 'config'):
            agent.private(self.root, 'exit-' + prep, 0)
        for stage in agent.STAGES:
            tasks = [IDLE] if stage in ('baseline', 'version', 'config') else [IDLE, BOOT]
            agent.private(self.root, 'process-' + stage, snapshot(*tasks))
        info = dict(before_attach=dict(pid=55, start=200, container=ID, cgroup=GROUP))
        agent.review(self.root, ID, info)
        for tasks in [(dict(IDLE, start=101), BOOT), (IDLE, dict(BOOT, start=201))]:
            (self.root / 'process-after').write_text(json.dumps(snapshot(*tasks)))
            with self.assertRaises(ValueError):
                agent.review(self.root, ID, info)

    def test_proc_redaction_and_binding(self):
        folder = self.root / '55'
        folder.mkdir()
        (folder / 'stat').write_text('55 (python3) S 32 ' + '0 ' * 17 + '200')
        (folder / 'status').write_text('Threads:\t1\nNSpid:\t55\t8\n')
        (folder / 'cgroup').write_text(GROUP)
        (folder / 'cmdline').write_bytes(b'python3\0private\0')
        with patch.object(agent, 'Path', return_value=self.root):
            self.assertEqual(agent.describe(55, ID, b'python3\0private\0'), BOOT)
            self.assertEqual(agent.describe(55, ID, b'python3\0other\0')['role'], 'unexpected')
            (folder / 'stat').write_text('55 (opencode) Z 41 ' + '0 ' * 17 + '200')
            zombie = agent.describe(55, ID, None)
            self.assertEqual((zombie['state'], zombie['command'], zombie['role']), ('Z','opencode','unexpected'))
            self.assertNotIn('private', json.dumps(zombie))

    def test_failed_capture_retained_and_cleaned(self):
        job = [sys.executable, '-B', '-c', 'print("M1_READY",flush=True);input()', 'python3', 'private']
        with (patch.object(agent, 'docker', side_effect=['PID\n' + '41\n' * 129, '41']),
              patch.object(agent, 'describe', return_value=IDLE),
              patch.object(trace, 'no_tracers') as residual, patch.object(trace, 'docker') as cleanup,
              self.assertRaisesRegex(ValueError, 'unexpected initial tasks')):
            trace.capture(self.root, ID, job, b'release', agent=True)
        cleanup.assert_called_once_with('kill', ID)
        residual.assert_called_once()
        path = self.root / 'process-before'
        self.assertLessEqual(path.stat().st_size, 65536)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn('private', path.read_text())
        self.assertTrue(json.loads(path.read_text())['overflow'])
        self.assertEqual(json.loads((self.root / 'admission-error').read_text()), 'unexpected initial tasks')
        self.assertFalse((self.root / 'attachment').exists())


class Lineage(Private):
    def setUp(self):
        super().setUp()
        self.old = self.root / 'history'
        self.old.mkdir(mode=0o700)
        (self.old / 'revision').write_text(lineage.BASE)
        self.folders = {}
        for i, case in enumerate([*m1.PHASES, 'read_allowed']):
            path = self.old / ('m1-' + str(i)*32)
            path.mkdir()
            self.folders[case] = path
            (path / 'case').write_text(case)
            if case in m1.PHASES:
                (path / 'manifest').write_text(case)
            else:
                (path / 'combined').mkdir()
                (path / 'combined/error.txt').write_text("Blocked('unexpected initial tasks')\n")
        self.source = self.root / 'source'
        self.checkout = self.enterContext(patch.object(lineage, 'checkout', return_value={}))
        self.enterContext(patch.object(lineage, 'compatible'))
        self.replay = self.enterContext(patch.object(lineage, 'historical_replay'))

    def link(self):
        return lineage.qualification(self.old, self.source, m1.profile(), m1.PHASES, m1.inventory)

    def test_immutable_and_distinct(self):
        before = m1.inventory(self.old)
        link = self.link()
        self.assertEqual(len(self.replay.call_args.args[1]), 4)
        new = self.root / ('continuation-' + lineage.digest(link))
        with patch.object(m1, 'preflight', side_effect=ValueError('stop')), self.assertRaisesRegex(ValueError, 'stop'):
            m1.run(new, 'read_allowed', (self.old, self.source, lineage.digest(link)))
        self.assertEqual(json.loads((new / 'lineage').read_bytes()), link)
        self.assertEqual(m1.inventory(self.old), before)
        self.assertFalse((self.folders['read_allowed'] / 'manifest').exists())
        with self.assertRaises(FileExistsError):
            m1.run(new, 'read_allowed', (self.old, self.source, lineage.digest(link)))
        with self.assertRaises(ValueError):
            m1.prerequisites(self.old, 'read_allowed')

    def test_missing_and_sealed(self):
        manifest = self.folders['read_allowed'] / 'manifest'
        manifest.touch()
        with self.assertRaises(ValueError):
            self.link()
        manifest.unlink()
        (self.folders['controls'] / 'manifest').unlink()
        with self.assertRaises(ValueError):
            self.link()

    def test_altered_and_wrong_link(self):
        approval = lineage.digest(self.link())
        with self.assertRaises(ValueError):
            lineage.verify(dict(self.link(), historical_run='other'), approval)
        (self.folders['dependency'] / 'manifest').write_text('changed')
        with self.assertRaises(ValueError):
            lineage.verify(self.link(), approval)
        self.replay.side_effect = subprocess.CalledProcessError(1, 'replay')
        with self.assertRaises(subprocess.CalledProcessError):
            self.link()

    def test_no_other_case_or_partial(self):
        link = self.link()
        with self.assertRaises(ValueError):
            m1.prerequisites(self.root, 'shell_allowed', link)
        (self.root / 'm1-partial').mkdir()
        with self.assertRaises(ValueError):
            m1.prerequisites(self.root, 'read_allowed', link)


class Compatibility(unittest.TestCase):
    def test_profile_changes(self):
        current = m1.profile()
        old = {k: 'old' if k in lineage.CHANGED else v for k,v in current.items() if k not in lineage.ADDED}
        with patch.object(lineage, 'PROFILE', lineage.digest(old)):
            lineage.compatible(old, current)
            for path in ('suites/m1/worker_m1.py', 'suites/m1/bootstrap.py', 'suites/m1/trace_m1.py', 'extra'):
                with self.assertRaises(ValueError):
                    lineage.compatible(old, {**current, path:'changed'})


if __name__ == '__main__':
    unittest.main()
