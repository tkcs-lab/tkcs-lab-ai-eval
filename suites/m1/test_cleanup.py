"""Non-root cleanup controls. Real pipes and session changes, synthetic daemon only."""
import ctypes
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import m1
import cleanup_m1 as client
import cleanup_supervisor as helper
import worker_m1 as worker

WORKER = 'm1-' + 'a' * 32 + '-public'
NETWORK = 'tkcs-lc-step2e-0123456789'
ID = '1' * 64

# Execute the actual fork, setsid, protocol and reconciliation in isolated
# Python. Replace only external observations and tighten test deadlines.
FAKE = """
require(os.geteuid() != 0)
scenario, name = sys.argv[1:]
CREATE_WINDOW = .1
LIMIT = 1 if scenario == 'timeout' else 6
objects = {}
original_emit = emit
def emit(line):
    global token
    require(os.getsid(0) == os.getpid())
    if line.startswith('READY '):
        token = line.split()[1]
    if line.startswith('ARMED '):
        objects[line.split()[1]] = str(len(objects)+1)*64
    original_emit(line)

def docker(*args):
    if '--filter' in args:
        selector = args[-1]
        if scenario == 'dirty':
            return ['stale']
        if selector.startswith('id='):
            return [value for value in objects.values() if 'id=' + value == selector]
        if selector.startswith('name=^'):
            return [value for key, value in objects.items()
                    if selector == 'name=^' + ('/' if args[0]=='ps' else '') + key + '$']
        return list(objects.values()) if selector.startswith('label=') else []
    identifier = args[-1]
    resource, = [k for k, v in objects.items() if v == identifier]
    if args[1] == 'inspect':
        if args[0] == 'network':
            return [f'{identifier} {resource} {token} bridge true']
        image = WORKER_IMAGE if resource.startswith('m1-') else IMAGE
        return [f'{identifier} /{resource} {token} {image}' + (' ' + image if image == WORKER_IMAGE else '')]
    require(args[:-1] in [('network','rm'), ('rm','-f')])
    if scenario == 'failure':
        raise OSError
    if scenario != 'residual':
        del objects[resource]
    return [identifier]

def ps(argv, **kwargs):
    require(argv[0] == '/usr/bin/ps')
    return subprocess.CompletedProcess(argv, 1, b'', b'')
subprocess.run = ps
sys.exit(detach(plan(name)))
"""


def synthetic(name, receipt, scenario='normal'):
    program = client.PROGRAM.read_text().split("if __name__ ==")[0] + FAKE
    return subprocess.Popen(['/usr/bin/python3', '-I', '-S', '-B', '-c', program, scenario, name],
                            stdin=subprocess.PIPE, stdout=receipt, bufsize=0, cwd='/')


class Protocol(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.receipt = self.root / 'cleanup'
        self.scenario = 'normal'
        self.idle = self.enterContext(patch.object(client, 'require_idle_docker'))
        self.launch = self.enterContext(patch.object(client, 'launch', side_effect=lambda *args:
                                                    synthetic(*args, self.scenario)))

    def create(self, guard, name=WORKER, identifier=ID):
        self.assertEqual(guard.arm(name), ['--label', helper.LABEL + '=' + guard.token])
        guard.bind(name, identifier)

    def test_expired_authentication(self):
        with client.watchdog(WORKER, self.root) as guard:
            self.launch.side_effect = PermissionError('expired')
            self.create(guard)
        self.launch.assert_called_once()
        self.assertTrue(self.receipt.read_text().endswith('REMOVED ' + ID + '\nOK\n'))

    def test_combined_plan_and_receipt(self):
        with client.watchdog(NETWORK, self.root) as guard:
            for i, (_, name) in enumerate(helper.plan(NETWORK), 1):
                self.create(guard, name, str(i) * 64)
        self.idle.assert_called_once_with()
        data = self.receipt.read_bytes()
        labels = {helper.LABEL: guard.token}
        objects = [dict(Name=NETWORK, Id='1'*64, Labels=labels),
                   dict(Name='/'+NETWORK+'-relay', Id='2'*64, Image=m1.IMAGE, Config=dict(Labels=labels)),
                   dict(Name='/'+NETWORK+'-agent', Id='3'*64, Image=m1.IMAGE, Config=dict(Labels=labels))]
        client.validate(data, NETWORK, objects)
        for bad in (data[:-1], data + b'OK\n', data.replace(b'REMOVED', b'BOUND'),
                    data.replace(b'READY', b'BLOCKED')):
            with self.assertRaises(ValueError):
                client.validate(bad, NETWORK, objects)
        objects[0]['Labels'][helper.LABEL] = 'foreign'
        with self.assertRaises(ValueError):
            client.validate(data, NETWORK, objects)

    def test_combined_intercepts_all_removals(self):
        def driver():
            net = 'tkcs-lc-step2e-' + m1.gate_dell.secrets.token_hex(5)
            invoke = m1.gate_dell.docker
            invoke('network', 'create', net)
            for role in ('relay', 'agent'):
                invoke('run', '-d', '--name', net + '-' + role)
            invoke('logs', net + '-relay')
            for role in ('agent', 'relay'):
                invoke('rm', '-f', net + '-' + role)
            invoke('network', 'rm', net)
            return 0

        log = '{"Type":"json-file","Config":{"max-size":"16m","max-file":"1"}}'
        results = [Mock(stdout=str(i).encode()*64) for i in range(1, 4)]
        with (patch.object(m1.gate_dell, 'main', driver),
              patch.object(m1, 'invoke', side_effect=[*results, None]) as invoke,
              patch.object(m1, 'docker', side_effect=[log, '127.0.0.1', log])):
            m1.combined(self.root, 'read_allowed')
        calls = invoke.call_args_list
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[-1].args, ('logs', '2'*64))
        label = helper.LABEL + '=' + self.receipt.read_text().splitlines()[0].split()[1]
        for call in calls[:3]:
            self.assertIn(label, call.args)
        self.assertTrue(self.receipt.read_text().endswith('OK\n'))

    def test_wrong_creation_id(self):
        with self.assertRaises(ValueError), client.watchdog(WORKER, self.root) as guard:
            self.create(guard, identifier='2'*64)
        self.assertTrue(self.receipt.read_text().endswith('BLOCKED eof\n'))

    def test_failed_worker_create_reconciles(self):
        folder = self.root / 'public'
        with (patch.object(worker, 'docker', side_effect=subprocess.TimeoutExpired('create', 20)),
              self.assertRaises(subprocess.TimeoutExpired)):
            worker.execute(folder, 'public', b'fake', WORKER)
        self.assertTrue((folder / 'cleanup').read_text().endswith('REMOVED ' + ID + '\nBLOCKED eof\n'))

    def test_probe_is_read_only(self):
        client.probe()
        self.assertEqual(self.launch.call_args.args[0], 'probe')
        self.assertFalse(list(self.root.iterdir()))

    def test_no_creation_without_ready(self):
        self.scenario = 'dirty'
        with patch.object(worker, 'docker') as create, self.assertRaises(ValueError):
            worker.execute(self.root / 'public', 'public', b'fake', WORKER)
        create.assert_not_called()
        self.assertNotIn('READY', (self.root / 'public/cleanup').read_text())

    def test_authentication_denied(self):
        self.launch.side_effect = PermissionError
        with patch.object(m1.gate_dell, 'main') as driver, self.assertRaises(PermissionError):
            m1.combined(self.root, 'read_allowed')
        driver.assert_not_called()

    def test_eof_during_create(self):
        with self.assertRaises(KeyboardInterrupt), client.watchdog(WORKER, self.root) as guard:
            guard.arm(WORKER)
            raise KeyboardInterrupt
        self.assertTrue(self.receipt.read_text().endswith('REMOVED ' + ID + '\nBLOCKED eof\n'))

    def test_bad_command(self):
        with self.assertRaises(ValueError), client.watchdog(WORKER, self.root) as guard:
            self.create(guard)
            guard.send(b'x')
            guard.proc.wait(timeout=3)
        self.assertIn('BLOCKED protocol', self.receipt.read_text())

    def test_termination_forwarded_to_monitor(self):
        with self.assertRaises(ValueError), client.watchdog(WORKER, self.root) as guard:
            self.create(guard)
            guard.proc.terminate()
            guard.proc.wait(timeout=3)
        self.assertTrue(self.receipt.read_text().endswith('REMOVED ' + ID + '\nBLOCKED signal\n'))

    def test_lifetime(self):
        self.scenario = 'timeout'
        with self.assertRaises(ValueError), client.watchdog(WORKER, self.root) as guard:
            self.create(guard)
            guard.proc.wait(timeout=3)
        self.assertIn('BLOCKED timeout', self.receipt.read_text())
        self.assertIn('REMOVED ' + ID, self.receipt.read_text())

    def test_cleanup_failure(self):
        self.scenario = 'failure'
        with self.assertRaises(ValueError), client.watchdog(WORKER, self.root) as guard:
            self.create(guard)
        self.assertTrue(self.receipt.read_text().endswith('BLOCKED cleanup\n'))

    def test_residual_after_successful_rm(self):
        self.scenario = 'residual'
        with self.assertRaises(ValueError), client.watchdog(WORKER, self.root) as guard:
            self.create(guard)
        self.assertNotIn('REMOVED', self.receipt.read_text())
        self.assertIn('BLOCKED cleanup', self.receipt.read_text())

    def test_supervisor_sigkill(self):
        # Adopt the helper launcher so this test leaves no zombies.
        self.assertEqual(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0), 0)
        pid = os.fork()
        if not pid:
            try:
                with client.watchdog(WORKER, self.root) as guard:
                    self.create(guard)
                    os.kill(os.getpid(), signal.SIGKILL)
            finally:
                os._exit(2)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), -signal.SIGKILL)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(-1, 0)[1]), 1)
        self.assertTrue(self.receipt.read_text().endswith('REMOVED ' + ID + '\nBLOCKED eof\n'))


class Boundary(unittest.TestCase):
    def test_launch_is_pinned_and_attached(self):
        with patch.object(subprocess, 'Popen') as launch:
            client.launch(WORKER, 42)
            args, = launch.call_args.args
            self.assertEqual(args[:7], ['/usr/bin/sudo', '-n', '/usr/bin/python3', '-I', '-S', '-B', '-c'])
            self.assertEqual(args[7:], [client.PROGRAM.read_bytes(), WORKER])
            self.assertFalse(launch.call_args.kwargs.get('start_new_session'))
            self.assertEqual(launch.call_args.kwargs['cwd'], '/')
            with patch.object(client, 'DIGEST', 'drift'), self.assertRaises(ValueError):
                client.launch(WORKER, 42)
            launch.assert_called_once()
        self.assertEqual(helper.IMAGE, m1.IMAGE)

    def test_allowlist(self):
        for kind in worker.CHECKS:
            name = WORKER.removesuffix('public') + kind
            self.assertEqual(helper.plan(name), [(False, name)])
        for name in ('--all', 'service', WORKER + '\n', NETWORK + '-relay', 'm1-.*', 'probe '):
            with self.assertRaises(ValueError):
                helper.plan(name)

    def test_mismatch_never_removes(self):
        good = f'{ID} /{WORKER} token {helper.WORKER_IMAGE} {helper.WORKER_IMAGE}'
        for ids, info in [([ID, ID], good), ([ID[:12]], good), ([ID], good.replace('token', 'other')),
                          ([ID], good.replace(WORKER, 'other')), ([ID], good.replace(ID, '2'*64)),
                          ([ID], good.replace(helper.WORKER_IMAGE, 'other')), (['2'*64], good.replace(ID, '2'*64))]:
            with (patch.object(helper, 'inventory', return_value=ids),
                  patch.object(helper, 'docker', return_value=[info]) as command,
                  patch.object(helper, 'clear', side_effect=ValueError)):
                self.assertFalse(helper.reconcile([((False, WORKER), ID, 0)], 'token'))
                self.assertFalse(any('rm' in c.args for c in command.call_args_list))

    def test_fixed_endpoint_and_deadline(self):
        with patch.object(subprocess, 'check_output', return_value='') as run:
            helper.inventory(False, 'name=m1-')
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:4], ['/usr/bin/docker', '--host=unix:///var/run/docker.sock', 'ps', '-a'])
        self.assertIn('--no-trunc', cmd)
        self.assertEqual(run.call_args.kwargs['timeout'], 5)
        self.assertIs(run.call_args.kwargs['env'], helper.ENV)


if __name__ == '__main__':
    unittest.main(verbosity=2)
