"""M1.1 self-tests. Fabricated metadata and pipes only, no privileged operations."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import m1
from test_identity import descriptor
import cleanup_m1 as cleanup
import cleanup_supervisor as privileged
import host_m1 as host
import trace_m1 as trace
import worker_m1 as worker
from test_m1 import ATTACH, CHILD, EXIT, FORK


class HostTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_supported_versions(self):
        for minor in (12, 14):
            for tracer in ('6.13', '6.19'):
                host.version_policy((3, minor), True, 'strace -- version ' + tracer)
        for minor, debug, tracer in [(11, True, '6.19'), (13, True, '6.19'), (15, True, '6.19'),
                                     (14, False, '6.19'), (12, True, '6.190')]:
            with self.assertRaises(ValueError):
                host.version_policy((3, minor), debug, 'strace -- version ' + tracer)

    def test_image_metadata(self):
        image = dict(Id=host.IMAGE, Architecture='amd64', Os='linux', Config={})
        for config in ({}, {'Volumes': None}, {'Volumes': {}}):
            host.inspect_image(json.dumps([dict(image, Config=config)]))
        for change in (dict(Id='other'), dict(Architecture='arm64'), dict(Os='windows'),
                       dict(Config=None), dict(Config={'Volumes': {'/data': {}}}),
                       dict(Config={'Volumes': []}), dict(Config={'Volumes': False})):
            with self.assertRaises(ValueError):
                host.inspect_image(json.dumps([{**image, **change}]))
        with self.assertRaises(ValueError):
            host.inspect_image(json.dumps([image, image]))

    def test_preflight_has_no_execution_path(self):
        info = dict(CgroupVersion='2', SecurityOptions=['name=seccomp,profile=builtin',
                                                        'name=apparmor', 'name=cgroupns'],
                    NCPU=8, MemoryLimit=True, SwapLimit=True, PidsLimit=True, CpuCfsQuota=True,
                    Plugins={'Log': ['json-file']}, DockerRootDir='/var/lib/docker',
                    LoggingDriver='local', ServerVersion='test')
        answers = ['unix:///run/docker.sock', json.dumps(info),
                   json.dumps([dict(Id=host.IMAGE, Architecture='amd64', Os='linux', Config={})]), json.dumps([dict(
                       Id=host.WORKER_IMAGE, Architecture='amd64', Os='linux',
                       Config=dict(User='10001:10001', Env=['PATH=/usr/bin'], Entrypoint=['/usr/bin/python3.13']),
                       Descriptor=descriptor(), RootFS=dict(Layers=['sha256:788baac70855b2b9ba07fa300323a33642e8fe80f0ef71e6b4e831e13781301f']))]), '', '']
        with (patch.dict(os.environ, {}, clear=True), patch.object(host.shutil, 'which', return_value=True),
              patch.object(host, 'no_tracers'), patch.object(Path, 'is_socket', return_value=True),
              patch.object(host, 'proc_access'), patch.object(host, 'behavior'), patch.object(host, 'probe') as probe,
              patch.object(Path, 'samefile', return_value=True),
              patch.object(Path, 'read_text', side_effect=['cpu pids memory', '1', 'MemAvailable: 28000000 kB']),
              patch.object(host, 'docker', side_effect=answers) as docker,
              patch.object(host, 'require_idle_docker') as idle,
              patch.object(host, 'storage_bound', return_value=host.RESERVE) as storage,
              patch.object(host.shutil, 'disk_usage', return_value=Mock(free=80 << 30)),
              patch.object(subprocess, 'check_output', side_effect=[
                  'revision', '', 'strace -- version 6.19', 'timeout (GNU coreutils) 9.7',
                  '/usr/bin/timeout', '/usr/bin/timeout', '10000000 4096']) as run,
              patch.object(sys, 'argv', ['m1.py', 'preflight', str(self.base)]),
              patch.object(m1, 'run', side_effect=AssertionError)):
            m1.main()
        self.assertEqual([x.args[0] for x in docker.call_args_list], ['context', 'info', 'image', 'image', 'ps', 'network'])
        idle.assert_called_once_with()
        probe.assert_called_once_with()
        for invocation in run.call_args_list:
            argv = invocation.args[0]
            if argv[0] == '/usr/bin/sudo':
                self.assertIn(argv[2], ('-l', '/usr/bin/docker', '/usr/bin/stat'))
        storage.assert_called_once_with(self.base, 10 << 30)
        self.assertFalse(list(self.base.iterdir()))

    def test_capacity_is_not_enforcement(self):
        with (patch.object(host.shutil, 'disk_usage', return_value=Mock(free=80 << 30)),
              patch.object(subprocess, 'check_output', return_value='ext4 rw') as mount,
              patch.object(host, 'user_quota') as quota):
            for mount.return_value in ('ext4 rw', 'xfs rw,uqnoenforce', 'ext4 rw,usrquota,noquota'):
                with self.assertRaisesRegex(ValueError, 'enforcement'):
                    host.check_storage(self.base, host.RESERVE)
            quota.assert_not_called()
            mount.return_value = 'ext4 rw,usrquota'
            quota.return_value = (12 << 30, 9 << 30)
            with self.assertRaisesRegex(ValueError, 'headroom'):
                host.check_storage(self.base, host.RESERVE)
            quota.return_value = (12 << 30, 10 << 30)
            self.assertEqual(host.check_storage(self.base, host.RESERVE), 12 << 30)
            self.base.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'private'):
                host.check_storage(self.base, host.RESERVE)

    def test_quota_query_rejects_missing_or_unlimited(self):
        def query(number, fd, request, uid, data):
            self.assertEqual((number, request.value, uid), (443, 0x80000700, os.getuid()))
            data._obj[0:3] = [hard, 900, 512]
            data._obj[8] = valid
            return rc

        with patch.object(host.ctypes, 'CDLL') as libc:
            libc.return_value.syscall.side_effect = query
            for hard, valid, rc in ((0, 3, 0), (1000, 2, 0), (1000, 3, -1)):
                with self.assertRaises(ValueError):
                    host.user_quota(self.base)
            hard, valid, rc = 1000, 3, 0
            self.assertEqual(host.user_quota(self.base), (1024000, 900 * 1024 - 512))

    def test_inventory_limit(self):
        (self.base / 'partial').write_bytes(b'1234')
        with patch.object(m1, 'CASE_LIMIT', 3), self.assertRaisesRegex(ValueError, 'overflow'):
            m1.inventory(self.base)

    def test_combined_logging_and_failure_cleanup(self):
        net = 'tkcs-lc-step2e-0123456789'
        log = dict(Type='json-file', Config={'max-size': '16m', 'max-file': '1'})

        def driver():
            self.assertEqual(net, 'tkcs-lc-step2e-' + m1.gate_dell.secrets.token_hex(5))
            m1.gate_dell.docker('network', 'create', net)
            for role in ('relay', 'agent'):
                m1.gate_dell.docker('run', '-d', '--name', net + '-' + role)
            raise RuntimeError('interrupted')

        with (patch.object(m1.secrets, 'token_hex', return_value=net[-10:]),
              patch.object(m1.gate_dell, 'main', driver), patch.object(m1, 'invoke') as launch,
              patch.object(m1, 'watchdog') as guard, patch.object(m1, 'docker', side_effect=[
                  json.dumps(log), '127.0.0.1', json.dumps(log)]), self.assertRaisesRegex(RuntimeError, 'interrupted')):
            m1.combined(self.base, 'read_allowed')
        guard.return_value.__exit__.assert_called_once()
        for invocation in launch.call_args_list[1:]:
            self.assertEqual(invocation.args[1:6], ('--log-driver=json-file', '--log-opt', 'max-size=16m',
                                                    '--log-opt', 'max-file=1'))
        for wrong in [dict(log, Type='local'), dict(log, Config={'max-size': '16m', 'max-file': '2'})]:
            with self.assertRaises(ValueError):
                m1.check_logging(wrong)


class TraceTests(unittest.TestCase):
    def test_pidns_and_child_signal(self):
        nested = FORK.replace(b'= 51', b"= 2 /* 51 in strace's PID NS */")
        signal = (b"50    --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=2, "
                  b"si_uid=10001, si_status=17, si_utime=1 /* 0.01 s */, si_stime=0} ---\n")
        diag = b'/usr/bin/' + ATTACH + b'/usr/bin/' + CHILD
        raw = nested + signal + b'50 wait4(2, [{WIFEXITED(s)}], 0, NULL) = 2\n' + EXIT
        self.assertEqual(trace.decode(raw, diag, 50, 0)[0], {51: 50})
        for bad in (raw.replace(b'51 in', b'52 in'), raw.replace(b'status=17', b'status=1'),
                    raw.replace(b'PID NS', b'pidns'), raw.replace(b'2 /* 51', b'0 /* 51'),
                    raw.replace(b'NULL) = 2', b"NULL) = 2 /* 52 in strace's PID NS */")):
            with self.assertRaises(ValueError):
                trace.decode(bad, diag, 50, 0)

    def test_attach_diagnostics(self):
        for bad in (ATTACH + ATTACH, ATTACH[:-1], ATTACH + b'strace: Process 50 detached\n',
                    ATTACH[:-1] + b' with 2 threads\n', b'other/' + ATTACH, CHILD + ATTACH):
            with self.assertRaises(ValueError):
                trace.decode(EXIT, bad, 50, 0)

    def test_unknown_records_and_abnormal_termination(self):
        for row in (b'+++ killed by SIGKILL +++', b'--- SIGUNKNOWN ---', b'mystery() = 0',
                    b'read(0, "", 1) = ? ERESTARTSYS', b'clone3({}, 88) = -1 EUNKNOWN',
                    b'getpid() = bad', b'<... read resumed>) = 1', b'exit_group(0) = 0',
                    b'io_uring_setup(1, NULL) = 0'):
            with self.subTest(row=row), self.assertRaises(ValueError):
                trace.decode(b'50 ' + row + b'\n' + EXIT, ATTACH, 50, 0)
        for raw in (EXIT.split(b'\n', 1)[1], EXIT.replace(b'(0)', b'(1)'), EXIT + EXIT,
                    EXIT.replace(b'?', b'?\n50 read(0, "", 0) = 0')):
            with self.assertRaises(ValueError):
                trace.decode(raw, ATTACH, 50, 0)

    def test_timeouts_are_privilege_side(self):
        for agent, limit in ((False, 10), (True, 120)):
            cmd = trace.trace_command(50, agent, limit)
            self.assertEqual(cmd[:7], ['/usr/bin/sudo', '-n', '/usr/bin/timeout', '--signal=TERM',
                                        '--kill-after=2s', f'{limit}s', '/usr/bin/strace'])
            self.assertIn('--decode-pids=pidns', cmd)
            self.assertEqual(cmd[-2:], ['-p', '50'])

    def test_capture_timeout_stops_job_and_retains_partial_diagnostics(self):
        # Exercise the actual selector/pipe path. Both children are inert Python mocks.
        job = [sys.executable, '-B', '-c', 'print("M1_READY", flush=True); input()']
        tracer = [sys.executable, '-B', '-c',
                  'import sys; sys.stderr.write("partial"); sys.stderr.flush(); input()']
        with (tempfile.TemporaryDirectory() as tmp, patch.object(trace, 'no_tracers'),
              patch.object(trace, 'docker', return_value='planned') as docker,
              patch.object(trace, 'target', return_value={'pid': os.getpid()}),
              patch.object(trace, 'process_identity'), patch.object(trace, 'validate_identity'),
              patch.object(trace, 'trace_command', return_value=tracer),
              patch.object(trace, 'AGENT_TIMEOUT', 1)):
            with self.assertRaisesRegex(ValueError, 'timeout'):
                trace.capture(Path(tmp), 'planned', job, b'release', agent=True)
            docker.assert_called_with('kill', 'planned')
            self.assertEqual((Path(tmp) / 'diagnostics').read_bytes(), b'partial')

    def test_guard_reconciles_on_exception(self):
        with (tempfile.TemporaryDirectory() as tmp, patch.object(cleanup, 'Guard') as guard,
              self.assertRaises(KeyboardInterrupt)):
            guard.return_value.proc.wait.return_value = 0
            with cleanup.watchdog('planned', Path(tmp)):
                raise KeyboardInterrupt
        guard.return_value.proc.stdin.close.assert_called_once()
        guard.return_value.proc.wait.assert_called_once()
        guard.return_value.finish.assert_not_called()

    def test_failed_termination_still_reaps_and_saves(self):
        first, second = Mock(), Mock()
        first.poll.return_value = second.poll.return_value = None
        first.terminate.side_effect = PermissionError()
        first.wait.side_effect = subprocess.TimeoutExpired('sudo', 4)
        with (tempfile.TemporaryDirectory() as tmp, patch.object(trace, 'docker') as docker,
              patch.object(trace, 'no_tracers', side_effect=ValueError('stale')) as verify):
            with self.assertRaises(ExceptionGroup) as exc:
                trace.finish([first, second], 'planned', Path(tmp), {'trace': b'partial'})
            self.assertEqual(len(exc.exception.exceptions), 3)
            docker.assert_called_once_with('kill', 'planned')
            second.wait.assert_called_once_with(timeout=4)
            verify.assert_called_once()
            self.assertEqual((Path(tmp) / 'trace').read_bytes(), b'partial')

    def test_kernel_attach_confirmation(self):
        for status in ('TracerPid: 0', 'missing'):
            with patch.object(Path, 'read_text', return_value=status), self.assertRaises(ValueError):
                trace.tracer_pid(50)
        with patch.object(Path, 'read_text', side_effect=['TracerPid:\t77\n', 'other\n']), self.assertRaises(ValueError):
            trace.tracer_pid(50)
        with patch.object(Path, 'read_text', side_effect=['TracerPid:\t77\n', 'strace\n']):
            self.assertEqual(trace.tracer_pid(50), 77)

    def test_residual_tracer_blocks(self):
        with patch.object(subprocess, 'run', return_value=Mock(returncode=0, stdout=b'50\n')):
            with self.assertRaisesRegex(ValueError, 'strace'):
                trace.no_tracers()

    def test_reconcile_attempts_every_resource(self):
        items = privileged.plan('tkcs-lc-step2e-0123456789')
        armed = [(item, key, 0) for item, key in zip(items, ['bridge', 'relay', 'agent'])]
        with (patch.object(privileged, 'identify', side_effect=['agent', 'relay', None, 'bridge', None]),
              patch.object(privileged, 'docker', side_effect=[OSError(), ['relay'], ['bridge']]) as docker,
              patch.object(privileged, 'clear') as check, patch.object(privileged, 'emit'),
              patch.object(privileged, 'inventory', return_value=[]),
              patch.object(subprocess, 'run', return_value=Mock(returncode=1, stdout=b'', stderr=b''))):
            self.assertFalse(privileged.reconcile(armed, 'token'))
        docker.assert_has_calls([call('rm', '-f', 'agent'), call('rm', '-f', 'relay'),
                                 call('network', 'rm', 'bridge')])
        check.assert_called_once()

    def test_worker_failure_removes_before_propagating(self):
        with (tempfile.TemporaryDirectory() as tmp, patch.object(worker, 'watchdog') as guard,
              patch.object(worker, 'docker', side_effect=subprocess.TimeoutExpired('create', 20)) as docker,
              self.assertRaises(subprocess.TimeoutExpired)):
            guard.return_value.__enter__.return_value.arm.return_value = ['--label', 'owned']
            worker.execute(Path(tmp) / 'public', 'public', b'fake', 'planned')
        self.assertIn('--log-driver=none', docker.call_args.args)
        self.assertEqual(docker.call_args.args[:3], ('create', '--label', 'owned'))
        docker.assert_called_once()
        guard.return_value.__exit__.assert_called_once()


if __name__ == '__main__':
    unittest.main(verbosity=2)
