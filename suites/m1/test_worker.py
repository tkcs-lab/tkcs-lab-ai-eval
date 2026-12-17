"""M1.5 synthetic tests. No Docker, sudo, host tracing or worker execution."""
import errno
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import m1
from test_identity import descriptor
import cleanup_m1 as cleanup
import diagnostics_m1 as diagnostics
import host_m1 as host
import trace_m1 as trace
import worker_m1 as worker
from test_cleanup import synthetic
from test_m1 import ATTACH, EXIT, FILTER, ID, IDENTITY, RUNTIME, inspect


class Runtime(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_role_pins(self):
        image = dict(Id=worker.WORKER_IMAGE, Os='linux', Architecture='amd64',
                     Config=dict(User='10001:10001', Env=['PATH=/usr/bin'], Entrypoint=['/usr/bin/python3.13']),
                     Descriptor=descriptor(), RootFS=dict(Layers=['sha256:788baac70855b2b9ba07fa300323a33642e8fe80f0ef71e6b4e831e13781301f']))
        host.inspect_image(json.dumps([image]), worker.WORKER_IMAGE)
        with self.assertRaises(ValueError):
            host.inspect_image(json.dumps([image]))
        for changes in (dict(Id=m1.IMAGE), dict(RootFS=dict(Layers=[])), dict(Architecture='arm64')):
            with self.assertRaises(ValueError):
                host.inspect_image(json.dumps([{**image, **changes}]), worker.WORKER_IMAGE)
        self.assertIn('suites/m1/image/packages.sha256', m1.profile())

    def test_inspection(self):
        worker.validate_inspect(inspect(), '/input')
        for field, value in [('Runtime', 'other'), ('Sysctls', {'key': 'value'}), ('Ulimits', []),
                             ('MaskedPaths', []), ('ReadonlyPaths', []), ('CgroupnsMode', 'host'),
                             ('PidMode', 'host'), ('UTSMode', 'host'), ('UsernsMode', 'host'),
                             ('DeviceCgroupRules', ['all']), ('GroupAdd', ['0'])]:
            info = inspect()
            info['HostConfig'][field] = value
            with self.subTest(field), self.assertRaises(ValueError):
                worker.validate_inspect(info, '/input')
        for change in (dict(Image=m1.IMAGE), dict(AppArmorProfile='unconfined')):
            with self.assertRaises(ValueError):
                worker.validate_inspect({**inspect(), **change}, '/input')

    def test_running_outer_policy(self):
        info = inspect()
        info['AppArmorProfile'] = 'docker-default'
        info['HostConfig'].update(IpcMode='private', Ulimits=[dict(Name='core', Soft=0, Hard=0)])
        worker.validate_outer(info, running=True)
        info['AppArmorProfile'] = ''
        with self.assertRaises(ValueError):
            worker.validate_outer(info, running=True)

    def test_environment_and_oracle(self):
        info = inspect()
        info['Config']['Env'].append('EXTRA=synthetic')
        with self.assertRaises(ValueError):
            worker.validate_inspect(info, '/input')
        with patch.object(worker, 'oracle_inputs', return_value=['extra']), self.assertRaises(ValueError):
            worker.payload('behavior')
        program, inputs = json.loads(worker.payload('behavior'))
        self.assertEqual(program, worker.WORKER.read_text())
        self.assertEqual(inputs, [list(i) for i in worker.oracle_inputs()])
        self.assertNotIn('expected(', program)
        self.assertNotIn('expected(', worker.command()[-1])

    def test_effective_runtime(self):
        worker.validate_runtime(RUNTIME)
        for key, value in [('clean', False), ('apparmor', ''), ('pid', 2), ('limits', ['max']),
                           ('private', False), ('security', [0, 0, 1, 0]), ('readonly', ['/'])]:
            with self.subTest(key), self.assertRaises(ValueError):
                worker.validate_runtime({**RUNTIME, key: value})
        with self.assertRaises(ValueError):
            worker.validate_runtime(RUNTIME, True)

    def test_identity(self):
        trace.validate_identity(IDENTITY, IDENTITY, ID, 50)
        group = dict(IDENTITY, cgroup='0::/system.slice/docker-' + ID + '.scope')
        trace.validate_identity(group, group, ID, 50)
        for changed in [dict(pid=10), dict(start=124), dict(container='2'*64), dict(cgroup='0::/')]:
            with self.assertRaises(ValueError):
                trace.validate_identity(IDENTITY, {**IDENTITY, **changed}, ID, 50)
        for path in ('0::/docker/' + ID + '0', '0::/docker/' + ID + '/child', '0::/other/' + ID):
            bad = dict(IDENTITY, cgroup=path)
            with self.assertRaises(ValueError):
                trace.validate_identity(bad, bad, ID, 50)

    def test_attachment_proc_fields(self):
        stat = '50 (python3.13) S ' + '0 ' * 18 + '123 456'
        with patch.object(Path, 'read_text', side_effect=[stat, IDENTITY['cgroup']]):
            self.assertEqual(trace.process_identity(50, ID), IDENTITY)
        with (patch.object(trace, 'docker', side_effect=['PID COMMAND\n50 python3', '51 docker-default']),
              self.assertRaises(ValueError)):
            trace.target(ID, False)

    def test_argv(self):
        self.assertEqual(trace.DOCKER, ['/usr/bin/sudo', '-n', '/usr/bin/docker',
                                        '--host=unix:///var/run/docker.sock'])
        for kind in ('gnu', 'isolated'):
            self.assertTrue(trace.trace_command(50, False, 10, kind)[2].startswith('/usr/bin/'))
        with patch.object(host.loop.subprocess, 'check_output', return_value='') as run:
            host.loop.query('filefrag', '-v')
            self.assertEqual(run.call_args.args[0][:3], ['/usr/bin/sudo', '-n', '/usr/sbin/filefrag'])

    def test_residual(self):
        with patch.object(m1, 'docker', return_value='') as run, patch.object(m1, 'no_tracers'):
            m1.residual(self.base)
            self.assertEqual(run.call_count, 6)
            run.return_value = ID
            with self.assertRaises(ValueError):
                m1.residual(self.base)
            run.return_value = ''
            (self.base / 'm1-worker-stale').mkdir()
            with self.assertRaises(ValueError):
                m1.residual(self.base)

    def test_phase_order(self):
        with patch.object(m1, 'replay') as replay:
            for case in m1.PHASES:
                with self.assertRaises(ValueError):
                    m1.prerequisites(self.base, 'read_allowed')
                m1.prerequisites(self.base, case)
                path = self.base / ('m1-' + case)
                path.mkdir()
                (path / 'case').write_text(case)
                (path / 'manifest').touch()
                with self.assertRaises(ValueError):
                    m1.prerequisites(self.base, case)
            m1.prerequisites(self.base, 'read_allowed')
            replay.assert_called()

    def test_diagnostics_cannot_mount_code(self):
        for kind in ['dependency', *diagnostics.PROGRAMS, *diagnostics.FAULTS]:
            with self.assertRaises(ValueError):
                worker.execute(self.base / kind, kind, b'pass', 'unused')
        for kind in diagnostics.PROGRAMS:
            self.assertEqual(worker.payload(kind), b'probe')
            self.assertNotIn('exec(', worker.command(kind)[-1])
        self.assertIn('seccomp_load', worker.command('public')[-1])

    def setup_docker(self, kind, requested=worker.WORKER_IMAGE, render=None, status=0):
        name = 'm1-' + 'a'*32 + '-' + kind
        info = dict(inspect(), Name='/' + name, State={'Status': 'created'})
        info['Config']['Cmd'] = worker.command(kind)
        info['Config']['Image'] = requested
        folder = self.base / kind

        def docker(*args):
            if args[0] == 'create':
                info['Config']['Labels'] = {cleanup.LABEL: args[2].split('=')[1]}
                info['Mounts'][0]['Source'] = args[args.index('--mount') + 1].split(',')[1][4:]
                self.assertIn('--pull=never', args)
                self.assertIn(worker.WORKER_IMAGE, args)
                return ID
            if args == ('start', ID):
                return ID
            if args[:2] == ('inspect', '-f'):
                return 'true docker-default'
            self.assertEqual(args, ('inspect', ID))
            return render(info) if render else json.dumps([info])

        def inspect_process(argv, **kwargs):
            self.assertEqual(argv, [*worker.DOCKER, 'inspect', ID])
            raw = worker.docker('inspect', ID).encode()
            return subprocess.Popen([sys.executable, '-I', '-S', '-c',
                                     f'import sys; sys.stdout.buffer.write({raw!r}); sys.exit({status})'], **kwargs)

        self.enterContext(patch.object(worker, 'Popen', side_effect=inspect_process))

        self.enterContext(patch.object(worker, 'docker', side_effect=docker))
        self.enterContext(patch.object(cleanup, 'launch', side_effect=synthetic))
        self.enterContext(patch.object(cleanup, 'require_idle_docker'))
        return folder, name

    def rejected(self, folder, name, reason, error=ValueError):
        with (patch.object(worker, 'capture') as capture,
              self.assertRaisesRegex(error, reason)):
            worker.execute(folder, 'dependency', None, name)
        capture.assert_not_called()
        self.assertNotIn('start', [call.args[0] for call in worker.docker.call_args_list])
        self.assertRegex((folder / 'cleanup').read_text(),
                         rf'\AREADY [0-9a-f]{{64}}\nARMED {name}\nBOUND {ID}\nREMOVED {ID}\nBLOCKED eof\n\Z')
        record = json.loads((folder / 'record').read_bytes())
        self.assertFalse(record['removed'])
        self.assertNotIn('inspect', record)
        with self.assertRaisesRegex(ValueError, 'missing validated'):
            worker.check_run(folder, 'dependency', None)
        return record['failure']

    def test_failed_runtime_preserves_private_raw_evidence(self):
        def change(info):
            info['HostConfig'].update(Runtime='other', CapDrop=[], Sysctls={'private': 'secret'})
            del info['HostConfig']['PidMode']
            self.raw = json.dumps([info], indent=2) + '\n'
            return self.raw

        folder, name = self.setup_docker('dependency', render=change)
        failure = self.rejected(folder, name, 'HostConfig.Runtime expected runc, observed')
        raw = folder / 'inspect.unvalidated'
        self.assertEqual(raw.read_bytes(), self.raw.encode())
        self.assertEqual(raw.stat().st_mode & 0o777, 0o600)
        self.assertNotIn('secret', str(failure))
        self.assertEqual([msg.split()[0] for msg in failure['requirements']],
                         ['HostConfig.Runtime', 'HostConfig.CapDrop', 'HostConfig.PidMode', 'HostConfig.Sysctls'])
        self.assertIn('observed missing', failure['requirements'][2])

    def test_rejected_ownership_preserves_inspection(self):
        folder, name = self.setup_docker('dependency', render=lambda i: json.dumps([dict(i, Name='/other')]))
        failure = self.rejected(folder, name, 'Name expected')
        self.assertNotIn('/other', str(failure))
        self.assertEqual(json.loads((folder / 'inspect.unvalidated').read_bytes())[0]['Name'], '/other')

    def test_malformed_inspection_retained(self):
        folder, name = self.setup_docker('dependency', render=lambda i: '[{')
        self.rejected(folder, name, 'Expecting')
        self.assertEqual((folder / 'inspect.unvalidated').read_bytes(), b'[{')

    def test_overflow_rejects_even_parseable_prefix(self):
        folder, name = self.setup_docker('dependency', render=lambda i: '[] ')
        with patch.object(worker, 'INSPECT_LIMIT', 2):
            self.rejected(folder, name, 'exceeds byte limit')
        self.assertEqual((folder / 'inspect.unvalidated').read_bytes(), b'[]')

    def test_failed_inspect_command_cannot_admit_valid_stdout(self):
        folder, name = self.setup_docker('dependency', status=1)
        self.rejected(folder, name, 'worker inspect failed')
        info, = json.loads((folder / 'inspect.unvalidated').read_bytes())
        worker.validate_inspect(info, info['Mounts'][0]['Source'], 'dependency')

    def test_raw_cannot_replace_validated_inspect_on_replay(self):
        folder, name = self.setup_docker('partial')
        self.assertEqual(worker.execute(folder, 'partial', None, name), 'EMERGENCY_REMOVED')
        record = json.loads((folder / 'record').read_bytes())
        self.assertEqual(json.loads((folder / 'inspect.unvalidated').read_bytes()), [record.pop('inspect')])
        (folder / 'record').write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'missing validated'):
            worker.check_run(folder, 'partial', None)

    def test_inspection_write_failure_blocks_start(self):
        folder, name = self.setup_docker('dependency')
        def occupied(*args):
            (folder / 'inspect.unvalidated').write_bytes(b'existing')
            return ID
        worker.docker.side_effect = occupied
        self.rejected(folder, name, 'File exists', FileExistsError)
        self.assertEqual((folder / 'inspect.unvalidated').read_bytes(), b'existing')

    def test_reference_mismatch_blocks_start_but_allows_removal(self):
        folder, name = self.setup_docker('public', requested='worker:normalized')
        with (patch.object(worker, 'capture') as capture,
              self.assertRaisesRegex(ValueError, 'unsafe worker configuration')):
            worker.execute(folder, 'public', b'pass', name)
        capture.assert_not_called()
        self.assertEqual([call.args[0] for call in worker.docker.call_args_list], ['create', 'inspect'])
        self.assertRegex((folder / 'cleanup').read_text(),
                         rf'\AREADY [0-9a-f]{{64}}\nARMED {name}\nBOUND {ID}\nREMOVED {ID}\nBLOCKED eof\n\Z')
        self.assertIn('failure', json.loads((folder / 'record').read_bytes()))

    def test_missing_library_preserves_abort_and_emergency_removal(self):
        folder, name = self.setup_docker('dependency')
        error = 'OSError: Error loading shared library libseccomp.so.2'
        job = [sys.executable, '-B', '-c', f'import sys; sys.exit({error!r})']
        with (patch.object(worker, 'DOCKER', job), patch.object(trace, 'no_tracers'), patch.object(trace, 'docker'),
              patch.object(trace, 'trace_command') as attach, self.assertRaisesRegex(ValueError, 'bootstrap')):
            worker.execute(folder, 'dependency', None, name)
        attach.assert_not_called()
        self.assertIn(error, (folder / 'stderr').read_text())
        record = json.loads((folder / 'record').read_bytes())
        self.assertTrue(record['removed'])
        self.assertIn('bootstrap', record['failure']['reason'])
        self.assertTrue(worker.emergency(folder, record))
        with self.assertRaises(ValueError):
            worker.check_run(folder, 'dependency', None)
        with self.assertRaises(ValueError):
            cleanup.validate((folder / 'cleanup').read_bytes(), name, [record['inspect']])
        record['inspect']['Image'] = m1.IMAGE
        self.assertFalse(worker.emergency(folder, record))

    def test_cleanup_faults(self):
        for kind in diagnostics.FAULTS:
            folder, name = self.setup_docker(kind)
            denied = subprocess.CompletedProcess([], 1, b'', b'sudo: a password is required\n')
            with patch.object(subprocess, 'run', return_value=denied):
                self.assertEqual(worker.execute(folder, kind, None, name), 'EMERGENCY_REMOVED')
            receipt = folder / 'cleanup'
            receipt.write_bytes(receipt.read_bytes().replace(b'REMOVED', b'WRONG'))
            with self.assertRaises(ValueError):
                worker.check_run(folder, kind, None)

    def test_idle_running_inventory_only(self):
        # A stopped unrelated container would be returned by ps -a.
        def inventory(argv, **kwargs):
            self.assertEqual(argv, [*trace.DOCKER, 'ps', '-q'])
            self.assertIs(kwargs['stdin'], subprocess.DEVNULL)
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        with patch.object(subprocess, 'run', side_effect=inventory) as query:
            host.require_idle_docker()
        query.assert_called_once()

    def test_idle_blocks_running_or_failed_inspection(self):
        for rc, out, err in [(0, b'0123456789ab\n', b''), (1, b'', b''), (0, b'', b'warning\n'),
                             (1, b'', b'Cannot connect to the Docker daemon\n')]:
            with (self.subTest(rc=rc, out=out, err=err),
                  patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], rc, out, err)),
                  self.assertRaises(trace.Blocked)):
                host.require_idle_docker()
        with (patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired('docker', 20)),
              self.assertRaises(subprocess.TimeoutExpired)):
            host.require_idle_docker()

    def test_busy_before_creation_never_arms(self):
        folder = self.base / 'dependency'
        busy = subprocess.CompletedProcess([], 0, b'0123456789ab\n', b'')
        with (patch.object(cleanup, 'launch', side_effect=synthetic),
              patch.object(subprocess, 'run', return_value=busy) as query,
              patch.object(worker, 'docker') as create, self.assertRaises(trace.Blocked)):
            worker.execute(folder, 'dependency', None, 'm1-' + 'a'*32 + '-dependency')
        query.assert_called_once()
        create.assert_not_called()
        receipt = (folder / 'cleanup').read_text()
        self.assertIn('READY ', receipt)
        self.assertNotIn('ARMED ', receipt)
        self.assertNotIn('REMOVED ', receipt)

    def test_expiry_reviewed_diagnostics(self):
        for denial in (b'sudo: a password is required\n', b'sudo: interactive authentication is required\n'):
            result = subprocess.CompletedProcess([], 1, b'', denial)
            with (self.subTest(denial=denial), patch.object(subprocess, 'run', side_effect=[None, result]) as run,
                  self.assertRaisesRegex(diagnostics.Injected, 'authentication-expired')):
                diagnostics.inject('expiry')
            invalidate, probe = run.call_args_list
            self.assertEqual(invalidate.args[0], ['/usr/bin/sudo', '-k'])
            self.assertTrue(invalidate.kwargs['check'])
            self.assertEqual(probe.args[0], [*trace.DOCKER, 'ps', '-q'])
            for call in (invalidate, probe):
                self.assertEqual(call.kwargs['env']['LC_ALL'], 'C')
                self.assertIs(call.kwargs['stdin'], subprocess.DEVNULL)

    def test_expiry_rejects_other_errors_and_mixed_output(self):
        denial = b'sudo: interactive authentication is required\n'
        errors = [b'docker: unknown command\n', b'permission denied accessing Docker socket\n',
                  b'Cannot connect to the Docker daemon at unix:///var/run/docker.sock\n',
                  b'sudo: unable to execute /usr/bin/docker: Permission denied\n',
                  b'sudo: user is not allowed to execute this command\n',
                  b'', denial.rstrip(), denial + b'other error\n', b'warning\n' + denial]
        for rc, out, err in [(1, b'', e) for e in errors] + [(0, b'', denial), (2, b'', denial),
                                                            (1, b'container\n', denial)]:
            result = subprocess.CompletedProcess([], rc, out, err)
            with (self.subTest(rc=rc, out=out, err=err), patch.object(subprocess, 'run', side_effect=[None, result]),
                  self.assertRaises(trace.Blocked)):
                diagnostics.inject('expiry')

    def test_expiry_execution_failure(self):
        with (patch.object(subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'sudo')) as run,
              self.assertRaises(subprocess.CalledProcessError)):
            diagnostics.inject('expiry')
        run.assert_called_once()
        for error in (FileNotFoundError(), subprocess.TimeoutExpired('sudo', 5)):
            with (patch.object(subprocess, 'run', side_effect=[None, error]), self.assertRaises(type(error))):
                diagnostics.inject('expiry')

    def test_expiry_requires_positive_denial(self):
        for rc, err in [(0, b''), (1, b'other error')]:
            with (patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], rc, b'', err)),
                  self.assertRaises(ValueError)):
                diagnostics.inject('expiry')

    def denial(self, kind, call):
        info = dict(inspect=inspect(), source='/input', before='original', after='original',
                    removed=True, tracer=0, input=trace.sha(worker.payload(kind)), kind=kind,
                    state=dict(Status='exited', OOMKilled=False, Error='', ExitCode=1),
                    pid=50, rc=1, runtime=RUNTIME, tracer_pid=51, before_attach=IDENTITY, after_attach=IDENTITY)
        (self.base / 'record').write_text(json.dumps(info))
        (self.base / 'trace').write_bytes(FILTER + f'50 {call}\n'.encode() +
                                         EXIT.replace(b'0)', b'1)').replace(b'with 0', b'with 1'))
        (self.base / 'diagnostics').write_bytes(ATTACH)
        (self.base / 'stdout').write_bytes(b'')
        (self.base / 'stderr').write_bytes(b'error')
        return worker.check_run(self.base, kind, 'original')

    def test_structured_mapping(self):
        call = 'mmap(NULL, 268435456, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = -1 ENOMEM'
        self.assertEqual(self.denial('memory', call), 'DENIED_CONTROL')
        for before, after in [('268435456', '2684'), ('NULL, 268435456', '0x2684, 1'),
                              ('MAP_PRIVATE', 'MAP_SHARED'), ('-1, 0', '3, 0'), ('ENOMEM', 'EPERM')]:
            with self.assertRaises(ValueError):
                self.denial('memory', call.replace(before, after))

    def test_absence(self):
        call = 'openat(AT_FDCWD, "/eval-oracle", O_RDONLY|O_CLOEXEC) = -1 ENOENT'
        self.assertEqual(self.denial('oracle-read', call), 'ABSENT')
        for code in ('EPERM', 'EACCES'):
            with self.assertRaises(ValueError):
                self.denial('oracle-read', call.replace('ENOENT', code))

    def test_independent_layers(self):
        data = dict(interfaces=[[1, 'lo']], loopback='127.0.0.1', route=errno.ENETUNREACH,
                    fork=errno.EAGAIN, pid_hits=1, cpu_ms=2005, throttled=10)
        data.update({'/m1-test': errno.EROFS, '/workspace/m1-test': errno.EROFS})
        diagnostics.check_layers(data.copy())
        for key in data:
            with self.subTest(key), self.assertRaises(ValueError):
                diagnostics.check_layers({**data, key: errno.EPERM if key not in ('pid_hits', 'throttled') else 0})

    def test_kill_controls(self):
        (self.base / 'stderr').write_bytes(b'')
        for kind in ('oom', 'wall', 'tracer'):
            detached = kind == 'tracer'
            record = dict(pid=50, tracer=124 if detached else 0, elapsed=10.1, rc=137,
                          state=dict(OOMKilled=kind == 'oom'))
            (self.base / 'stdout').write_bytes(b'allocating\n' if kind == 'oom' else b'sleeping\n')
            (self.base / 'diagnostics').write_bytes(ATTACH + (b'strace: Process 50 detached\n' if detached else b''))
            (self.base / 'trace').write_bytes(b'50 read(0, "probe", 5) = 5\n' +
                                            (b'' if detached else b'50 +++ killed by SIGKILL +++\n'))
            diagnostics.check_diagnostic(self.base, kind, record)
            if kind == 'oom':
                record['state']['OOMKilled'] = False
            else:
                record['elapsed'] = .1
            with self.assertRaises(ValueError):
                diagnostics.check_diagnostic(self.base, kind, record)


if __name__ == '__main__':
    unittest.main(verbosity=2)
