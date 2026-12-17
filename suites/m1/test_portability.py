"""M1.2 offline controls. No privileged commands, mounts or Docker."""
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

import m1
from test_identity import descriptor
import deadline_m1 as deadline
import host_m1 as host
import loop_m1 as loop
import trace_m1 as trace


class DeadlineTests(unittest.TestCase):
    def test_exact_selection(self):
        self.assertEqual(deadline.family('timeout (GNU coreutils) 9.7'), 'gnu')
        self.assertEqual(deadline.family('timeout (uutils coreutils) 0.10.0'), 'isolated')
        for version in ('timeout', 'timeout (GNU coreutils)', 'timeout (uutils coreutils) 0.10.1',
                        'timeout (uutils coreutils) 0.10.0-local'):
            with self.assertRaises(ValueError):
                deadline.family(version)

    def test_privilege_boundary(self):
        for agent, limit in ((False, 10), (True, 120)):
            cmd = trace.trace_command(55, agent, limit, 'isolated')
            self.assertEqual(cmd[:-1], ['/usr/bin/sudo', '-n', '/usr/bin/python3', '-I', '-S', '-B', '-c'])
            self.assertIn(f'limit = {limit}\n', cmd[-1])
            self.assertIn("'/usr/bin/strace'", cmd[-1])
            self.assertIn("'-p', '55'", cmd[-1])
        for pid, limit in ((0, 10), ('bad', 10), (55, 121)):
            with self.assertRaises(ValueError):
                trace.trace_command(pid, False, limit, 'isolated')

    def test_gnu_process_group(self):
        # Linux CI provides GNU. Dell may provide only uutils, in which
        # case exercise the selected independent deadline instead.
        host.behavior(host.timeout_kind())

    def test_isolated_process_group(self):
        host.behavior('isolated')

    def test_interrupted_deadline(self):
        child = [sys.executable, '-IB', '-c',
                 'import signal; signal.alarm(6); print("ready", flush=True); signal.pause()']
        with subprocess.Popen(deadline.deadline('isolated', 10, child), stdout=subprocess.PIPE,
                              start_new_session=True) as proc:
            self.assertEqual(proc.stdout.readline(), b'ready\n')
            proc.send_signal(signal.SIGTERM)
            self.assertEqual(proc.wait(timeout=4), 124)
            self.assertEqual(proc.stdout.read(), b'')

    def test_broken_behavior_blocks(self):
        with patch.object(subprocess, 'run', return_value=Mock(returncode=1, stderr=b'')):
            with self.assertRaises(ValueError):
                host.behavior('gnu')


MOUNTS = """1 0 253:0 / / rw,relatime - ext4 /dev/dm-0 rw
2 1 7:4 / /mnt/m1-evidence rw,nodev,nosuid,noexec - ext4 /dev/loop4 rw
"""
EXTENTS = """File size
  0: 0.. 100: 500.. 600: 101:
  1: 101.. 4194303: 801.. 4195003: 4194203: 601: last,eof
"""


class LoopTests(unittest.TestCase):
    def test_mount_isolation(self):
        self.assertEqual(loop.check_mounts(MOUNTS, '7:4', '253:0'), Path('/dev/loop4'))
        for data in (MOUNTS.replace('7:4', '253:0'), MOUNTS.replace('loop4', 'sda'),
                     MOUNTS.replace('rw,nodev', 'ro,nodev'), MOUNTS.replace('noexec', 'exec'),
                     MOUNTS.replace('/ /mnt', '/sub /mnt'), MOUNTS + MOUNTS.splitlines()[1],
                     MOUNTS + '3 2 9:0 / /mnt/m1-evidence/other rw - ext4 other rw',
                     MOUNTS.replace('loop4 rw', 'loop4 rw,discard')):
            with self.subTest(data=data), self.assertRaises(ValueError):
                loop.check_mounts(data, '7:4', '253:0')

    def test_extent_continuity(self):
        loop.check_extents(EXTENTS)
        for data in ('', EXTENTS.replace('101..', '102..'), EXTENTS.replace('101:', '102:'),
                     EXTENTS.replace('last,eof', 'last,unwritten,shared,eof'),
                     EXTENTS.replace('last,eof', 'last,shared,eof')):
            with self.assertRaises(ValueError):
                loop.check_extents(data)

    def test_dell_unwritten_extents(self):
        rows = ['Filesystem type is: ef53',
                f'File size of {loop.BACKING} is 17179869184 (4194304 blocks of 4096 bytes)',
                ' ext: logical_offset: physical_offset: length: expected: flags:',
                '  0: 0..1059: 2035712..2036771: 1060:',
                '  1: 1060..9250: 2036772..2044962: 8191: unwritten',
                '  2: 9251..61439: 2044963..2097151: 52189:']
        # Synthetic middle rows with ten physical discontinuities.
        logical, physical = 61440, 2097152
        for index in range(3, 29):
            length = (3973120 - logical) // (29 - index)
            gap = 28672 if index < 12 else 24576 if index == 12 else 0
            expected = f' {physical}:' if gap else ''
            physical += gap
            rows.append(f'{index}: {logical}..{logical + length - 1}: '
                        f'{physical}..{physical + length - 1}: {length}:{expected}')
            logical += length
            physical += length
        rows.extend(['29: 3973120..4194287: 6324224..6545391: 221168: 6291456:',
                     '30: 4194288..4194303: 6545392..6545407: 16: last,unwritten,eof',
                     f'{loop.BACKING}: 12 extents found'])
        loop.check_extents('\n'.join(rows))

    def test_extent_flags(self):
        loop.check_extents(EXTENTS.replace('last,eof', 'last,unwritten,eof'))
        for flags in ('', 'last', 'eof', 'unwritten', 'last,,eof', 'eof,last',
                      'last,unwritten,unwritten,eof', 'last,unwritten,eof,',
                      'last,delalloc,eof', 'last,unknown_loc,eof', 'last,encoded,eof'):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                loop.check_extents(EXTENTS.replace('last,eof', flags))
        for flags in ('last', 'eof', 'last,eof', 'shared', 'delalloc', 'unknown',
                      'unknown_loc', 'unwritten,shared', 'unwritten,', 'inline'):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                loop.check_extents(EXTENTS.replace('101:', '101: ' + flags))

    def test_invalid_extent_records(self):
        for old, new in (('0.. 100', '1.. 100'), ('101..', '100..'),
                         ('  1:', '  2:'), ('  1:', '  0:'),
                         ('500.. 600', '0.. 100'), ('500.. 600', '-1.. 99'),
                         ('500.. 600', '???.. ???'), ('500.. 600', '500.. 599'),
                         ('500.. 600', f'{2**48}.. {2**48 + 100}'),
                         ('601:', '602:'), ('101:', '0:')):
            with self.subTest(new=new), self.assertRaises(ValueError):
                loop.check_extents(EXTENTS.replace(old, new))
        for end in (4194302, 4194304):
            with self.subTest(end=end), self.assertRaises(ValueError):
                loop.check_extents(f'0: 0..{end}: 1..{end + 1}: {end + 1}: last,eof')
        with self.assertRaises(ValueError):
            loop.check_extents(EXTENTS + '2: 4194304..4194304: 1..1: 1: last,eof')

    def test_nonadjacent_physical_overlap(self):
        prefix = ('0: 0..99: 5000000..5000099: 100: unwritten\n'
                  '1: 100..4194203: 1..4194104: 4194104: 5000100:\n')
        for start in (5000100, 5000099, 5000000):
            data = prefix + f'2: 4194204..4194303: {start}..{start + 99}: 100: 4194105: last,eof'
            if start == 5000100:
                loop.check_extents(data)
            else:
                with self.subTest(start=start), self.assertRaises(ValueError):
                    loop.check_extents(data)

    def test_thin_or_unidentified_root(self):
        with (patch.object(Path, 'resolve', return_value=Path('/sys/devices/virtual/block/dm-0')),
              patch.object(loop, 'query') as query, patch.object(loop, 'physical') as physical,
              patch.object(Path, 'read_text') as read):
            read.side_effect = ['LVM-abc', '128']
            query.return_value = '0 128 linear 8:3 2048'
            loop.check_stack('253:0')
            physical.assert_called_with('8:3')
            for table in ('', '0 128 thin 8:3 2', '0 64 linear 8:3 2048', '1 127 linear 8:3 2048'):
                read.side_effect = ['LVM-abc', '128']
                query.return_value = table
                with self.assertRaises(ValueError):
                    loop.check_stack('253:0')

    def setUp(self):
        self.backing = Mock(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_size=loop.SIZE,
                            st_blocks=loop.SIZE // 512, st_ino=90, st_dev=os.makedev(253, 0))
        self.usage = Mock(f_blocks=16 << 18, f_bavail=14 << 18, f_frsize=4096, f_favail=10)
        self.mapping = f'/dev/loop4 {loop.BACKING} 90 253:0 7:4 0 0 0'

    def verify(self):
        def metadata(path):
            if path == loop.BACKING:
                return self.backing
            return Mock(st_mode=stat.S_IFDIR | 0o755, st_uid=0)

        def device(path):
            return Mock(st_dev=os.makedev(253, 0) if path == Path('/') else os.makedev(7, 4),
                        st_mode=stat.S_IFBLK, st_rdev=os.makedev(7, 4))

        with (patch.object(Path, 'stat', device), patch.object(Path, 'lstat', metadata),
              patch.object(Path, 'read_text', side_effect=[MOUNTS, str(loop.SIZE // 512)]),
              patch.object(loop, 'query', side_effect=[self.mapping, EXTENTS]),
              patch.object(os, 'statvfs', return_value=self.usage),
              patch.object(loop, 'check_stack')):
            return loop.check_loop(loop.MOUNT / 'private', host.RESERVE)

    def test_allocated_loop(self):
        self.assertEqual(self.verify(), loop.SIZE)

    def test_wrong_device_or_replaced_backing(self):
        original = self.mapping
        for wrong in ('90 253:0 7:5 0 0 0', '91 253:0 7:4 0 0 0', '90 253:0 7:4 1 0 0',
                      '90 253:0 7:4 0 0 1', '90 253:0 7:4 0 1 0'):
            self.mapping = original.replace('90 253:0 7:4 0 0 0', wrong)
            with self.assertRaises(ValueError):
                self.verify()

    def test_file_policy(self):
        for key, value in (('st_blocks', 0), ('st_size', 1024), ('st_mode', stat.S_IFLNK),
                           ('st_uid', 1000), ('st_nlink', 2)):
            with patch.object(self.backing, key, value), self.assertRaises(ValueError):
                self.verify()

    def test_capacity_and_available(self):
        for key in ('f_blocks', 'f_bavail', 'f_favail'):
            with patch.object(self.usage, key, 0), self.assertRaises(ValueError):
                self.verify()


# Exact SecurityOptions array supplied by the Dell maintainer.
DELL_SECURITY = ['name=apparmor,profile=default', 'name=seccomp,profile=builtin', 'name=cgroupns']


class DockerSecurityTests(unittest.TestCase):
    def test_recorded_dell_preflight(self):
        # The remaining daemon values and external observations are fixtures.
        info = dict(SecurityOptions=DELL_SECURITY, CgroupVersion='2', LoggingDriver='local',
                    ServerVersion='test', Plugins={'Log': ['json-file']}, DockerRootDir='/var/lib/docker',
                    NCPU=8, MemoryLimit=True, SwapLimit=True, PidsLimit=True, CpuCfsQuota=True)
        image = dict(Id=host.IMAGE, Architecture='amd64', Os='linux', Config={'Volumes': None})
        answers = ['unix:///var/run/docker.sock', json.dumps(info), json.dumps([image]), json.dumps([dict(
                       Id=host.WORKER_IMAGE, Architecture='amd64', Os='linux',
                       Config=dict(User='10001:10001', Env=['PATH=/usr/bin'], Entrypoint=['/usr/bin/python3.13']),
                       Descriptor=descriptor(), RootFS=dict(Layers=['sha256:788baac70855b2b9ba07fa300323a33642e8fe80f0ef71e6b4e831e13781301f']))]), '', '']
        with (tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as out,
              patch.dict(os.environ, {}, clear=True), patch.object(host.shutil, 'which', return_value=True),
              patch.object(host, 'no_tracers'), patch.object(host, 'proc_access'),
              patch.object(host, 'behavior') as behavior, patch.object(host, 'tracer_authority'),
              patch.object(Path, 'samefile', return_value=True), patch.object(Path, 'is_socket', return_value=True),
              patch.object(Path, 'read_text', side_effect=['cpu memory pids', '1', 'MemAvailable: 28311552 kB']),
              patch.object(host, 'docker', side_effect=answers), patch.object(host, 'probe'),
              patch.object(host, 'require_idle_docker'),
              patch.object(host, 'storage_bound', return_value=host.RESERVE),
              patch.object(host.shutil, 'disk_usage', return_value=Mock(free=80 << 30)),
              patch.object(host, 'output', side_effect=['revision', '', 'strace -- version 6.19',
                                                        'timeout (uutils coreutils) 0.10.0', '20971520 4096'])):
            self.assertEqual(host.preflight(Path(tmp).resolve()), (host.RESERVE, 'isolated'))
        behavior.assert_called_once_with('isolated')
        for label in ('docker-idle', 'cleanup-supervisor', 'name=apparmor', 'name=seccomp,profile=builtin', 'name=cgroupns'):
            self.assertIn('PASS ' + label, out.getvalue().splitlines())

    def test_missing_or_malformed_apparmor(self):
        for options in (None, {}, 'name=apparmor', [], DELL_SECURITY[1:], [None], [*DELL_SECURITY, 0],
                        ['name=apparmor-extra'], ['name=apparmor,'], ['name=apparmor,profile='],
                        ['name=apparmor,profile=default,profile=default'], ['name=apparmor,profile=custom']):
            with self.subTest(options=options), self.assertRaises(trace.Blocked):
                host.security_option(options, 'name=apparmor')

    def test_disabled_or_conflicting_apparmor(self):
        for value in ('name=apparmor,profile=unconfined', 'name=apparmor,profile=disabled',
                      'name=apparmor,enabled=false', 'name=apparmor,profile=default,disabled=true'):
            for options in ([value, *DELL_SECURITY[1:]], [*DELL_SECURITY, value]):
                with self.subTest(options=options), self.assertRaises(trace.Blocked):
                    host.security_option(options, 'name=apparmor')
        with self.assertRaises(trace.Blocked):
            host.security_option([*DELL_SECURITY, 'name=apparmor'], 'name=apparmor')

    def test_other_security_requirements_remain_exact(self):
        for required, invalid in ((DELL_SECURITY[1], 'name=seccomp'),
                                  (DELL_SECURITY[1], 'name=seccomp,profile=unconfined'),
                                  (DELL_SECURITY[2], 'name=cgroupns,enabled=false')):
            options = [opt for opt in DELL_SECURITY if opt != required]
            with self.subTest(invalid=invalid), self.assertRaises(trace.Blocked):
                host.security_option([*options, invalid], required)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.out = self.enterContext(redirect_stdout(io.StringIO()))

    def test_aggregate_and_skip_dependencies(self):
        with (patch.object(host.shutil, 'which', return_value=None),
              patch.object(host, 'docker') as docker, patch.object(host, 'memory', side_effect=OSError),
              patch.object(host, 'proc_access', side_effect=ValueError('hidden proc')),
              patch.object(sys, 'argv', ['m1.py', 'preflight', str(self.base)]),
              self.assertRaisesRegex(SystemExit, 'PREFLIGHT BLOCKED')):
            m1.main()
        docker.assert_not_called()
        for row in ('BLOCKED sudo', 'BLOCKED proc', 'BLOCKED memory', 'PASS evidence-directory',
                    'NOT_CHECKED_DEPENDENCY pinned-image socket', 'REQUIRES_TARGET_CONTROL worker-filter'):
            self.assertIn(row, self.out.getvalue())
        self.assertEqual(list(self.base.iterdir()), [])

    def test_independent_failures(self):
        with (patch.object(host.shutil, 'which', return_value='/usr/bin/timeout'),
              patch.object(host, 'output', side_effect=OSError), patch.object(host, 'no_tracers'),
              patch.object(host, 'local_endpoint'), patch.object(host, 'probe', return_value=b'old'),
              patch.object(host, 'require_idle_docker', side_effect=OSError),
              patch.object(host, 'docker', side_effect=[OSError(), '[]', '[]', 'old', 'old']),
              patch.object(host, 'storage_bound', side_effect=ValueError('unbounded')),
              self.assertRaises(ValueError)):
            host.preflight(self.base)
        for row in ('BLOCKED docker-idle', 'BLOCKED daemon', 'BLOCKED pinned-image', 'BLOCKED residual-containers',
                    'BLOCKED residual-networks', 'BLOCKED evidence-bound', 'NOT_CHECKED_DEPENDENCY logging'):
            self.assertIn(row, self.out.getvalue())

    def test_no_secret_diagnostic(self):
        report = host.Report()
        report.check('daemon', Mock(side_effect=subprocess.CalledProcessError(1, ['secret'])))
        self.assertNotIn('secret', self.out.getvalue())
        self.assertTrue(report.blocked)

    def test_first_bundle(self):
        with patch.object(m1, 'combined') as combined, self.assertRaisesRegex(ValueError, 'required first'):
            m1.run(self.base, 'read_allowed')
        combined.assert_not_called()

    def test_loop_report_keeps_independent_blockers(self):
        report = host.Report()
        report.passed.update({'sudo': True, 'bundle-count': True, 'evidence-directory': True})
        with (patch.object(host.shutil, 'which', return_value=True),
              patch.object(loop, 'mount_device', side_effect=ValueError),
              patch.object(loop, 'backing_file', side_effect=OSError),
              patch.object(loop, 'backing_stack', side_effect=ValueError),
              patch.object(loop, 'query') as query):
            host.loop_checks(report, loop.MOUNT / 'private', host.RESERVE)
        query.assert_not_called()
        for row in ('BLOCKED loop-mount', 'BLOCKED loop-file', 'BLOCKED loop-backing-stack',
                    'NOT_CHECKED_DEPENDENCY loop-association', 'NOT_CHECKED_DEPENDENCY evidence-bound'):
            self.assertIn(row, self.out.getvalue())

    def test_selected_deadline_reaches_workers(self):
        with (patch.object(m1, 'prerequisites', return_value=[]),
              patch.object(m1, 'preflight', return_value=(loop.SIZE, 'isolated')),
              patch.object(m1, 'verify_final', side_effect=ValueError('stop')) as verify,
              self.assertRaisesRegex(ValueError, 'stop')):
            m1.run(self.base, 'controls')
        self.assertEqual(verify.call_args.args[-1], 'isolated')
        folder, = self.base.iterdir()
        self.assertEqual((folder / 'deadline').read_text(), 'isolated')
        self.assertEqual((folder / 'storage-bound-bytes').read_text(), str(loop.SIZE))
        self.assertFalse((folder / 'manifest').exists())

    def test_retained_workspace(self):
        (self.base / 'm1-worker-old').mkdir()
        with self.assertRaises(ValueError):
            host.residual_workspaces(self.base)

    def test_archive_rechecks_bound(self):
        run = self.base / 'run'
        run.mkdir(mode=0o700)
        (run / 'partial').write_bytes(b'evidence')
        target = self.base / 'run.tar.gz'
        with patch.object(m1, 'check_storage', side_effect=ValueError), self.assertRaises(ValueError):
            m1.archive(run)
        self.assertFalse(target.exists())
        with patch.object(m1, 'check_storage') as check:
            m1.archive(run)
            self.assertEqual(check.call_args.args[0], self.base)
            with self.assertRaises(FileExistsError):
                m1.archive(run)
        with tarfile.open(target) as tar:
            self.assertEqual(tar.extractfile('./partial').read(), b'evidence')
        self.assertEqual((self.base / 'run.tar.gz.sha256').read_text().split()[0],
                         hashlib.sha256(target.read_bytes()).hexdigest())

    def test_archive_rejects_escape(self):
        run = self.base / 'run'
        run.mkdir(mode=0o700)
        (run / 'outside').symlink_to('/tmp')
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            m1.archive(run)


if __name__ == '__main__':
    unittest.main(verbosity=2)
