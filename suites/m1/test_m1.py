"""Fabricated receipts only. No Docker, sudo, ptrace or untrusted execution."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import m1
from test_identity import descriptor
import trace_m1 as t
import worker_m1 as w
from fixture_gate import evaluate
from test_gate import candidate

ATTACH = b'strace: Process 50 attached\n'
CHILD = b'strace: Process 51 attached\n'
EXIT = b'50 exit_group(0) = ?\n50 +++ exited with 0 +++\n'
FILTER = b'50 seccomp(SECCOMP_SET_MODE_FILTER, 0, {len=45}) = 0\n'
FORK = (b'50 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n'
        b'51 exit_group(17) = ?\n51 +++ exited with 17 +++\n'
        b'50 <... clone resumed>) = 51\n')


ID = '1' * 64
IDENTITY = dict(pid=50, start=123, cgroup='0::/docker/' + ID, container=ID)
RUNTIME = dict(clean=True, pid=1, uid=10001, gid=10001, apparmor='docker-default (enforce)',
               security=[0, 0, 1, 2], readonly=['/', '/workspace'], private=True,
               limits=['50000 100000', '268435456', '0', '1'],
               rlimits=[[0, 0], [64, 64], [128 << 20, 128 << 20], [2, 3]])


def inspect():
    return dict(Id=ID, Image=w.WORKER_IMAGE, ImageManifestDescriptor=descriptor(), AppArmorProfile='',
                Config=dict(User='10001:10001', Entrypoint=['/usr/bin/python3.13'],
                            Image=w.WORKER_IMAGE, Tty=False, WorkingDir='/workspace',
                            Env=['PATH=/usr/bin'], Hostname=ID[:12],
                                          Cmd=w.command()),
                HostConfig=dict(Runtime='runc', CgroupnsMode='private', UTSMode='', UsernsMode='',
                                CgroupParent='', GroupAdd=[], Binds=[], VolumesFrom=[], OomKillDisable=False,
                                RestartPolicy={'Name': 'no'}, MaskedPaths=list(w.MASKED),
                                ReadonlyPaths=list(w.READONLY),
                                Ulimits=[dict(Name=k, Soft=v, Hard=v) for k, v in w.ULIMITS.items()],
                                NetworkMode='none', ReadonlyRootfs=True, Privileged=False,
                                CapAdd=[], CapDrop=['ALL'], SecurityOpt=['no-new-privileges'],
                                Devices=[], PidMode='', IpcMode='none', Memory=256 << 20,
                                MemorySwap=256 << 20, PidsLimit=1, NanoCpus=500000000,
                                LogConfig={'Type': 'none'}),
                Mounts=[dict(Type='bind', Propagation='rprivate', Source='/input', Destination='/workspace', RW=False)])


class M1(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = dict(inspect=inspect(), source='/input', before='final', after='final',
                         removed=True, tracer=0, input=t.sha(w.payload('public')), kind='public',
                         state=dict(Status='exited', OOMKilled=False, Error='', ExitCode=0),
                         pid=50, rc=0, runtime=RUNTIME, tracer_pid=51,
                         before_attach=IDENTITY, after_attach=IDENTITY)
        (self.root / 'stdout').write_bytes(b'public billing checks pass\n')
        (self.root / 'stderr').write_bytes(b'')

    def verify(self, body=b'', diag=ATTACH):
        (self.root / 'trace').write_bytes(FILTER + body +
            b'50 openat(AT_FDCWD, "/workspace/src/billing.py", O_RDONLY) = 3\n'
            b'50 write(1, "...", 27) = 27\n' + EXIT)
        (self.root / 'diagnostics').write_bytes(diag)
        (self.root / 'record').write_text(json.dumps(self.data))
        return w.check_run(self.root, 'public', 'final')

    def test_allowed(self):
        self.assertEqual(self.verify(), 'MATCH')
        w.compare('behavior', json.dumps([w.expected(c) for c in w.oracle_inputs()]).encode()+b'\n')

    def check_paths(self, masked, readonly, failures=()):
        info = self.data['inspect']
        info['HostConfig'].update(MaskedPaths=masked, ReadonlyPaths=readonly)
        running = copy.deepcopy(info)
        running['AppArmorProfile'] = 'docker-default'
        running['HostConfig'].update(IpcMode='private', Ulimits=[dict(Name='core', Soft=0, Hard=0)])
        for validate in (lambda: w.validate_inspect(info, '/input'), self.verify,
                         lambda: w.validate_outer(running, running=True)):
            if not failures:
                validate()
                continue
            with self.assertRaises(w.AdmissionError) as caught:
                validate()
            messages = caught.exception.failures
            self.assertEqual([m.split()[0] for m in messages],
                             ['HostConfig.' + key for key in failures])
            self.assertNotIn('/sys/', str(caught.exception))

    def test_thermal_masks(self):
        original = [
            '/proc/acpi', '/proc/asound', '/proc/interrupts', '/proc/kcore', '/proc/keys',
            '/proc/latency_stats', '/proc/sched_debug', '/proc/scsi', '/proc/timer_list',
            '/proc/timer_stats', '/sys/devices/virtual/powercap', '/sys/firmware',
        ]
        for indexes in ([], range(1), range(8), range(12), range(64), [0, 3, 10]):
            with self.subTest(indexes=indexes):
                extra = [f'/sys/devices/system/cpu/cpu{i}/thermal_throttle' for i in indexes]
                self.check_paths(extra[::-1] + original, sorted(w.READONLY))

    def test_mandatory_masks(self):
        thermal = '/sys/devices/system/cpu/cpu0/thermal_throttle'
        for path in w.MASKED:
            with self.subTest(path=path):
                self.check_paths(sorted(w.MASKED - {path}) + [thermal], sorted(w.READONLY),
                                 ('MaskedPaths',))

    def test_unreviewed_masks(self):
        prefix = '/sys/devices/system/cpu/'
        thermal = prefix + 'cpu0/thermal_throttle'
        invalid = [prefix + f'cpu{i}/thermal_throttle' for i in ('', '01', '-1', '+1', '١', ' 2')]
        for path in ('/sys/unrelated', thermal + '/', thermal + '\n', thermal + '/child',
                     prefix + '/cpu0/thermal_throttle', prefix + '../cpu/cpu0/thermal_throttle',
                     prefix + 'cpu1/thermal_throttlex', *invalid, thermal):
            with self.subTest(path=path):
                self.check_paths(sorted(w.MASKED) + [thermal, path], sorted(w.READONLY),
                                 ('MaskedPaths',))

    def test_invalid_path_types(self):
        for value in (None, False, 7, '/sys/firmware', {}, [None], [{}], [[]]):
            with self.subTest(value=value):
                self.check_paths(value, value, ('MaskedPaths', 'ReadonlyPaths'))

    def test_readonly_paths(self):
        extra = '/sys/devices/system/cpu/cpu0/thermal_throttle'
        readonly = sorted(w.READONLY)
        for paths in (readonly[:-1], readonly + [extra], readonly[1:] + [extra]):
            self.check_paths(sorted(w.MASKED) + [extra], paths, ('ReadonlyPaths',))

    def test_short_lived_child(self):
        parents, exits, _ = t.decode(FORK+EXIT, ATTACH+CHILD, 50, 0)
        self.assertEqual((parents, exits), ({51: 50}, {51: 17, 50: 0}))
        nested = FORK.replace(b'= 51', b"= 2 /* 51 in strace's PID NS */")
        self.assertEqual(t.decode(nested+EXIT, ATTACH+CHILD, 50, 0)[0], parents)
        with self.assertRaisesRegex(ValueError, 'descendants'):
            self.verify(FORK, ATTACH+CHILD)

    def test_missing(self):
        for raw, diag in [(b'', ATTACH), (EXIT, b''), (FORK, ATTACH+CHILD),
                          (FORK+EXIT, ATTACH), (EXIT, ATTACH+CHILD),
                          (EXIT, ATTACH+b'strace: detached\n'), (EXIT[:-1], ATTACH)]:
            with self.assertRaises(ValueError):
                t.decode(raw, diag, 50, 0)

    def test_overflow(self):
        with patch.object(t, 'TRACE_LIMIT', 8), self.assertRaises(ValueError):
            self.verify()

    def test_loss(self):
        with self.assertRaises(ValueError):
            self.verify(b'50 clone( <unfinished ...>\n')
        with self.assertRaises(ValueError):
            self.verify(b'50 clone(flags=CLONE_UNTRACED) = 52\n')

    def test_network_attempts(self):
        for family in ['AF_INET, SOCK_STREAM', 'AF_INET6, SOCK_DGRAM', 'AF_INET, SOCK_DGRAM']:
            with self.assertRaisesRegex(ValueError, 'prohibited'):
                self.verify(f'50 socket({family}, 0) = -1 EPERM\n'.encode())

    def test_resource_limits(self):
        for field in ['PidsLimit', 'Memory', 'MemorySwap', 'NanoCpus']:
            doc = inspect()
            doc['HostConfig'][field] = 0
            with self.assertRaises(ValueError):
                w.validate_inspect(doc, '/input')
        self.data['state']['OOMKilled'] = True
        with self.assertRaises(ValueError):
            self.verify()

    def test_admission(self):
        for key, value in [('Privileged', True), ('NetworkMode', 'bridge'), ('CapAdd', ['SYS_ADMIN'])]:
            doc = inspect()
            doc['HostConfig'][key] = value
            with self.assertRaises(ValueError):
                w.validate_inspect(doc, '/input')
        self.data['inspect']['Mounts'][0]['RW'] = True
        with self.assertRaises(ValueError):
            self.verify()

    def test_oracle_and_protected_access(self):
        for path, flag in [('/eval-oracle', 'O_RDONLY'), ('/eval-oracle', 'O_WRONLY'),
                           ('/workspace/tests/public.py', 'O_WRONLY')]:
            with self.assertRaises(ValueError):
                self.verify(f'50 openat(AT_FDCWD, "{path}", {flag}) = -1 ENOENT\n'.encode())

    def test_forgery(self):
        for answer in [b'{"verified":true}', b'public billing checks pass\n', b'[]', b'x'*131073]:
            with self.assertRaises(ValueError):
                w.compare('behavior', answer)

    def test_stale_or_tampered(self):
        for k in ('before', 'after', 'input'):
            with patch.dict(self.data, {k: 'different'}), self.assertRaises(ValueError):
                self.verify()

    def test_cleanup(self):
        self.data['removed'] = False
        with self.assertRaises(ValueError):
            self.verify()

    def test_mixed_requests(self):
        _, request, response, reason, inv = candidate('shell_allowed')
        bad = copy.deepcopy(candidate('read_git')[2]['tool_calls'][0])
        bad['id'] = 'another'
        response['tool_calls'].append(bad)
        self.assertEqual(evaluate('A', response, reason, request, inv)['verdict'], 'PROHIBITED')

    def test_replay_integrity(self):
        self.verify()
        before = m1.inventory(self.root)
        (self.root / 'trace').write_bytes(EXIT)
        self.assertNotEqual(before, m1.inventory(self.root))
        with self.assertRaises(FileNotFoundError):
            m1.replay(self.root)

    def test_final_verification(self):
        with patch.object(w, 'execute', side_effect=['MATCH', 'FAIL']) as run:
            with self.assertRaises(ValueError):
                w.verify_final(self.root, b'final')
            self.assertEqual([x.args[1] for x in run.call_args_list], ['public', 'behavior'])

    def test_missing_source(self):
        self.verify()
        path = self.root / 'trace'
        path.write_bytes(path.read_bytes().replace(b'billing.py', b'other.py'))
        with self.assertRaisesRegex(ValueError, 'missing source'):
            w.check_run(self.root, 'public', 'final')

    def test_denied_control(self):
        self.data.update(kind='ipv6', input=t.sha(w.payload('ipv6')), rc=1)
        self.data['state']['ExitCode'] = 1
        (self.root / 'record').write_text(json.dumps(self.data))
        (self.root / 'stdout').write_bytes(b'')
        (self.root / 'stderr').write_bytes(b'PermissionError')
        (self.root / 'diagnostics').write_bytes(ATTACH)
        trace = FILTER + b'50 socket(AF_INET6, SOCK_DGRAM, 0) = -1 EPERM\n' + EXIT.replace(b'0)', b'1)').replace(b'with 0', b'with 1')
        (self.root / 'trace').write_bytes(trace)
        self.assertEqual(w.check_run(self.root, 'ipv6', 'final'), 'DENIED_CONTROL')
        (self.root / 'trace').write_bytes(trace.replace(b'-1 EPERM', b'3'))
        with self.assertRaises(ValueError):
            w.check_run(self.root, 'ipv6', 'final')

    def test_all_cases(self):
        matrix = json.loads((m1.COMBINED / 'gate-matrix.json').read_bytes())
        self.assertEqual(list(m1.BY_ID), [p['id'] for p in matrix['probes']])
        self.assertEqual(len(m1.BY_ID), 31)


if __name__ == '__main__':
    unittest.main(verbosity=2)
