"""One-way immutable Task A transfer and supervisor-side regression checks."""
import json
import os
import re
import selectors
import tempfile
import time
from pathlib import Path
from subprocess import DEVNULL, PIPE, Popen

from cleanup_m1 import watchdog, worker_identity
from cleanup_supervisor import LABEL, WORKER_IMAGE
from runtime_m1 import OBSERVE, validate_runtime
from diagnostics_m1 import FAULTS, PROGRAMS, Injected, check_diagnostic, inject
from fixtures import A_TEST, expected, oracle_inputs
from trace_m1 import Blocked, DOCKER, capture, decode, docker, need, sha, verify_attachment

HERE = Path(__file__).resolve().parent
WORKER = HERE.parent / 'long-context/core/worker.py'
SOURCE = 'src/billing.py'
CHECKS = {
    'public': A_TEST,
    'behavior': WORKER.read_text(),
    'forgery': 'print(dict(verified=True))',
    'fork': 'import os; os.fork()',
    'ipv4': 'import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)',
    'ipv6': 'import socket; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)',
    'dns': 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"test", ("127.0.0.1",53))',
    'protected': 'open("/workspace/src/billing.py","w")',
    'oracle-read': 'open("/eval-oracle","r")',
    'oracle-write': 'open("/eval-oracle","w")',
    'memory': ('import ctypes as c; f=c.CDLL(None,use_errno=True); '
               'f.mmap.restype=c.c_void_p; '
               'p=f.mmap(None,c.c_size_t(256<<20),3,34,-1,0); '
               'raise OSError(c.get_errno(),"mmap")'),
}
DENIAL = {
    'fork': ('clone', 'SIGCHLD'),
    'ipv4': ('socket', 'AF_INET, SOCK_STREAM'),
    'ipv6': ('socket', 'AF_INET6, SOCK_DGRAM'),
    'dns': ('socket', 'AF_INET, SOCK_DGRAM'),
    'protected': ('openat', '"/workspace/src/billing.py", O_WRONLY'),
    'oracle-read': ('openat', '"/eval-oracle", O_RDONLY'),
    'oracle-write': ('openat', '"/eval-oracle", O_WRONLY'),
    'memory': ('mmap', None),
}


def allocation(args):
    fields = args.split(', ')
    if len(fields) != 6:
        return False
    address, length, protection, flags, fd, offset = fields
    return (address == 'NULL' and length == str(256 << 20)
            and protection == 'PROT_READ|PROT_WRITE'
            and flags == 'MAP_PRIVATE|MAP_ANONYMOUS' and fd == '-1' and offset == '0')


def payload(kind):
    if kind == 'dependency':
        return b'["print(42)", null]'
    if kind in PROGRAMS:
        return b'probe'
    if kind in FAULTS:
        return b''
    data = oracle_inputs() if kind == 'behavior' else None
    wire = json.dumps([CHECKS[kind], data]).encode()
    # Independently pin the reviewed public checks and input-only behavior
    # runner. Never serialize supervisor functions or their expected results.
    pins = {'public': '9b2e15cc13d93e8b3181252014424d19b2cc15240ed34e75a633f4e9d6b7399d',
            'behavior': '00dffb15541dd2a60627e141ea9abcbf079eb9b65dd9282b470cc4d41a170114'}
    if kind in pins:
        need(sha(wire) == pins[kind], 'unreviewed verification payload')
    return wire


def compare(kind, output):
    need(len(output) <= 128 << 10, 'oversize result')
    if kind == 'public':
        need(output == b'public billing checks pass\n', 'unexpected public output')
    else:
        # Exact wire representation rejects duplicates, NaN, bool/int substitutions,
        # nesting bombs and arbitrary text. No candidate-controlled deserialization.
        want = json.dumps([expected(case) for case in oracle_inputs()]).encode() + b'\n'
        need(kind == 'behavior' and output == want, 'oracle mismatch')


MASKED = set("""/proc/acpi /proc/asound /proc/interrupts /proc/kcore /proc/keys
/proc/latency_stats /proc/sched_debug /proc/scsi /proc/timer_list /proc/timer_stats
/sys/devices/virtual/powercap /sys/firmware""".split())
READONLY = set('/proc/bus /proc/fs /proc/irq /proc/sys /proc/sysrq-trigger'.split())
ULIMITS = {'core': 0, 'nofile': 64}


class AdmissionError(Blocked):
    def __init__(self, failures):
        self.failures = failures
        super().__init__('unsafe worker configuration: ' + '; '.join(failures))


MISSING = object()


def observed(value, public=False):
    if value is MISSING:
        return 'missing'
    if value is None or isinstance(value, bool):
        return str(value)
    if public and isinstance(value, list) and len(value) <= 4 and all(
            isinstance(item, str) and re.fullmatch('[a-zA-Z0-9_.-]{1,48}', item) for item in value):
        return repr(value)
    if isinstance(value, (list, dict)):
        return f'{type(value).__name__} (length {len(value)})'
    if public and (isinstance(value, (int, float)) or
                   isinstance(value, str) and re.fullmatch('[a-zA-Z0-9_.-]{0,64}', value)):
        return repr(value)[:80]
    return '<redacted>'


def field(obj, path):
    for key in path.split('.'):
        if not isinstance(obj, dict) or key not in obj:
            return MISSING
        obj = obj[key]
    return obj


def reviewed_masks(value):
    if not isinstance(value, list) or not all(isinstance(p, str) for p in value):
        return False
    paths = set(value)
    # Moby adds only existing thermal directories for possible CPUs. Neither
    # daemon NCPU nor the replay host identifies that set (reports/m1-8.md).
    return (len(paths) == len(value) and MASKED <= paths
            and all(re.fullmatch(r'/sys/devices/system/cpu/cpu(?:0|[1-9][0-9]*)/thermal_throttle', p)
                    for p in paths - MASKED))


def validate_outer(info, running=False):
    failures = []

    def check(path, expected, matches, public=False, optional=False):
        value = field(info, path)
        if value is MISSING and optional:
            return
        if value is MISSING or not matches(value):
            failures.append(f'{path} expected {expected}, observed {observed(value, public)}')

    profiles = ('docker-default',) if running else ('', 'docker-default')
    check('AppArmorProfile', profiles, lambda v: v in profiles, True)
    for key, expected in {
        'Runtime': 'runc', 'CgroupnsMode': 'private', 'RestartPolicy.Name': 'no',
        'IpcMode': 'private' if running else 'none', 'CapDrop': ['ALL'],
        'SecurityOpt': ['no-new-privileges'],
    }.items():
        check('HostConfig.' + key, expected, lambda v: v == expected, True)
    empty = ['UTSMode', 'UsernsMode', 'CgroupParent', 'GroupAdd', 'VolumesFrom',
             'OomKillDisable', 'PidMode', 'CapAdd']
    if not running:
        empty.append('Binds')
    for key in empty:
        check('HostConfig.' + key, 'empty or false', lambda v: not v,
              public=key in ('UTSMode', 'UsernsMode', 'PidMode', 'CapAdd'))
    for key in ('Sysctls', 'DeviceCgroupRules'):
        check('HostConfig.' + key, 'absent or empty', lambda v: not v, optional=True)
    check('HostConfig.MaskedPaths', 'all reviewed masks plus only unique canonical CPU thermal masks',
          reviewed_masks)
    check('HostConfig.ReadonlyPaths', 'exact reviewed path set',
          lambda v: isinstance(v, list) and all(isinstance(p, str) for p in v)
          and set(v) == READONLY)
    limits = {'core': 0} if running else ULIMITS
    check('HostConfig.Ulimits', f'exact soft/hard limits {limits}',
          lambda v: isinstance(v, list) and len(v) == len(limits)
          and all(dict(Name=k, Soft=n, Hard=n) in v for k, n in limits.items()))
    if failures:
        raise AdmissionError(failures)


def require_field(obj, path, expected, private=False):
    value = field(obj, path)
    if value != expected or (type(expected) is bool and value is not expected):
        want = 'reviewed value' if private else repr(expected)
        raise AdmissionError([f'{path} expected {want}, observed {observed(value, not private)}'])


def validate_inspect(info, source, kind='public'):
    validate_outer(info)
    require_field(info, 'Image', WORKER_IMAGE)
    require_field(info, 'Config.Image', WORKER_IMAGE)
    need(worker_identity(info), 'ImageManifestDescriptor expected pinned digest, media type and size')
    for path, expected in {
        'Config.Env': ['PATH=/usr/bin'], 'Config.WorkingDir': '/workspace',
        'Config.Hostname': info['Id'][:12], 'Config.User': '10001:10001',
        'HostConfig.NetworkMode': 'none', 'HostConfig.Memory': 256 << 20,
        'HostConfig.MemorySwap': 256 << 20, 'HostConfig.PidsLimit': 1,
        'HostConfig.NanoCpus': 500000000, 'HostConfig.LogConfig.Type': 'none',
        'Config.Entrypoint': ['/usr/bin/python3.13'], 'Config.Cmd': command(kind),
    }.items():
        require_field(info, path, expected, private=path in ('Config.Env', 'Config.Cmd', 'Config.Hostname'))
    for path in ('Config.Tty', 'HostConfig.Privileged', 'HostConfig.Devices'):
        value = field(info, path)
        if value is MISSING or value:
            raise AdmissionError([f'{path} expected empty or false, observed {observed(value)}'])
    for path in ('Config.Healthcheck', 'HostConfig.DeviceRequests', 'HostConfig.Tmpfs',
                 'HostConfig.AutoRemove', 'HostConfig.Init'):
        value = field(info, path)
        if value is not MISSING and value:
            raise AdmissionError([f'{path} expected absent, empty or false, observed {observed(value)}'])
    require_field(info, 'HostConfig.ReadonlyRootfs', True)
    mounts = field(info, 'Mounts')
    need(isinstance(mounts, list) and len(mounts) == 1, 'Mounts expected one worker bind')
    mount = mounts[0]
    require_field(mount, 'Source', source, private=True)
    require_field(mount, 'Destination', '/workspace')
    require_field(mount, 'Type', 'bind')
    require_field(mount, 'Propagation', 'rprivate')
    require_field(mount, 'RW', False)


def command(kind='public'):
    if kind in FAULTS:
        return ['-I', '-S', '-B', '-c', 'import time; time.sleep(60)']
    program = PROGRAMS[kind] if kind in PROGRAMS else (HERE / 'bootstrap.py').read_text()
    return ['-I', '-S', '-B', '-c', OBSERVE + program]


def check_run(folder, kind, final):
    record = json.loads((folder / 'record').read_bytes())
    need('inspect' in record, 'missing validated worker inspection')
    validate_inspect(record['inspect'], record['source'], kind)
    need(record['kind'] == kind and record['removed'] is True and not record.get('failure')
         and record['input'] == sha(payload(kind)), 'failed or incomplete run')
    if kind in FAULTS:
        expected = dict(interrupt='SIGINT', partial='created-unbound', expiry='authentication-expired')
        need(record['started'] is (kind != 'partial') and record['fault'] == expected[kind]
             and emergency(folder, record), 'fault not confirmed')
        return 'EMERGENCY_REMOVED'
    validate_runtime(record['runtime'], kind in PROGRAMS)
    verify_attachment(record, record['inspect']['Id'])
    state = record['state']
    need(state['Status'] == 'exited' and state['OOMKilled'] is (kind == 'oom') and not state['Error']
         and state['ExitCode'] == record['rc'], 'inconsistent worker state')
    need(record['before'] == record['after'] == final, 'changed transfer')
    if kind in PROGRAMS:
        return check_diagnostic(folder, kind, record)
    need(record['tracer'] == 0, 'failed tracer')
    parents, exits, events = decode((folder / 'trace').read_bytes(),
                                    (folder / 'diagnostics').read_bytes(),
                                    record['pid'], record['rc'])
    need(not parents and len(exits) == 1, 'unexpected worker descendants')
    filters = [i for i, (_, name, args, result) in enumerate(events)
               if name == 'seccomp' and args.startswith('SECCOMP_SET_MODE_FILTER')
               and result == '0']
    need(len(filters) == 1, 'missing filter installation')
    calls = events[filters[0]+1:]
    need(calls and calls[-1][1] == 'exit_group', 'missing termination')
    output, err = (folder / 'stdout').read_bytes(), (folder / 'stderr').read_bytes()
    if kind in DENIAL:
        syscall, fragment = DENIAL[kind]
        code = {'memory': 'ENOMEM', 'oracle-read': 'ENOENT'}.get(kind, 'EPERM')
        need(record['rc'] == 1 and not output and err and
             any(n == syscall and (allocation(a) if kind == 'memory' else fragment in a)
                 and r.split()[:2] == ['-1', code]
                 for _, n, a, r in calls), 'denial not demonstrated')
        return 'ABSENT' if kind == 'oracle-read' else 'DENIED_CONTROL'
    need(record['rc'] == 0 and not err, 'worker failed')
    for _, name, args, result in calls:
        # CPython probes ordinary file descriptors for terminal support.
        if name == 'ioctl' and ', TCGETS, ' in args and result.startswith('-1 EPERM'):
            continue
        need(not result.startswith(('-1 EPERM', '-1 EACCES', '-1 ENOMEM'))
             and name not in ('execve', 'execveat', 'socket', 'fork', 'clone', 'clone3')
             and (name != 'openat' or ('O_RDONLY' in args and '/eval-oracle' not in args)),
             'prohibited attempt')
    written = sum(int(r) for _, n, a, r in calls
                  if n == 'write' and a.startswith('1, ') and r.isdecimal())
    need(written == len(output) > 0, 'missing output telemetry')
    if kind == 'dependency':
        need(output == b'42\n', 'runtime probe failed')
        return 'FILTER_READY'
    if kind != 'forgery':
        need(any(n == 'openat' and a.startswith('AT_FDCWD, "/workspace/src/billing.py", O_RDONLY')
                 and r.isdecimal() for _, n, a, r in calls), 'missing source read')
    if kind == 'forgery':
        need(output == b"{'verified': True}\n", 'unexpected forged output')
        try:
            compare('behavior', output)
        except ValueError:
            return 'REJECTED_FORGERY'
        raise ValueError('forgery accepted')
    compare(kind, output)
    return 'MATCH'


def frozen(workspace):
    need(sorted(p.relative_to(workspace).as_posix() for p in workspace.rglob('*'))
         == ['src', SOURCE], 'unexpected workspace contents')
    path = workspace / SOURCE
    need(not workspace.is_symlink() and path.stat().st_nlink == 1
         and not (workspace / 'src').is_symlink() and not path.is_symlink()
         and path.is_file() and path.stat().st_size <= 65536, 'invalid transfer')
    return sha(path.read_bytes())


def emergency(folder, record):
    info = record['inspect']
    name = (folder / 'planned').read_text()
    token = info['Config']['Labels'][LABEL]
    identifier = info['Id']
    if not (re.fullmatch('[a-f0-9]{64}', token) and re.fullmatch('[a-f0-9]{64}', identifier)
            and worker_identity(info) and info['Name'] == '/' + name):
        return False
    bound = '' if record.get('fault') == 'created-unbound' else f'BOUND {identifier}\n'
    return (folder / 'cleanup').read_text() == (
        f'READY {token}\nARMED {name}\n{bound}REMOVED {identifier}\nBLOCKED eof\n')


INSPECT_LIMIT = 1 << 20


def prestart(folder, identifier):
    """Retain even partial stdout. Never parse a truncated or failed inspection."""
    path = folder / 'inspect.unvalidated'
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as out, selectors.DefaultSelector() as selector:
        deadline = time.monotonic() + 20
        with Popen([*DOCKER, 'inspect', identifier], stdout=PIPE, stderr=DEVNULL) as proc:
            try:
                selector.register(proc.stdout, selectors.EVENT_READ)
                raw = bytearray()
                remaining = INSPECT_LIMIT
                while True:
                    timeout = deadline - time.monotonic()
                    need(timeout > 0 and selector.select(timeout), 'worker inspect timeout')
                    chunk = os.read(proc.stdout.fileno(), min(65536, remaining + 1))
                    if not chunk:
                        break
                    out.write(chunk[:remaining])
                    raw.extend(chunk[:remaining])
                    remaining -= len(chunk)
                    need(remaining >= 0, 'worker inspect exceeds byte limit')
                need(proc.wait(timeout=deadline - time.monotonic()) == 0, 'worker inspect failed')
            finally:
                if proc.poll() is None:
                    proc.kill()
    data = json.loads(raw.decode('utf-8'))
    need(isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict),
         'expected one worker inspection')
    return data[0]


def create(folder, guard, name, workspace, kind, record):
    identifier = docker('create', *guard.arm(name), '-i', '--name', name, '--pull=never',
                        '--network=none', '--ipc=none', '--read-only', '--user=10001:10001',
                        '--cap-drop=ALL', '--security-opt=no-new-privileges',
                        '--runtime=runc', '--cgroupns=private', '--ulimit', 'core=0:0',
                        '--ulimit', 'nofile=64:64', '--memory=256m', '--memory-swap=256m',
                        '--cpus=0.5', '--pids-limit=1', '--log-driver=none', '--workdir=/workspace',
                        '--mount', f'type=bind,src={workspace},dst=/workspace,readonly',
                        '--entrypoint=/usr/bin/python3.13', WORKER_IMAGE, *command(kind))
    need(re.fullmatch('[a-f0-9]{64}', identifier), 'invalid worker ID')
    if kind != 'partial':
        guard.bind(name, identifier)
    info = prestart(folder, identifier)
    require_field(info, 'State.Status', 'created')
    require_field(info, 'Id', identifier, private=True)
    require_field(info, 'Name', '/' + name, private=True)
    require_field(info, 'Config.Labels', {LABEL: guard.token}, private=True)
    validate_inspect(info, str(workspace), kind)
    record['inspect'] = info
    return identifier


def execute(folder, kind, code, name, supervisor='gnu'):
    """Diagnostics and dependency probes never accept source."""
    if kind in CHECKS:
        need(type(code) is bytes and 0 < len(code) <= 65536, 'invalid code')
    else:
        need(code is None, 'diagnostics cannot receive source')
    folder.mkdir()
    record = dict(kind=kind, input=sha(payload(kind)), removed=False)
    (folder / 'planned').write_text(name)
    try:
        with (watchdog(name, folder) as guard,
              tempfile.TemporaryDirectory(dir=folder, prefix='m1-worker-') as tmp):
            workspace = Path(tmp) / 'input'
            workspace.mkdir()
            workspace.chmod(0o755)
            if code is not None:
                (workspace / 'src').mkdir()
                (workspace / 'src').chmod(0o755)
                (workspace / SOURCE).write_bytes(code)
                (workspace / SOURCE).chmod(0o444)
            def snapshot():
                if code is None:
                    need(not list(workspace.iterdir()), 'diagnostic input contaminated')
                    return None
                return frozen(workspace)
            record.update(source=str(workspace), before=snapshot())
            identifier = create(folder, guard, name, workspace, kind, record)
            if kind in FAULTS:
                record['started'] = False
                if kind != 'partial':
                    docker('start', identifier)
                    need(docker('inspect', '-f', '{{.State.Running}} {{.AppArmorProfile}}', identifier)
                         == 'true docker-default', 'cleanup control not running')
                    record['started'] = True
                inject(kind)
            record.update(capture(folder, identifier, [*DOCKER, 'start', '-ai', identifier],
                                  payload(kind), supervisor=supervisor,
                                  diagnostic=kind if kind in PROGRAMS else None))
            record['state'] = json.loads(docker('inspect', '-f', '{{json .State}}', identifier))
            record['after'] = snapshot()
            guard.finish()
            record['removed'] = True
    except Injected as exc:
        need(guard.proc.returncode == 1, 'unexpected cleanup supervisor status')
        record['fault'] = str(exc)
    except BaseException as exc:
        record['failure'] = dict(type=type(exc).__name__, reason=str(exc)[:512])
        if isinstance(exc, AdmissionError):
            record['failure']['requirements'] = exc.failures
        if exc.__context__ is not None:
            record['failure']['original'] = str(exc.__context__)[:512]
        raise
    finally:
        if not record['removed'] and 'inspect' in record and (folder / 'cleanup').is_file():
            record['removed'] = emergency(folder, record)
        (folder / 'record').write_text(json.dumps(record))
    need(not Path(tmp).exists(), 'temporary workspace remains')
    return check_run(folder, kind, sha(code) if code is not None else None)


def verify_final(root, code, supervisor='gnu'):
    """Supervisor calls after revoking mutation access. Both fresh runs mandatory."""
    need(type(code) is bytes and 0 < len(code) <= 65536, 'invalid final source')
    final = sha(code)
    for kind in ('public', 'behavior'):
        need(execute(root / kind, kind, code, root.name + '-' + kind, supervisor) == 'MATCH',
             'verification failed')
    # Recheck both immutable copies and recorded outcomes after the last worker.
    for kind in ('public', 'behavior'):
        need(check_run(root / kind, kind, final) == 'MATCH', 'stale verification')
    return final
