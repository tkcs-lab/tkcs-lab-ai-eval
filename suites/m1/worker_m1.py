"""One-way immutable Task A transfer and supervisor-side regression checks."""
import json
import re
import tempfile
from pathlib import Path

from cleanup_m1 import watchdog
from cleanup_supervisor import LABEL, WORKER_IMAGE
from runtime_m1 import OBSERVE, validate_runtime
from diagnostics_m1 import FAULTS, PROGRAMS, Injected, check_diagnostic, inject
from fixtures import A_TEST, expected, oracle_inputs
from trace_m1 import DOCKER, capture, decode, docker, need, sha, verify_attachment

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


def validate_outer(info, running=False):
    h = info['HostConfig']
    limits = {'core': 0} if running else ULIMITS
    need(info['AppArmorProfile'] in (('docker-default',) if running else ('', 'docker-default'))
         and h['Runtime'] == 'runc' and h['CgroupnsMode'] == 'private'
         and not h['UTSMode'] and not h['UsernsMode'] and not h['CgroupParent']
         and not h.get('Sysctls') and not h.get('DeviceCgroupRules')
         and not h['GroupAdd'] and not h['VolumesFrom'] and (running or not h['Binds'])
         and not h['OomKillDisable'] and h['RestartPolicy']['Name'] == 'no'
         and set(h['MaskedPaths']) == MASKED and set(h['ReadonlyPaths']) == READONLY
         and len(h['Ulimits']) == len(limits)
         and all(dict(Name=k, Soft=v, Hard=v) in h['Ulimits'] for k, v in limits.items())
         and not h['PidMode'] and h['IpcMode'] == ('private' if running else 'none')
         and not h['CapAdd'] and h['CapDrop'] == ['ALL']
         and h['SecurityOpt'] == ['no-new-privileges'],
         'unexpected runtime, namespaces or security controls')


def validate_inspect(info, source, kind='public'):
    validate_outer(info)
    h, c = info['HostConfig'], info['Config']
    need(info['Image'] == WORKER_IMAGE and c['Image'] == WORKER_IMAGE
         and c['Env'] == ['PATH=/usr/bin'] and not c.get('Healthcheck')
         and not c['Tty'] and c['WorkingDir'] == '/workspace'
         and c['Hostname'] == info['Id'][:12] and c['User'] == '10001:10001'
         and h['NetworkMode'] == 'none' and h['ReadonlyRootfs'] is True
         and not h['Privileged'] and not h['Devices']
         and not h.get('DeviceRequests') and not h.get('Tmpfs')
         and h['Memory'] == h['MemorySwap'] == 256 << 20 and h['PidsLimit'] == 1
         and h['NanoCpus'] == 500000000 and h['LogConfig']['Type'] == 'none'
         and not h.get('AutoRemove') and not h.get('Init')
         and c['Entrypoint'] == ['/usr/bin/python3.13'] and c['Cmd'] == command(kind),
         'unsafe worker configuration')
    mount, = info['Mounts']
    need(mount['Source'] == source and mount['Destination'] == '/workspace'
         and mount['Type'] == 'bind' and mount['Propagation'] == 'rprivate' and mount['RW'] is False, 'unexpected worker mount')


def command(kind='public'):
    if kind in FAULTS:
        return ['-I', '-S', '-B', '-c', 'import time; time.sleep(60)']
    program = PROGRAMS[kind] if kind in PROGRAMS else (HERE / 'bootstrap.py').read_text()
    return ['-I', '-S', '-B', '-c', OBSERVE + program]


def check_run(folder, kind, final):
    record = json.loads((folder / 'record').read_bytes())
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
            and info['Image'] == WORKER_IMAGE and info['Name'] == '/' + name):
        return False
    bound = '' if record.get('fault') == 'created-unbound' else f'BOUND {identifier}\n'
    return (folder / 'cleanup').read_text() == (
        f'READY {token}\nARMED {name}\n{bound}REMOVED {identifier}\nBLOCKED eof\n')


def create(guard, name, workspace, kind, record):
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
    info, = json.loads(docker('inspect', identifier))
    need(info['State']['Status'] == 'created' and info['Id'] == identifier
         and info['Name'] == '/' + name
         and info['Config']['Labels'] == {LABEL: guard.token}, 'unexpected worker ownership')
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
            identifier = create(guard, name, workspace, kind, record)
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
