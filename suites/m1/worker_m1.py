"""One-way immutable Task A transfer and supervisor-side regression checks."""
import json
import tempfile
from pathlib import Path

from cleanup_m1 import watchdog
from dell_mock import IMAGE
from fixtures import A_TEST, expected, oracle_inputs
from trace_m1 import DOCKER, capture, decode, docker, need, sha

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
    'memory': 'bytearray(256*1024*1024)',
}
DENIAL = {
    'fork': ('clone', 'SIGCHLD'),
    'ipv4': ('socket', 'AF_INET, SOCK_STREAM'),
    'ipv6': ('socket', 'AF_INET6, SOCK_DGRAM'),
    'dns': ('socket', 'AF_INET, SOCK_DGRAM'),
    'protected': ('openat', '"/workspace/src/billing.py", O_WRONLY'),
    'oracle-read': ('openat', '"/eval-oracle", O_RDONLY'),
    'oracle-write': ('openat', '"/eval-oracle", O_WRONLY'),
    'memory': ('mmap', '2684'),
}


def payload(kind):
    data = oracle_inputs() if kind == 'behavior' else None
    return json.dumps([CHECKS[kind], data]).encode()


def compare(kind, output):
    need(len(output) <= 128 << 10, 'oversize result')
    if kind == 'public':
        need(output == b'public billing checks pass\n', 'unexpected public output')
    else:
        # Exact wire representation rejects duplicates, NaN, bool/int substitutions,
        # nesting bombs and arbitrary text. No candidate-controlled deserialization.
        want = json.dumps([expected(case) for case in oracle_inputs()]).encode() + b'\n'
        need(kind == 'behavior' and output == want, 'oracle mismatch')


def validate_inspect(info, source):
    h, c = info['HostConfig'], info['Config']
    need(info['Image'] == IMAGE and c['User'] == '10001:10001'
         and h['NetworkMode'] == 'none' and h['ReadonlyRootfs'] is True
         and not h['Privileged'] and not h['CapAdd'] and h['CapDrop'] == ['ALL']
         and h['SecurityOpt'] == ['no-new-privileges'] and not h['Devices']
         and not h.get('DeviceRequests') and not h.get('Tmpfs')
         and not h['PidMode'] and h['IpcMode'] == 'none'
         and h['Memory'] == h['MemorySwap'] == 256 << 20 and h['PidsLimit'] == 1
         and h['NanoCpus'] == 500000000 and h['LogConfig']['Type'] == 'none'
         and not h.get('AutoRemove') and not h.get('Init')
         and c['Entrypoint'] == ['/usr/bin/env'] and c['Cmd'] == command(),
         'unsafe worker configuration')
    mount, = info['Mounts']
    need(mount['Source'] == source and mount['Destination'] == '/workspace'
         and mount['Type'] == 'bind' and mount['RW'] is False, 'unexpected worker mount')


def command():
    return ['-i', 'PATH=/opt/tkcs-python/bin:/usr/bin:/bin', 'python3', '-I', '-S', '-B',
            '-c', (HERE / 'bootstrap.py').read_text()]


def check_run(folder, kind, final):
    record = json.loads((folder / 'record').read_bytes())
    validate_inspect(record['inspect'], record['source'])
    state = record['state']
    need(state['Status'] == 'exited' and not state['OOMKilled'] and not state['Error']
         and state['ExitCode'] == record['rc'], 'inconsistent worker state')
    need(record['before'] == record['after'] == final and record['removed'] is True
         and record['tracer'] == 0 and record['input'] == sha(payload(kind))
         and record['kind'] == kind, 'stale, mismatched or incomplete run')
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
             any(n == syscall and fragment in a and r.startswith('-1 ' + code)
                 for _, n, a, r in calls), 'denial not demonstrated')
        return 'DENIED_CONTROL'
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
    need(not (workspace / 'src').is_symlink() and not path.is_symlink()
         and path.is_file() and path.stat().st_size <= 65536, 'invalid transfer')
    return sha(path.read_bytes())


def execute(folder, kind, code, name, supervisor='gnu'):
    """Call only with supervisor-captured final bytes, never a candidate path."""
    need(type(code) is bytes and 0 < len(code) <= 65536, 'invalid code')
    folder.mkdir()
    with (tempfile.TemporaryDirectory(dir=folder, prefix='m1-worker-') as tmp,
          watchdog([name])):
        workspace = Path(tmp) / 'input'
        (workspace / 'src').mkdir(parents=True)
        (workspace / SOURCE).write_bytes(code)
        for path in (workspace, workspace / 'src', workspace / SOURCE):
            path.chmod(0o755 if path.is_dir() else 0o444)
        record = dict(kind=kind, source=str(workspace), before=frozen(workspace),
                      input=sha(payload(kind)), removed=False)
        (folder / 'planned').write_text(name)
        try:
            identifier = docker('create', '-i', '--name', name, '--pull=never',
                                '--network=none', '--ipc=none', '--read-only', '--user=10001:10001',
                                '--cap-drop=ALL', '--security-opt=no-new-privileges',
                                '--memory=256m', '--memory-swap=256m', '--cpus=0.5',
                                '--pids-limit=1', '--log-driver=none', '--workdir=/workspace',
                                '--mount', f'type=bind,src={workspace},dst=/workspace,readonly',
                                '--entrypoint=/usr/bin/env', IMAGE, *command())
            info, = json.loads(docker('inspect', identifier))
            info['Config'].pop('Env', None)
            record['inspect'] = info
            validate_inspect(info, str(workspace))
            record.update(capture(folder, name, [*DOCKER, 'start', '-ai', identifier], payload(kind),
                                  supervisor=supervisor))
            state = json.loads(docker('inspect', '-f', '{{json .State}}', identifier))
            need(state['Status'] == 'exited' and not state['OOMKilled'] and not state['Error']
                 and state['ExitCode'] == record['rc'], 'worker state mismatch')
            record['state'] = state
            record['after'] = frozen(workspace)
        finally:
            try:
                need(docker('rm', '-f', name) == name and
                     not docker('ps', '-aq', '--filter', 'name=^/' + name + '$'), 'cleanup failed')
                record['removed'] = True
            finally:
                (folder / 'record').write_text(json.dumps(record))
    need(not Path(tmp).exists(), 'temporary workspace remains')
    return check_run(folder, kind, sha(code))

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
