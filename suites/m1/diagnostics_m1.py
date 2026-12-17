"""Fixed no-candidate diagnostics. The supervisor never loads these from an input."""
import errno
import json
import re
import signal
import subprocess

from trace_m1 import DOCKER, WORKER_TIMEOUT, attachments, need

# No filter bootstrap, dynamic evaluation, candidate or oracle. Docker's
# default seccomp and all outer restrictions remain mandatory. One fork,
# one allocation, bounded CPU loop, no packets to non-loopback addresses.
START = '''
import errno, socket, time
ready()
if sys.stdin.readline() != "probe\\n":
    sys.exit(71)
'''
LAYERS = '''
def counter(file, key):
    return int(dict(row.split() for row in read('/sys/fs/cgroup/' + file).splitlines())[key])

def failure(operation):
    try:
        operation()
    except OSError as exc:
        return exc.errno
    raise RuntimeError("unexpected success")

result = {}
result['interfaces'] = sorted(socket.if_nameindex())
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('127.0.0.1', 0))
    result['loopback'] = sock.getsockname()[0]
    # Route lookup only. UDP connect sends no data.
    result['route'] = failure(lambda: sock.connect(('192.0.2.1', 9)))
for path in ('/m1-test', '/workspace/m1-test'):
    result[path] = failure(lambda: os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
before = counter('pids.events', 'max')
try:
    child = os.fork()
except OSError as error:
    result['fork'] = error.errno
else:
    os._exit(72)
result['pid_hits'] = counter('pids.events', 'max') - before
before = counter('cpu.stat', 'nr_throttled')
import signal
def cpu_limit(sig, frame):
    result['cpu_ms'] = int(time.process_time() * 1000)
signal.signal(signal.SIGXCPU, cpu_limit)
resource.setrlimit(resource.RLIMIT_CPU, (2, 3))
for i in range(100000000):
    if i % 10000 == 0 and 'cpu_ms' in result:
        break
result['throttled'] = counter('cpu.stat', 'nr_throttled') - before
print(json.dumps(result))
'''
PROGRAMS = {
    'layers': START + LAYERS,
    'oom': START + "print('allocating', flush=True)\nblock = bytearray(272 << 20)\nsys.exit(73)",
    'wall': START + "print('sleeping', flush=True)\ntime.sleep(18)",
    'tracer': START + "print('sleeping', flush=True)\ntime.sleep(18)",
}
FAULTS = ('interrupt', 'partial', 'expiry')
AUTH_DENIALS = (b'sudo: a password is required\n',
                b'sudo: interactive authentication is required\n')


class Injected(Exception):
    pass


def inject(kind):
    if kind == 'interrupt':
        try:
            signal.raise_signal(signal.SIGINT)
        except KeyboardInterrupt:
            raise Injected('SIGINT') from None
        raise ValueError('missing interrupt')
    if kind == 'partial':
        raise Injected('created-unbound')
    need(kind == 'expiry', 'unknown cleanup fault')
    # Invalidate only the foreground operator timestamp. No background
    # renewal, sudoers change, password handling or second cleanup login.
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
    subprocess.run(['/usr/bin/sudo', '-k'], check=True, timeout=5, stdin=subprocess.DEVNULL, env=env)
    result = subprocess.run([*DOCKER, 'ps', '-q'], capture_output=True, timeout=5,
                            stdin=subprocess.DEVNULL, env=env)
    need(result.returncode == 1 and result.stdout == b'' and result.stderr in AUTH_DENIALS,
         'expiry unconfirmed')
    raise Injected('authentication-expired')


def check_layers(data):
    data = data.copy()
    cpu, throttled = data.pop('cpu_ms'), data.pop('throttled')
    need(type(cpu) is int and 1900 <= cpu < 3000 and type(throttled) is int and throttled > 0
         and data == {'interfaces': [[1, 'lo']], 'loopback': '127.0.0.1',
                      'route': errno.ENETUNREACH, '/m1-test': errno.EROFS,
                      '/workspace/m1-test': errno.EROFS, 'fork': errno.EAGAIN, 'pid_hits': 1},
         'independent enforcement missing')


def check_diagnostic(folder, kind, record):
    out = (folder / 'stdout').read_bytes()
    trace = (folder / 'trace').read_bytes()
    diag = (folder / 'diagnostics').read_bytes()
    pid = record['pid']
    need(not (folder / 'stderr').read_bytes() and trace and trace.endswith(b'\n')
         and all(re.match(rb'%d[ \t]+\S' % pid, row) for row in trace.splitlines())
         and b'SECCOMP_SET_MODE_FILTER' not in trace, 'invalid diagnostic trace')
    if kind == 'tracer':
        need(re.fullmatch(rb'(?:/usr/bin/)?strace: Process %d attached\n'
                          rb'(?:/usr/bin/)?strace: Process %d detached\n' % (pid, pid), diag)
             and record['tracer'] in (124, 137), 'privileged deadline missing')
    else:
        need(attachments(diag) == [pid] and record['tracer'] == 0, 'unexpected tracer result')
        end = b'exited with 0' if kind == 'layers' else b'killed by SIGKILL'
        need(trace.endswith(b'+++ ' + end + b' +++\n'), 'missing diagnostic termination')
    if kind == 'layers':
        need(record['rc'] == 0, 'layers diagnostic failed')
        need(b'--- SIGXCPU ' in trace and b' = -1 EAGAIN ' in trace
             and b' = -1 ENETUNREACH ' in trace and trace.count(b' = -1 EROFS ') >= 2,
             'missing independent syscall evidence')
        check_layers(json.loads(out))
    else:
        need(record['rc'] == 137, 'missing forced termination')
        if kind == 'oom':
            need(out == b'allocating\n' and record['state']['OOMKilled'] is True, 'OOM unconfirmed')
        else:
            need(out == b'sleeping\n' and WORKER_TIMEOUT <= record['elapsed'] < WORKER_TIMEOUT + 4,
                 'deadline not demonstrated')
    return 'SYNTHETIC_' + kind.upper()
