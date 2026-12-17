"""Trusted pre-release observations. This literal also runs in fixed diagnostics."""
from trace_m1 import need

OBSERVE = r'''
import json, os, resource, sys
def read(path):
    with open(path) as stream:
        return stream.read().strip()

def ready():
    mounts = [r.split() for r in read('/proc/self/mountinfo').splitlines()]
    names = ('cpu.max', 'memory.max', 'memory.swap.max', 'pids.max')
    status = dict(line.split(':', 1) for line in read('/proc/self/status').splitlines())
    env = os.environ
    try:
        os.lstat('/eval-oracle')
    except FileNotFoundError:
        pass
    else:
        sys.exit(75)
    report = dict(
        clean=(set(env) <= {'PATH', 'HOSTNAME', 'HOME', 'LC_CTYPE'}
               and env['PATH'] == '/usr/bin' and env['HOME'] == '/'
               and env.get('LC_CTYPE', 'C.UTF-8') == 'C.UTF-8'
               and env['HOSTNAME'] == os.uname().nodename),
        pid=os.getpid(), uid=os.getuid(), gid=os.getgid(),
        apparmor=read('/proc/self/attr/current'),
        security=[int(status[k], 16) for k in ('CapEff', 'CapBnd', 'NoNewPrivs', 'Seccomp')],
        readonly=sorted(r[4] for r in mounts if r[4] in ('/', '/workspace') and 'ro' in r[5].split(',')),
        private=read('/proc/self/cgroup') == '0::/',
        limits=[read('/sys/fs/cgroup/' + k) for k in names],
        rlimits=[resource.getrlimit(k) for k in (resource.RLIMIT_CORE, resource.RLIMIT_NOFILE,
                                                 resource.RLIMIT_AS, resource.RLIMIT_CPU)])
    print('M1_READY ' + json.dumps(report), flush=True)
'''


def validate_runtime(report, diagnostic=False):
    limits = [[0, 0], [64, 64]] + ([[-1, -1], [-1, -1]] if diagnostic else
                                   [[128 << 20, 128 << 20], [2, 3]])
    need(report == dict(clean=True, pid=1, uid=10001, gid=10001,
                        apparmor='docker-default (enforce)', security=[0, 0, 1, 2],
                        readonly=['/', '/workspace'], private=True,
                        limits=['50000 100000', '268435456', '0', '1'], rlimits=limits),
         'effective worker isolation mismatch')
