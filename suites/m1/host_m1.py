"""Read-only admission checks shared by the Dell preflight and mock supervisor."""
import ctypes
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

from dell_mock import IMAGE
from trace_m1 import DOCKER, docker, need, no_tracers

ROOT = Path(__file__).resolve().parents[2]
GIB = 1 << 30
CASE_LIMIT = 128 << 20
RESERVE = 10 * GIB


def version_policy(version, debug, tracer):
    need(sys.implementation.name == 'cpython' and version in ((3, 12), (3, 14)) and debug,
         'require CPython 3.12 or 3.14 with assertions')
    need(tracer in ('strace -- version 6.13', 'strace -- version 6.19'),
         'unreviewed strace version')


def inspect_image(raw):
    image, = json.loads(raw)
    need(image['Id'] == IMAGE and image['Architecture'] == 'amd64'
         and image['Os'] == 'linux', 'unexpected image or platform')
    config = image['Config']
    need(isinstance(config, dict) and config.get('Volumes') in (None, {}),
         'unexpected image volumes or invalid Config')


def user_quota(path):
    """Linux x86_64 quotactl_fd(Q_GETQUOTA, USRQUOTA), current uid only."""
    # linux/quota.h if_dqblk has eight u64 fields and a u32 validity mask.
    values = (ctypes.c_uint64 * 9)()
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        rc = ctypes.CDLL(None).syscall(443, fd, ctypes.c_uint(0x80000700),
                                       os.getuid(), ctypes.byref(values))
    finally:
        os.close(fd)
    hard, soft, used = values[:3]
    need(rc == 0 and values[8] & 3 == 3 and hard > 0,
         'no verifiable user block hard quota for evidence')
    return hard * 1024, min(hard, soft or hard) * 1024 - used


def check_storage(path, required):
    need(path.is_absolute() and path == path.resolve() and ',' not in str(path)
         and path.is_dir() and not path.is_relative_to(ROOT)
         and path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0
         and os.access(path, os.R_OK | os.W_OK | os.X_OK), 'require private external directory')
    free = shutil.disk_usage(path).free
    print('Filesystem bytes available', free)
    need(free >= required, 'insufficient filesystem space')
    # Quota accounting alone (e.g. XFS uqnoenforce) is insufficient.
    fs, options = subprocess.check_output(
        ['findmnt', '-n', '-o', 'FSTYPE,OPTIONS', '-T', path], text=True, timeout=5).split()
    flags = {opt.split('=')[0] for opt in options.split(',')}
    need(fs in ('ext4', 'xfs') and flags & {'usrquota', 'uquota', 'usrjquota'}
         and not flags & {'uqnoenforce', 'noquota'}, 'evidence user quota enforcement unverified')
    hard, remaining = user_quota(path)
    print('User hard limit and usable quota bytes remaining', hard, remaining)
    need(hard >= RESERVE and remaining >= required, 'insufficient evidence quota headroom')
    return hard


def preflight(path, completed=0):
    need(platform.system() == 'Linux' and platform.machine() == 'x86_64'
         and os.getuid() != 0 and os.geteuid() != 0, 'require non-root Linux x86_64')
    for tool in ('git', 'sha256sum', 'tar', 'sudo', 'strace', 'timeout', 'docker', 'findmnt', 'ps'):
        need(shutil.which(tool), 'missing ' + tool)
    git = ['git', '--no-optional-locks', '-C', ROOT]
    need(not subprocess.check_output([*git, 'status', '--porcelain'], timeout=10), 'dirty checkout')
    print('HEAD', subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True, timeout=5).strip())
    tracer = subprocess.check_output(['strace', '-V'], text=True, timeout=5).splitlines()[0]
    print(platform.release(), platform.python_version(), tracer)
    version_policy(sys.version_info[:2], __debug__, tracer)
    need(subprocess.check_output(['timeout', '--version'], timeout=5).startswith(b'timeout (GNU coreutils)'),
         'GNU timeout required')
    need({'cpu', 'memory', 'pids'} <= set(Path('/sys/fs/cgroup/cgroup.controllers').read_text().split()),
         'missing cgroup controllers')
    scope = Path('/proc/sys/kernel/yama/ptrace_scope').read_text().strip()
    need(scope in ('0', '1', '2'), 'privileged attach unavailable')
    memory = re.search(r'^MemAvailable:\s+(\d+) kB$', Path('/proc/meminfo').read_text(), re.M)
    need(memory and int(memory[1]) > 12 * 1024**2 + 256 * 1024, 'insufficient memory for combined limits')
    print('Yama scope', scope, 'available KiB', memory[1])
    no_tracers()
    need(not (os.getenv('DOCKER_HOST') or os.getenv('DOCKER_CONTEXT')), 'remove Docker endpoint overrides')
    endpoint = docker('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}')
    need(endpoint.startswith('unix:///') and Path(endpoint[7:]).is_socket(), 'require local Unix Docker socket')
    info = json.loads(docker('info', '--format', '{{json .}}'))
    need(info['CgroupVersion'] == '2' and 'name=seccomp,profile=builtin' in info['SecurityOptions'], 'Docker cgroup/seccomp mismatch')
    print('Docker', info['ServerVersion'], 'default logger', info['LoggingDriver'])
    inspect_image(docker('image', 'inspect', IMAGE))
    # The independent cleanup monitor runs without a controlling terminal.
    resources = subprocess.check_output(
        [*DOCKER, 'ps', '-aq', '--filter', 'name=m1-', '--filter', 'name=tkcs-lc-step2e-'],
        start_new_session=True, stdin=subprocess.DEVNULL, timeout=20)
    need(not resources
         and not docker('network', 'ls', '-q', '--filter', 'name=tkcs-lc-step2e-'), 'residual M1 resources')
    print('Pinned linux/amd64 image, no declared volumes. No M1 resources found.')
    need(0 <= completed < 32, 'invalid prior case count')
    hard = check_storage(path, RESERVE - completed * CASE_LIMIT)
    print('Read-only checks passed. Attach, isolation and enforcement still require target controls.')
    return hard
