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

from cleanup_m1 import probe, require_idle_docker, worker_descriptor, WORKER_IMAGE
from image.identity import DIFF
from dell_mock import IMAGE
from deadline_m1 import PYTHON, family
import loop_m1 as loop
from loop_m1 import MOUNT
from trace_m1 import (AGENT_TIMEOUT, WORKER_TIMEOUT, Blocked, docker, need,
                      no_tracers, trace_command)

ROOT = Path(__file__).resolve().parents[2]
GIB = 1 << 30
CASE_LIMIT = 128 << 20
RESERVE = 10 * GIB


def python_policy(version, debug):
    need(sys.implementation.name == 'cpython' and version in ((3, 12), (3, 14)) and debug,
         'require CPython 3.12 or 3.14 with assertions')


def tracer_policy(tracer):
    need(tracer in ('strace -- version 6.13', 'strace -- version 6.19'),
         'unreviewed strace version')


def version_policy(version, debug, tracer):
    python_policy(version, debug)
    tracer_policy(tracer)


def inspect_image(raw, expected=IMAGE):
    image, = json.loads(raw)
    need(expected in (IMAGE, WORKER_IMAGE) and image['Id'] == expected and image['Architecture'] == 'amd64'
         and image['Os'] == 'linux', 'unexpected image or platform')
    config = image['Config']
    need(isinstance(config, dict) and config.get('Volumes') in (None, {}),
         'unexpected image volumes or invalid Config')
    if expected == WORKER_IMAGE:
        need(expected != IMAGE and worker_descriptor(image.get('Descriptor'))
             and image.get('RepoTags') in (None, []) and image.get('RepoDigests') in (None, [])
             and config['User'] == '10001:10001'
             and config['Env'] == ['PATH=/usr/bin'] and config['Entrypoint'] == ['/usr/bin/python3.13']
             and not config.get('Cmd') and not config.get('Healthcheck')
             and image['RootFS']['Layers'] == [DIFF],
             'unreviewed worker runtime')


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


def private_directory(path):
    need(path.is_absolute() and path == path.resolve() and ',' not in str(path)
         and path.is_dir() and not path.is_relative_to(ROOT)
         and path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0
         and os.access(path, os.R_OK | os.W_OK | os.X_OK), 'require private external directory')


def free_space(path, required):
    free = shutil.disk_usage(path).free
    print('Filesystem bytes available', free)
    need(free >= required, 'insufficient filesystem space')


def check_storage(path, required):
    private_directory(path)
    free_space(path, required)
    if path.is_relative_to(MOUNT):
        return loop.check_loop(path, required)
    return storage_bound(path, required)


def storage_bound(path, required):
    # Quota accounting alone (e.g. XFS uqnoenforce) is insufficient.
    fs, options = subprocess.check_output(
        ['findmnt', '-n', '-o', 'FSTYPE,OPTIONS', '-T', path], text=True, timeout=5).split()
    flags = {opt.split('=')[0] for opt in options.split(',')}
    need(platform.system() == 'Linux' and platform.machine() == 'x86_64'
         and fs in ('ext4', 'xfs') and 'rw' in flags and flags & {'usrquota', 'uquota', 'usrjquota'}
         and not flags & {'uqnoenforce', 'noquota'}, 'evidence user quota enforcement unverified')
    hard, remaining = user_quota(path)
    print('User hard limit and usable quota bytes remaining', hard, remaining)
    need(hard >= RESERVE and remaining >= required, 'insufficient evidence quota headroom')
    return hard


class Report:
    """Only recorded successes can satisfy dependencies."""
    def __init__(self):
        self.passed = {}
        self.blocked = False

    def check(self, name, action, *dependencies):
        missing = [key for key in dependencies if key not in self.passed]
        if missing:
            print('NOT_CHECKED_DEPENDENCY', name, *missing)
            self.blocked = True
            return
        try:
            self.passed[name] = action()
        except Exception as exc:
            # Never render arbitrary command output, image data or argv.
            reason = type(exc).__name__
            if isinstance(exc, Blocked):
                reason = str(exc)
            print('BLOCKED', name, reason)
            self.blocked = True
        else:
            print('PASS', name)


def output(*args):
    return subprocess.check_output(args, timeout=10, text=True, stdin=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE).strip()


def timeout_kind():
    version = output('/usr/bin/timeout', '--version').splitlines()[0]
    try:
        kind = family(version)
    except ValueError as exc:
        raise Blocked('unreviewed timeout implementation') from exc
    print('Deadline selection', version, kind)
    return kind


def behavior(kind):
    if kind == 'isolated':
        need(os.access(PYTHON, os.X_OK), 'missing isolated system Python')
    result = subprocess.run([sys.executable, '-B', Path(__file__).with_name('timeout_m1.py'), kind, '/usr/bin/timeout'],
                            capture_output=True, stdin=subprocess.DEVNULL, timeout=25)
    need(result.returncode == 0 and not result.stderr, 'deadline subprocess controls failed')


def tracer_authority(kind, agent):
    # List only. This PID is a policy example, never an attach target.
    command = trace_command(os.getpid(), agent, AGENT_TIMEOUT if agent else WORKER_TIMEOUT, kind)
    listing = output('/usr/bin/sudo', '-n', '-l', *command[2:])
    need(Path(listing.split()[0]).samefile(PYTHON if kind == 'isolated' else '/usr/bin/timeout'),
         'unexpected privileged supervisor path')


def proc_access():
    status = Path('/proc/1/status').read_text()
    need(re.search(r'^TracerPid:\s+0$', status, re.M) and Path('/proc/1/comm').read_text().strip(),
         'host proc visibility unavailable')
    bound = re.search(r'^CapBnd:\s+([0-9a-fA-F]+)$', Path('/proc/self/status').read_text(), re.M)
    need(bound and int(bound[1], 16) & (1 << 19), 'CAP_SYS_PTRACE absent from bounding set')


def memory():
    match = re.search(r'^MemAvailable:\s+(\d+) kB$', Path('/proc/meminfo').read_text(), re.M)
    need(match and int(match[1]) >= (12 * GIB + (256 << 20) + GIB) // 1024,
         'need combined limits plus 1 GiB host memory')
    print('Available KiB', match[1])


def local_endpoint():
    endpoint = docker('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}')
    need(endpoint in ('unix:///var/run/docker.sock', 'unix:///run/docker.sock')
         and Path(endpoint[7:]).is_socket() and Path(endpoint[7:]).samefile('/var/run/docker.sock'),
         'require cleanup supervisor Docker socket')


def security_option(options, required):
    """Match one unambiguous daemon record, including its reviewed profile."""
    need(isinstance(options, list), 'expected Docker security options list')
    name = required.partition(',')[0]
    records = []
    for item in options:
        need(isinstance(item, str), 'malformed Docker security option')
        key = item.partition(',')[0]
        need(re.fullmatch(r'name=[a-z0-9_-]+', key), 'malformed Docker security name')
        if key == name:
            records.append(item)
    allowed = {required}
    if required == 'name=apparmor':
        allowed.add('name=apparmor,profile=default')
    need(len(records) == 1 and records[0] in allowed,
         'missing, ambiguous or unsupported Docker security option')


def docker_space(info):
    root = Path(info['DockerRootDir'])
    need(root.is_absolute() and not root.is_relative_to(MOUNT), 'unexpected Docker storage')
    blocks, size = output('/usr/bin/sudo', '-n', '/usr/bin/stat', '-f', '-c', '%a %S', '--', root).split()
    free = int(blocks) * int(size)
    print('Docker storage bytes available', free)
    need(free >= GIB + (32 << 20), 'insufficient Docker log and metadata headroom')


def residual_workspaces(path):
    def fail(error):
        raise error

    for _, dirs, files in path.walk(on_error=fail):
        need(not any(name.startswith(('m1-worker-', 'tkcs-lc-step2e-')) for name in dirs + files),
             'retained M1 temporary workspace')


def loop_checks(report, path, required):
    check, passed = report.check, report.passed
    for tool in ('losetup', 'filefrag'):
        check(tool, lambda: need(shutil.which(tool), 'missing loop metadata tool'))
    check('loop-mount', lambda: loop.mount_device(path))
    check('loop-file', loop.backing_file)
    check('loop-allocation', loop.allocation, 'loop-file', 'sudo', 'filefrag')
    check('loop-backing-stack', loop.backing_stack, 'sudo')
    check('loop-association', lambda: loop.association(passed['loop-mount'], passed['loop-file']),
          'loop-mount', 'loop-file', 'sudo', 'losetup')
    check('loop-capacity', lambda: loop.capacity_bytes(path, required), 'loop-mount', 'bundle-count')
    check('evidence-bound', lambda: passed['loop-capacity'], 'evidence-directory', 'loop-capacity',
          'loop-association', 'loop-allocation', 'loop-backing-stack')


def preflight(path, completed=0):
    report = Report()
    check, passed = report.check, report.passed
    print('M1.5 read-only preflight', platform.release(), platform.python_version())
    check('platform', lambda: need(platform.system() == 'Linux' and platform.machine() == 'x86_64'
                                   and os.getuid() != 0 and os.geteuid() != 0, 'require non-root Linux x86_64'))
    check('python', lambda: python_policy(sys.version_info[:2], __debug__))
    for tool in ('git', 'sha256sum', 'tar', 'sudo', 'strace', 'timeout', 'docker', 'findmnt', 'ps'):
        check(tool, lambda: need(shutil.which(tool), 'missing executable'))
    git = ['git', '--no-optional-locks', '-C', ROOT]
    check('revision', lambda: output(*git, 'rev-parse', '--verify', 'HEAD'), 'git')
    if 'revision' in passed:
        print('HEAD', passed['revision'])
    check('checkout', lambda: need(not output(*git, 'status', '--porcelain'), 'dirty checkout'), 'git')
    check('strace-version', lambda: output('/usr/bin/strace', '-V').splitlines()[0], 'strace')
    check('reviewed-strace', lambda: tracer_policy(passed['strace-version']), 'strace-version')
    if 'strace-version' in passed:
        print(passed['strace-version'])
    check('deadline', timeout_kind, 'timeout')
    check('deadline-controls', lambda: behavior(passed['deadline']), 'deadline', 'platform', 'python')
    check('tracer-path', lambda: need(Path('/usr/bin/strace').samefile(shutil.which('strace')),
                                      'unexpected tracer path'), 'strace')
    for role in ('worker', 'agent'):
        check(role + '-sudo-policy', lambda: tracer_authority(passed['deadline'], role == 'agent'),
              'sudo', 'deadline', 'strace')
    check('proc', proc_access)
    check('cgroups', lambda: need({'cpu', 'memory', 'pids'} <=
          set(Path('/sys/fs/cgroup/cgroup.controllers').read_text().split()), 'missing cgroup controllers'))
    check('yama', lambda: need(Path('/proc/sys/kernel/yama/ptrace_scope').read_text().strip()
                               in ('0', '1', '2'), 'privileged attach unavailable'))
    check('memory', memory)
    check('residual-tracers', no_tracers, 'ps')
    check('endpoint-env', lambda: need(not (os.getenv('DOCKER_HOST') or os.getenv('DOCKER_CONTEXT')),
                                       'remove Docker endpoint overrides'))
    check('socket', local_endpoint, 'endpoint-env', 'docker', 'sudo')
    check('docker-idle', require_idle_docker, 'socket')
    check('daemon', lambda: json.loads(docker('info', '--format', '{{json .}}')), 'socket')
    info = passed.get('daemon')
    check('docker-version', lambda: need(info['ServerVersion'], 'missing Docker server version'), 'daemon')
    check('cgroup-version', lambda: need(info['CgroupVersion'] == '2', 'Docker requires cgroup v2'), 'daemon')
    for option in ('name=seccomp,profile=builtin', 'name=apparmor', 'name=cgroupns'):
        check(option, lambda: security_option(info.get('SecurityOptions'), option), 'daemon')
    for field in ('MemoryLimit', 'SwapLimit', 'PidsLimit', 'CpuCfsQuota'):
        check(field, lambda: need(info[field] is True, 'Docker limit unavailable'), 'daemon')
    check('docker-cpus', lambda: need(info['NCPU'] >= 6, 'require six logical CPUs'), 'daemon')
    check('logging', lambda: need(isinstance(info['LoggingDriver'], str) and info['LoggingDriver']
          and isinstance(info['Plugins']['Log'], list) and 'json-file' in info['Plugins']['Log'],
                                  'missing Docker logger'), 'daemon')
    if 'logging' in passed:
        print('Default Docker logger', info['LoggingDriver'])
    check('docker-space', lambda: docker_space(info), 'daemon')
    check('root-space', lambda: free_space(Path('/'), 2 * GIB + (32 << 20)))
    check('pinned-image', lambda: inspect_image(docker('image', 'inspect', IMAGE)), 'socket')
    check('worker-image', lambda: inspect_image(docker('image', 'inspect', WORKER_IMAGE), WORKER_IMAGE), 'socket')
    check('cleanup-supervisor', probe, 'socket', 'platform', 'python', 'checkout', 'ps')
    check('residual-containers', lambda: need(not docker('ps', '-aq', '--filter', 'name=m1-',
          '--filter', 'name=tkcs-lc-step2e-'), 'residual M1 containers'), 'socket')
    check('residual-networks', lambda: need(not docker('network', 'ls', '-q', '--filter',
          'name=tkcs-lc-step2e-'), 'residual networks'), 'socket')
    check('bundle-count', lambda: need(0 <= completed < 35, 'invalid prior case count'))
    required = RESERVE - completed * CASE_LIMIT
    check('evidence-directory', lambda: private_directory(path))
    check('evidence-space', lambda: free_space(path, required), 'bundle-count')
    if path.is_relative_to(MOUNT):
        loop_checks(report, path, required)
    else:
        check('evidence-bound', lambda: storage_bound(path, required), 'bundle-count', 'findmnt',
              'evidence-directory')
    check('residual-workspaces', lambda: residual_workspaces(path), 'evidence-directory', 'python')
    for control in ('privileged-attach-and-pipes', 'worker-filter-and-limits', 'runtime-logging',
                    'watchdog-and-cleanup', 'combined-bridge-and-telemetry'):
        print('REQUIRES_TARGET_CONTROL', control)
    need(not report.blocked, 'mandatory read-only checks failed or incomplete')
    print('Read-only checks passed. Target controls and independent review remain required.')
    return passed['evidence-bound'], passed['deadline']
