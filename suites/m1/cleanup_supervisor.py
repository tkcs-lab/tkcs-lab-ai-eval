"""Fixed M1 privilege boundary. Run as isolated system Python from /.

Only stdin (control pipe) and stdout (already-open private receipt) are
used for communication. No paths, commands or resource IDs over the pipe.
"""
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import time

LABEL = 'org.tkcs.m1.cleanup'
IMAGE = 'sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b'
WORKER_IMAGE = 'sha256:840418284d5dde92b35457f92559294cb9dc4e05b13667a80d0121fceac74e99'
ENV = {'PATH': '/usr/bin:/bin', 'HOME': '/', 'LC_ALL': 'C', 'DOCKER_CONFIG': '/var/empty'}
LIMIT = 420
CREATE_WINDOW = 22
stopping = False


def require(ok):
    if not ok:
        raise ValueError('cleanup check failed')


def plan(name):
    if name == 'probe':
        return []
    if re.fullmatch(r'tkcs-lc-step2e-[0-9a-f]{10}', name):
        return [(True, name), (False, name + '-relay'), (False, name + '-agent')]
    require(re.fullmatch(r'm1-[0-9a-f]{32}-(public|behavior|forgery|fork|ipv4|ipv6|dns|'
                         r'protected|oracle-read|oracle-write|memory|dependency|layers|oom|wall|tracer|'
                         r'interrupt|partial|expiry)', name))
    return [(False, name)]


def docker(*args):
    return subprocess.check_output(
        ['/usr/bin/docker', '--host=unix:///var/run/docker.sock', *args],
        env=ENV, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=5, text=True).splitlines()


def inventory(network, selector):
    listing = ('network', 'ls') if network else ('ps', '-a')
    return docker(*listing, '--no-trunc', '--quiet', '--filter', selector)


def clear():
    # Also detect renamed or extra labelled objects. Never remove by prefix.
    for network in (False, True):
        for selector in ('name=m1-', 'name=tkcs-lc-step2e-', 'label=' + LABEL):
            require(not inventory(network, selector))


def identify(item, token):
    network, name = item
    ids = inventory(network, 'name=^' + ('' if network else '/') + name + '$')
    if not ids:
        return None
    identifier, = ids
    require(re.fullmatch('[a-f0-9]{64}', identifier))
    if network:
        fmt = '{{.Id}} {{.Name}} {{index .Labels "' + LABEL + '"}} {{.Driver}} {{.Internal}}'
        expected = f'{identifier} {name} {token} bridge true'
        kind = 'network'
    else:
        fmt = '{{.Id}} {{.Name}} {{index .Config.Labels "' + LABEL + '"}} {{.Image}}'
        image = WORKER_IMAGE if name.startswith('m1-') else IMAGE
        expected = f'{identifier} /{name} {token} {image}'
        if image == WORKER_IMAGE:
            fmt += ' {{.Config.Image}}'
            expected += ' ' + WORKER_IMAGE
        kind = 'container'
    require(docker(kind, 'inspect', '--format', fmt, identifier) == [expected])
    return identifier


def emit(line):
    data = (line + '\n').encode('ascii')
    require(os.write(1, data) == len(data))


def stop(*_):
    global stopping
    stopping = True


def receive(end, monitor):
    while not stopping and time.monotonic() < end:
        ready = select.select([0, monitor], [], [], .1)[0]
        if monitor in ready:
            stop()
            break
        if ready:
            data = os.read(0, 1)
            if not data:
                raise EOFError
            require(not stopping and time.monotonic() < end)
            return data
    raise TimeoutError


def reconcile(armed, token):
    ok = True
    for item, bound, until in reversed(armed):
        try:
            identifier = identify(item, token)
            # Parent may die during create, before Docker publishes the ID.
            while not bound and not identifier and time.monotonic() < until:
                time.sleep(.25)
                identifier = identify(item, token)
            require(identifier and (not bound or bound == identifier))
            args = ('network', 'rm') if item[0] else ('rm', '-f')
            require(docker(*args, identifier) == [identifier])
            require(not inventory(item[0], 'id=' + identifier))
            require(identify(item, token) is None)
            emit('REMOVED ' + identifier)
        except Exception:
            ok = False  # Continue even on receipt or daemon failure.
    try:
        clear()
    except Exception:
        ok = False
    try:
        result = subprocess.run(['/usr/bin/ps', '-C', 'strace', '-o', 'pid='], env=ENV,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        require(result.returncode == 1 and not result.stdout and not result.stderr)
    except Exception:
        ok = False
    return ok


def supervise(items, monitor):
    token = secrets.token_hex(32)
    armed = []
    end = time.monotonic() + LIMIT
    try:
        clear()
        require(not stopping)
        emit('READY ' + token)
        for item in items:
            require(receive(end, monitor) == b'?')
            require(time.monotonic() + CREATE_WINDOW < end)
            armed.append((item, None, time.monotonic() + CREATE_WINDOW))
            emit('ARMED ' + item[1])
            require(receive(end, monitor) == b'+')
            identifier = identify(item, token)
            require(identifier)
            armed[-1] = (item, identifier, 0)
            emit('BOUND ' + identifier)
        require(receive(end, monitor) == b'!')
        reason = ''
    except EOFError:
        reason = 'eof'
    except TimeoutError:
        reason = 'timeout'
    except Exception:
        reason = 'protocol'
    if not reconcile(armed, token):
        reason = 'cleanup'
    elif stopping:
        reason = 'signal'
    emit('BLOCKED ' + reason if reason else 'OK')
    return int(bool(reason))


def detach(items):
    # The monitor pipe wakes the independent child if sudo forwards a
    # signal only to its direct command or that command disappears.
    monitor, wake = os.pipe2(os.O_NONBLOCK)
    signal.set_wakeup_fd(wake)
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGQUIT):
        signal.signal(sig, stop)
    # sudo may make its command a process group leader. Fork before setsid.
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        return int(status != 0 or stopping)
    signal.set_wakeup_fd(-1)
    os.close(wake)
    os.setsid()
    os._exit(supervise(items, monitor))


if __name__ == '__main__':
    require(os.geteuid() == 0 and stat.S_ISFIFO(os.fstat(0).st_mode)
            and stat.S_ISREG(os.fstat(1).st_mode))
    _, name = sys.argv
    sys.exit(detach(plan(name)))
