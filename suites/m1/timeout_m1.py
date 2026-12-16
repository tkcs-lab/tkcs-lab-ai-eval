"""Nonprivileged Linux deadline controls. Run in a disposable subreaper."""
import ctypes
import os
import signal
import subprocess
import sys
import time

from deadline_m1 import deadline

# No filesystem, Docker, sudo or tracing. A final alarm also bounds a broken
# timeout implementation. The stubborn pair stays in timeout's process group.
CHILD = """
import os, signal, sys
stubborn = sys.argv[1] == 'stubborn'
def term(*_):
    os.write(1, b'D' if descendant else b'T')
    if not stubborn:
        os._exit(0)
signal.signal(signal.SIGTERM, term)
descendant = stubborn and os.fork() == 0
signal.alarm(6)
os.write(1, b'R')
while True:
    signal.pause()
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def observe(kind, binary, stubborn):
    # The observer adopts the deadline and any orphans even on hosts where
    # PID 1 delays reaping. Only signal our own launcher and isolated group.
    read, write = os.pipe()
    admin, info = os.pipe()
    start = time.monotonic()
    launcher = os.fork()
    if not launcher:
        os.close(read)
        try:
            proc = subprocess.Popen(
                deadline(kind, 1, [sys.executable, '-I', '-B', '-c', CHILD,
                                   'stubborn' if stubborn else 'cooperative'], binary),
                start_new_session=True, stdout=write, stdin=subprocess.DEVNULL)
            os.write(info, f'{proc.pid}\n'.encode())
            signal.alarm(10)
            signal.pause()
        finally:
            os._exit(1)
    os.close(write)
    os.close(info)
    group = None
    statuses = {}
    data = b''
    os.set_blocking(read, False)
    try:
        with os.fdopen(admin, 'rb') as metadata:
            group = int(metadata.readline())
            require(group > 1 and os.getpgid(group) == group, 'missing deadline group')
        with os.fdopen(read, 'rb', buffering=0) as pipe:
            while time.monotonic() - start < 8:
                data += pipe.read(256) or b''
                if launcher not in statuses and data == (b'RR' if stubborn else b'R'):
                    os.kill(launcher, signal.SIGKILL)
                    statuses[launcher] = os.waitstatus_to_exitcode(os.waitpid(launcher, 0)[1])
                    require(statuses[launcher] == -signal.SIGKILL, 'launcher interruption failed')
                try:
                    pid, status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    data += pipe.read(256) or b''
                    break
                if pid:
                    statuses[pid] = os.waitstatus_to_exitcode(status)
                else:
                    time.sleep(.01)
            else:
                raise ValueError(f'deadline or descendant cleanup failed: {data!r}, {list(statuses.values())}')
    finally:
        if launcher not in statuses:
            try:
                os.kill(launcher, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if group and group > 1 and group not in statuses:
            try:
                os.killpg(group, signal.SIGKILL)
            except ProcessLookupError:
                pass
    elapsed = time.monotonic() - start
    require(statuses.pop(launcher) == -9, 'missing supervisor interruption')
    rc = statuses.pop(group)
    if stubborn:
        require(data.startswith(b'RR') and set(b'DT') == set(data[2:])
                and rc in (-9, 137) and sorted(statuses.values()) == ([-9, -9] if kind == 'gnu' else [])
                and 2.9 <= elapsed < 5,
                f'kill-after or descendant mismatch: {rc}, {sorted(statuses.values())}, {elapsed:.2f}s')
    else:
        require(data == b'RT' and rc == 124 and not statuses and .9 <= elapsed < 3,
                'TERM or exit status mismatch')
    print('stubborn' if stubborn else 'cooperative', rc, sorted(statuses.values()), round(elapsed, 2))


def probe(kind, binary):
    require(os.geteuid() != 0, 'unprivileged probes only')
    require(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, 'subreaper unavailable')
    for status in (0, 37):
        result = subprocess.run(deadline(kind, 1, [sys.executable, '-I', '-B', '-c',
                                 f'raise SystemExit({status})'], binary), timeout=3, start_new_session=True)
        require(result.returncode == status, 'exit status lost')
    observe(kind, binary, False)
    observe(kind, binary, True)


if __name__ == '__main__':
    probe(*sys.argv[1:])
