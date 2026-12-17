"""Commands for the two reviewed privilege-side deadlines."""
import re

FLAGS = ['--signal=TERM', '--kill-after=2s']
PYTHON = '/usr/bin/python3'

# Executed via isolated system Python. No imports from the checkout, site
# packages or cwd. Only the fixed trace argv and validated integers are
# serialized by trace_command. Never authorize a general interpreter rule.
PROGRAM = """
import ctypes, os, signal, subprocess, sys, time
interrupted = False
def stop(*_):
    global interrupted
    interrupted = True

for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(sig, stop)
if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
    sys.exit(125)
end = time.monotonic() + limit
child = subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL)
def send(sig):
    try:
        os.killpg(child.pid, sig)
    except ProcessLookupError:
        pass

expired = False
try:
    # Keep the leader waitable until the last group signal to pin its PID.
    while not os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
        if interrupted or time.monotonic() >= end:
            expired = True
            send(signal.SIGTERM)
            grace = time.monotonic() + 2
            while time.monotonic() < grace:
                if os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                    break
                time.sleep(.01)
            break
        time.sleep(.01)
finally:
    send(signal.SIGKILL)
rc = child.wait(timeout=2)
# A tracer should never spawn helpers. Reap any killed group members
# before reporting failure, including when the leader exited first.
until = time.monotonic() + 2
extra = False
while True:
    try:
        pid, status = os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        break
    extra = True
    if time.monotonic() >= until:
        sys.exit(125)
    if not pid:
        time.sleep(.01)
if extra and not expired:
    sys.exit(125)
if expired or interrupted:
    sys.exit(137 if rc == -9 else 124)
sys.exit(rc if rc >= 0 else 128 - rc)
"""


def family(version):
    if re.fullmatch(r'timeout \(GNU coreutils\) [0-9]+(?:\.[0-9]+)+', version):
        return 'gnu'
    if version == 'timeout (uutils coreutils) 0.10.0':
        return 'isolated'
    raise ValueError('unreviewed timeout implementation')


def deadline(kind, limit, command, binary='/usr/bin/timeout'):
    if kind == 'gnu':
        return [binary, *FLAGS, f'{limit}s', *command]
    if kind != 'isolated':
        raise ValueError('unknown supervisor')
    return [PYTHON, '-I', '-S', '-B', '-c', f'limit = {limit!r}\ncommand = {command!r}\n' + PROGRAM]
