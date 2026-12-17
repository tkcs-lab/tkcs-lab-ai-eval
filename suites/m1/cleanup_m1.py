"""Non-root client for the independent M1 cleanup supervisor."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import time

from cleanup_supervisor import LABEL, IMAGE, WORKER_IMAGE, plan
from image.identity import MEDIA
from trace_m1 import DOCKER, need, sha

PROGRAM = Path(__file__).with_name('cleanup_supervisor.py')
DIGEST = '32c7794d0e386b4085d3a2d7956f248badd9da678d27702951f6ed1a86f53a4c'


def require_idle_docker():
    # Unfiltered running inventory. Unrelated stopped containers may remain.
    result = subprocess.run([*DOCKER, 'ps', '-q'], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=20)
    need(result.returncode == 0 and result.stderr == b'', 'Docker inventory unverified')
    need(result.stdout == b'', 'dedicated host has running containers')


def launch(name, receipt):
    source = PROGRAM.read_bytes()
    need(sha(source) == DIGEST, 'unreviewed cleanup program')
    # Authenticate in the operator session. Only pinned bytes cross into -c.
    return subprocess.Popen(
        ['/usr/bin/sudo', '-n', '/usr/bin/python3', '-I', '-S', '-B', '-c', source, name],
        stdin=subprocess.PIPE, stdout=receipt, stderr=subprocess.DEVNULL, bufsize=0,
        cwd='/', env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})


def worker_descriptor(desc):
    return (isinstance(desc, dict) and desc.get('digest') == WORKER_IMAGE
            and desc.get('mediaType') == MEDIA and type(desc.get('size')) is int
            and desc['size'] == 423)


def worker_identity(obj):
    return (obj['Image'] == WORKER_IMAGE and obj['Config']['Image'] == WORKER_IMAGE
            and worker_descriptor(obj.get('ImageManifestDescriptor')))


def validate(data, name, objects):
    """Match the entire transcript against independent creation/inspect data."""
    items = plan(name)
    need(len(objects) == len(items), 'incomplete cleanup plan')
    token = data.partition(b'\n')[0].decode().removeprefix('READY ')
    ids = {}
    for (network, resource), obj in zip(items, objects):
        labels = (obj if network else obj['Config'])['Labels']
        need(obj['Name'] == ('' if network else '/') + resource
             and labels[LABEL] == token,
             'cleanup ownership mismatch')
        if not network:
            need(worker_identity(obj) if resource.startswith('m1-') else obj['Image'] == IMAGE,
                 'wrong cleanup image')
        ids[resource] = obj['Id']
    transcript(data, token, ids)


def transcript(data, token, ids):
    need(re.fullmatch('[0-9a-f]{64}', token), 'missing cleanup readiness')
    need(len(ids) == len(set(ids.values())), 'duplicate cleanup identity')
    expected = ['READY ' + token]
    for resource, identifier in ids.items():
        need(re.fullmatch('[a-f0-9]{64}', identifier), 'invalid cleanup identity')
        expected.extend(['ARMED ' + resource, 'BOUND ' + identifier])
    expected.extend('REMOVED ' + identifier for identifier in reversed(ids.values()))
    expected.append('OK')
    need(data == ('\n'.join(expected) + '\n').encode(), 'incomplete cleanup receipt')


class Guard:
    def __init__(self, name, receipt):
        self.items = plan(name)
        self.receipt = receipt
        self.ids = {}
        self.finished = False
        self.offset = 0
        self.proc = launch(name, receipt)

    def line(self, pattern):
        end = time.monotonic() + 35
        while time.monotonic() < end and self.proc.poll() is None:
            line, sep, _ = os.pread(self.receipt, 256, self.offset).partition(b'\n')
            if sep:
                need(re.fullmatch(pattern, line.decode('ascii')), 'cleanup protocol failure')
                self.offset += len(line) + 1
                return line.decode('ascii').split()[1]
            time.sleep(.02)
        raise ValueError('cleanup supervisor unavailable or timed out')

    def ready(self):
        self.token = self.line('READY [0-9a-f]{64}')

    def send(self, data):
        need(self.proc.poll() is None and self.proc.stdin.write(data) == 1, 'cleanup supervisor lost')

    def arm(self, resource):
        _, expected = self.items[len(self.ids)]
        need(resource == expected, 'unexpected resource')
        # Recheck before the first resource of each plan. Later resources
        # in a combined plan share the already-running synthetic relay.
        if not self.ids:
            require_idle_docker()
        self.send(b'?')
        self.line('ARMED ' + expected)
        return ['--label', LABEL + '=' + self.token]

    def bind(self, resource, identifier):
        _, expected = self.items[len(self.ids)]
        need(resource == expected and re.fullmatch('[a-f0-9]{64}', identifier), 'invalid creation ID')
        self.send(b'+')
        self.line('BOUND ' + identifier)
        self.ids[resource] = identifier

    def identifier(self, name):
        return self.ids[name]

    def finish(self):
        if self.finished:
            return
        if not self.proc.stdin.closed:
            need(len(self.ids) == len(self.items), 'incomplete cleanup plan')
            self.send(b'!')
            self.proc.stdin.close()
        need(self.proc.wait(timeout=140) == 0, 'cleanup supervisor failed')
        transcript(os.pread(self.receipt, 2048, 0), self.token, self.ids)
        self.finished = True


@contextmanager
def watchdog(name, directory=None):
    """A closed pipe without explicit completion always means emergency."""
    need((name == 'probe') == (directory is None), 'invalid cleanup mode')
    fd = (os.memfd_create('m1-probe') if directory is None else
          os.open(directory / 'cleanup', os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    with os.fdopen(fd, 'r+b') as receipt:
        guard = Guard(name, receipt.fileno())
        failed = False
        try:
            guard.ready()
            yield guard
            guard.finish()
        except BaseException:
            failed = True
            raise
        finally:
            guard.proc.stdin.close()
            # Even on interruption, allow the detached helper to finish.
            status = guard.proc.wait(timeout=140)
            if not failed:
                need(status == 0, 'cleanup blocked, inspect private receipt')


def probe():
    with watchdog('probe'):
        pass
