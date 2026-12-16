"""Supervisor-only Linux strace transport and offline lifecycle decoder."""
import hashlib
import os
import re
import selectors
import subprocess as sp
import time

TRACE_LIMIT = 32 << 20
OUTPUT_LIMIT = 128 << 10
DOCKER = ['sudo', '-n', 'docker']


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def docker(*args):
    return sp.check_output([*DOCKER, *args], timeout=20).decode().strip()


def decode(raw, diagnostics, root, rc):
    need(0 < len(raw) <= TRACE_LIMIT and raw.endswith(b'\n'), 'missing/overflow trace')
    attached = []
    for line in diagnostics.decode().splitlines():
        match = re.fullmatch(r'strace: Process (\d+) attached', line)
        need(match, 'unexpected tracer diagnostic')
        attached.append(int(match[1]))
    need(attached and attached[0] == root, 'missing initial attach')
    parents, exits, pending, events = {}, {}, {}, []
    for line in raw.decode().splitlines():
        pid, row = line.split(maxsplit=1)
        pid = int(pid)
        need(pid not in exits, 'event after exit')
        if row.endswith(' <unfinished ...>'):
            need(pid not in pending, 'overlapping syscall')
            pending[pid] = row.removesuffix(' <unfinished ...>')
            continue
        if row.startswith('<... '):
            name, rest = row[5:].split(' resumed>', 1)
            prefix = pending.pop(pid)
            need(prefix.startswith(name + '('), 'unmatched resume')
            row = prefix + rest
        if row.startswith('--- SIG') and row.endswith(' ---'):
            continue
        end = re.fullmatch(r'\+\+\+ exited with (\d+) \+\+\+', row)
        if end:
            exits[pid] = int(end[1])
            continue
        call = re.fullmatch(r'(\w+)\((.*)\)\s+= (.+)', row)
        need(call, 'unknown or incomplete trace record')
        name, args, result = call.groups()
        need(name not in ('io_uring_setup', 'io_uring_enter', 'io_uring_register',
                          'ptrace', 'unshare', 'setns') and 'CLONE_UNTRACED' not in args,
             'unsupported observation boundary')
        if name in ('clone', 'clone3', 'fork', 'vfork') and not result.startswith('-1 '):
            # Container clone returns a namespace-local ID. Compare host IDs
            # from strace's pidns annotation with the actual attachment set.
            translated = re.fullmatch(r"\d+ /\* (\d+) in strace's PID NS \*/", result)
            if translated:
                result = translated[1]
            child = int(result)
            need(child > 0 and child not in parents and child != root, 'ambiguous birth')
            parents[child] = pid
        events.append((pid, name, args, result))
    need(not pending and len(attached) == len(set(attached)) and
         set(attached) == set(exits) == {root, *parents} and exits[root] == rc,
         'missing birth, exit or status')
    need(events and all(p in exits for p, *_ in events), 'unknown process')
    for child in parents:
        seen = set()
        while child != root:
            need(child not in seen, 'invalid ancestry')
            seen.add(child)
            child = parents[child]
    return parents, exits, events


def capture(directory, name, command, payload, agent=False):
    """Trusted bootstrap reads one line before exec/filter. Never pass a tty."""
    limit = 120 if agent else 10
    deadline = time.monotonic() + limit
    processes = []
    buffers = {k: bytearray() for k in ('stdout', 'stderr', 'trace', 'diagnostics')}
    with selectors.DefaultSelector() as poll:
        def launch(argv, keys):
            proc = sp.Popen(argv, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)
            processes.append(proc)
            for stream, key in zip((proc.stdout, proc.stderr), keys):
                poll.register(stream, selectors.EVENT_READ, key)
            return proc

        def pump():
            ready = poll.select(max(0, deadline - time.monotonic()))
            need(ready and time.monotonic() < deadline, 'timeout or missing telemetry')
            for key, _ in ready:
                data = os.read(key.fd, 65536)
                if not data:
                    poll.unregister(key.fileobj)
                    continue
                buf = buffers[key.data]
                buf.extend(data)
                need(len(buf) <= (TRACE_LIMIT if key.data == 'trace' else OUTPUT_LIMIT),
                     'evidence overflow')

        try:
            job = launch(command, ('stdout', 'stderr'))
            while not buffers['stdout']:
                need(job.poll() is None, 'bootstrap failed')
                pump()
            need(buffers['stdout'] == b'M1_READY\n', 'unexpected bootstrap')
            buffers['stdout'].clear()
            rows = docker('top', name, '-eo', 'pid,comm').splitlines()[1:]
            matches = [int(x.split()[0]) for x in rows if x.split()[1].startswith('python')]
            need(len(rows) == 1 + int(agent) and len(matches) == 1, 'unexpected initial tasks')
            pid = matches[0]
            subset = '%process,%network,io_uring_setup,io_uring_enter,io_uring_register,ptrace,setns,unshare'
            tracer = launch(['sudo', '-n', 'strace', '-f', '--decode-pids=pidns', '-s', '512', '-o', '/dev/stdout',
                             '-e', 'trace=' + (subset if agent else 'all'), '-p', str(pid)],
                            ('trace', 'diagnostics'))
            while b'\n' not in buffers['diagnostics']:
                need(tracer.poll() is None, 'attach failed')
                pump()
            need(buffers['diagnostics'] == f'strace: Process {pid} attached\n'.encode(),
                 'attach not confirmed')
            need(len(payload) < 32768, 'oversize input')
            job.stdin.write(payload + b'\n')
            job.stdin.close()
            while poll.get_map():
                pump()
            need(tracer.wait(timeout=2) == 0, 'tracer failure')
            rc = job.wait(timeout=2)
            decode(buffers['trace'], buffers['diagnostics'], pid, rc)
            return dict(pid=pid, rc=rc, tracer=0)
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
            for proc in processes:
                proc.wait(timeout=3)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    stream.close()
            for key, data in buffers.items():
                (directory / key).write_bytes(data)
