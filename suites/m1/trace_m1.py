"""Supervisor-only Linux strace transport and offline lifecycle decoder."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess as sp
import time

from deadline_m1 import deadline

WORKER_TIMEOUT = 10
AGENT_TIMEOUT = 120
TRACE_LIMIT = 32 << 20
OUTPUT_LIMIT = 128 << 10
DOCKER = ['/usr/bin/sudo', '-n', '/usr/bin/docker', '--host=unix:///var/run/docker.sock']


class Blocked(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Blocked(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def docker(*args):
    return sp.check_output([*DOCKER, *args], timeout=20, stderr=sp.PIPE).decode().strip()


# Reviewed x86_64 subset. Agent uses %process,%network, worker traces all
# (including bootstrap and seccomp setup). New records require explicit review.
SYSCALLS = set("""
clone clone3 fork vfork execve execveat exit exit_group wait4 waitid kill tkill tgkill
rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal socket socketpair bind connect
sendfile sendto sendmsg sendmmsg recvfrom recvmsg recvmmsg shutdown listen accept
accept4 getsockname getpeername setsockopt getsockopt
read write close lseek stat lstat fstat newfstatat getdents64 readlink readlinkat
getcwd brk mmap munmap mprotect mremap madvise futex clock_gettime getrandom
getpid gettid getuid geteuid getgid getegid rt_sigaction rt_sigreturn rt_sigprocmask
sigaltstack openat ioctl fcntl prctl seccomp
""".split())
ATTACH = re.compile(r"(?:/usr/bin/)?strace: Process ([1-9][0-9]*) attached")
PID = re.compile(r"([1-9][0-9]*)(?: /\* ([1-9][0-9]*) in strace's PID NS \*/)?")
TICKS = r"[0-9]+(?: /\* [0-9]+\.[0-9]+ s \*/)?"
SIGCHLD = re.compile(
    r"--- SIGCHLD \{si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=" + PID.pattern
    + r", si_uid=[0-9]+, si_status=([0-9]+), si_utime=" + TICKS + ", si_stime=" + TICKS + r"\} ---")


def attachments(data):
    need(0 < len(data) <= OUTPUT_LIMIT and data.endswith(b'\n'), 'missing or truncated diagnostics')
    ids = []
    for line in data[:-1].decode('ascii').split('\n'):
        match = ATTACH.fullmatch(line)
        need(match, 'unexpected tracer diagnostic')
        ids.append(int(match[1]))
    need(len(ids) == len(set(ids)), 'duplicate attachment')
    return ids


def decode(raw, diagnostics, root, rc):
    need(0 < len(raw) <= TRACE_LIMIT and raw.endswith(b'\n'), 'missing/overflow trace')
    ids = attachments(diagnostics)
    need(ids[0] == root, 'missing initial attach')
    attached = set(ids)
    parents, exits, pending, events = {}, {}, {}, []
    terminating, local_ids, signals = {}, {}, []
    threads, groups = set(), set()
    for line in raw[:-1].decode('ascii').split('\n'):
        record = re.fullmatch(r'([1-9][0-9]*)[ \t]+([^\r\n]+)', line)
        need(record, 'malformed tracer line')
        pid, row = int(record[1]), record[2]
        need(pid not in exits and pid in attached, 'unknown task or event after exit')
        end = re.fullmatch(r'\+\+\+ exited with ([0-9]+) \+\+\+', row)
        if end:
            status = int(end[1])
            need(status <= 255 and pid not in pending, 'invalid or interrupted exit')
            exits[pid] = status
            continue
        need(pid not in terminating, 'event after termination')
        if row.endswith(' <unfinished ...>'):
            need(pid not in pending, 'overlapping syscall')
            pending[pid] = row.removesuffix(' <unfinished ...>')
            continue
        if row.startswith('<... '):
            name, rest = row[5:].split(' resumed>', 1)
            prefix = pending.pop(pid, '')
            need(prefix.startswith(name + '('), 'unmatched resume')
            row = prefix + rest
        need(pid not in pending, 'missing resume')
        sig = SIGCHLD.fullmatch(row)
        if sig:
            signals.append((int(sig[1]), sig[2], int(sig[3])))
            continue
        call = re.fullmatch(r'([a-z0-9_]+)\((.*)\)[ \t]+= (.+)', row)
        need(call, 'unknown or incomplete trace record')
        name, args, result = call.groups()
        need(name in SYSCALLS and 'CLONE_UNTRACED' not in args and '<unfinished ...>' not in args,
             'unsupported syscall or observation boundary')
        if name in ('exit', 'exit_group'):
            need(result == '?' and re.fullmatch(r'-?[0-9]+', args), 'invalid termination')
            terminating[pid] = int(args) & 255
            if name == 'exit_group':
                groups.add(pid)
        elif result.startswith('-1 '):
            error = re.fullmatch(r'-1 (E[A-Z0-9]+)(?: \([^\r\n]+\))?', result)
            need(error and error[1] in errno.errorcode.values(), 'unknown error result')
        elif name in ('clone', 'clone3', 'fork', 'vfork'):
            translated = PID.fullmatch(result)
            need(translated, 'ambiguous birth result')
            result = translated[2] or translated[1]
            child = int(result)
            need(child not in parents and child != root, 'ambiguous birth')
            parents[child] = pid
            local_ids[child] = int(translated[1])
            if name in ('clone', 'clone3') and 'CLONE_THREAD' in args:
                threads.add(child)
        elif name in ('getpid', 'gettid') or (name == 'wait4' and result != '0'):
            translated = PID.fullmatch(result)
            need(translated, 'unknown PID result')
            if name == 'wait4':
                need(any(local == int(translated[1]) and (not translated[2] or child == int(translated[2]))
                         for child, local in local_ids.items()), 'unknown waited child')
            elif translated[2]:
                host = int(translated[2])
                need(host in attached and (name != 'gettid' or host == pid), 'inconsistent PID translation')
        elif name in ('fcntl', 'prctl'):
            need(re.fullmatch(r'(?:[0-9]+|0x[0-9a-f]+)(?: \([A-Za-z0-9_| ]+\))?', result),
                 'unknown control result')
        else:
            need(re.fullmatch(r'[0-9]+|0x[0-9a-f]+', result), 'unknown syscall result')
        events.append((pid, name, args, result))
    need(not pending and attached == set(exits) == {root, *parents} and exits[root] == rc,
         'missing birth, exit or status')
    for local, host, status in signals:
        matches = [p for p in parents if local_ids[p] == local and (not host or p == int(host))]
        need(len(matches) == 1 and exits[matches[0]] == status, 'unmatched child signal')
    for child in parents:
        seen = set()
        while child != root:
            need(child not in seen, 'invalid ancestry')
            seen.add(child)
            child = parents[child]
    # A group exit may close sibling threads without individual exit calls.
    for pid, status in exits.items():
        leader = pid
        while leader in threads:
            leader = parents[leader]
        need(terminating.get(pid) == status or (pid in threads and pid not in terminating
             and leader in groups and status == exits[leader]), 'missing or inconsistent termination')
    return parents, exits, events


def process_identity(pid, identifier):
    base = Path('/proc') / str(pid)
    stat = (base / 'stat').read_text()
    fields = stat.rsplit(')', 1)[1].split()
    need(stat.startswith(f'{pid} (python') and fields[0] not in ('X', 'Z'), 'not live Python')
    return dict(pid=pid, start=int(fields[19]), cgroup=(base / 'cgroup').read_text().strip(),
                container=identifier)


def validate_identity(before, after, identifier, pid):
    need(type(pid) is int and pid > 1 and before == after and before['pid'] == pid
         and type(before['start']) is int and before['start'] > 0
         and before['container'] == identifier and re.fullmatch('[a-f0-9]{64}', identifier)
         and before['cgroup'] in ('0::/docker/' + identifier,
                                  '0::/system.slice/docker-' + identifier + '.scope'),
         'traced PID or container identity changed')


def target(identifier, agent, directory=None, stage=None, command=None):
    if agent:
        import agent_m1
        tasks = agent_m1.observe(directory, stage, identifier, command)
        pid = tasks['bootstrap']['pid']
        identity = process_identity(pid, identifier)
        need(all(tasks['bootstrap'][k] == v for k, v in identity.items()), 'bootstrap identity changed')
        validate_identity(identity, identity, identifier, pid)
        return identity
    rows = docker('top', identifier, '-eo', 'pid,comm').splitlines()[1:]
    matches = [int(x.split()[0]) for x in rows if x.split()[1].startswith('python')]
    need(len(rows) == 1 + int(agent) and len(matches) == 1, 'unexpected initial tasks')
    pid = matches[0]
    if not agent:
        need(docker('inspect', '-f', '{{.State.Pid}} {{.AppArmorProfile}}', identifier)
             == f'{pid} docker-default', 'wrong running worker PID or AppArmor profile')
    identity = process_identity(pid, identifier)
    validate_identity(identity, identity, identifier, pid)
    return identity


def verify_attachment(record, identifier):
    validate_identity(record['before_attach'], record['after_attach'], identifier, record['pid'])
    need(record['tracer_pid'] > 1, 'missing tracer identity')


def tracer_pid(pid):
    status = Path(f'/proc/{pid}/status').read_text()
    match = re.search(r'^TracerPid:[ \t]+([1-9][0-9]*)$', status, re.M)
    need(match, 'kernel did not confirm attach')
    tracer = int(match[1])
    need(Path(f'/proc/{tracer}/comm').read_text() == 'strace\n', 'unexpected attached tracer')
    return tracer


def no_tracers():
    # The target is dedicated. Never send a signal to an inferred host PID.
    result = sp.run(['/usr/bin/ps', '-C', 'strace', '-o', 'pid='], capture_output=True, timeout=5)
    need(result.returncode == 1 and not result.stdout and not result.stderr,
         'strace still running or absence unverified')


def trace_command(pid, agent, limit, supervisor='gnu'):
    need(type(pid) is int and pid > 1 and limit == (AGENT_TIMEOUT if agent else WORKER_TIMEOUT),
         'invalid tracer arguments')
    subset = '%process,%network,io_uring_setup,io_uring_enter,io_uring_register,ptrace,setns,unshare'
    # The deadline must run INSIDE sudo. Killing a local sudo wrapper cannot bound a root tracer.
    command = ['/usr/bin/strace', '-f', '--decode-pids=pidns', '-s', '512', '-o', '/dev/stdout',
               '-e', 'trace=' + (subset if agent else 'all'), '-p', str(pid)]
    return ['/usr/bin/sudo', '-n', *deadline(supervisor, limit, command)]


def finish(processes, name, directory, buffers):
    errors = []

    def attempt(action, *args, **kwargs):
        try:
            action(*args, **kwargs)
        except Exception as exc:
            errors.append(exc)

    if any(p.poll() is None for p in processes):
        # End the workload first. The enclosing worker/driver still removes it.
        attempt(docker, 'kill', name)
    for proc in processes:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            attempt(stream.close)
        if proc.poll() is None:
            attempt(proc.terminate)
        attempt(proc.wait, timeout=4)
    attempt(no_tracers)
    for key, data in buffers.items():
        attempt((directory / key).write_bytes, data)
    if errors:
        raise ExceptionGroup('incomplete cleanup or evidence; reconcile planned resources', errors)


def capture(directory, name, command, payload, agent=False, supervisor='gnu', diagnostic=None):
    """Trusted bootstrap reads one line before exec/filter. Never pass a tty."""
    from runtime_m1 import validate_runtime
    limit = AGENT_TIMEOUT if agent else WORKER_TIMEOUT
    started = time.monotonic()
    deadline = started + limit
    evidence = {}
    processes = []
    attached_pid = pidfd = None
    buffers = {k: bytearray() for k in ('stdout', 'stderr', 'trace', 'diagnostics')}
    with selectors.DefaultSelector() as poll:
        def launch(argv, keys):
            proc = sp.Popen(argv, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0)
            processes.append(proc)
            for stream, key in zip((proc.stdout, proc.stderr), keys):
                poll.register(stream, selectors.EVENT_READ, key)
            return proc

        def pump():
            ready = poll.select(max(0, deadline - time.monotonic()))
            need(ready and time.monotonic() < deadline, 'timeout or missing telemetry')
            for key, _ in ready:
                need(key.data != 'dead', 'target exited during attach')
                data = os.read(key.fd, 65536)
                if not data:
                    poll.unregister(key.fileobj)
                    continue
                buf = buffers[key.data]
                size = TRACE_LIMIT if key.data == 'trace' else OUTPUT_LIMIT
                available = size - len(buf)
                buf.extend(data[:available])
                need(len(data) <= available, 'evidence overflow')

        try:
            job = launch(command, ('stdout', 'stderr'))
            while b'\n' not in buffers['stdout']:
                need(poll.get_map(), 'bootstrap failed')
                pump()
            marker = buffers['stdout']
            if agent:
                need(marker == b'M1_READY\n', 'unexpected bootstrap')
            else:
                need(marker.startswith(b'M1_READY '), 'unexpected bootstrap')
                evidence['runtime'] = json.loads(marker[9:])
                validate_runtime(evidence['runtime'], diagnostic is not None)
            marker.clear()
            before = target(name, agent, directory, 'before', command)
            pid = before['pid']
            # Keep a pidfd open over attachment and release. A dead original
            # process remains detectable even if its numeric PID is reused.
            pidfd = os.pidfd_open(pid)
            poll.register(pidfd, selectors.EVENT_READ, 'dead')
            validate_identity(before, process_identity(pid, name), name, pid)
            attach_start = time.monotonic()
            tracer = launch(trace_command(pid, agent, limit, supervisor), ('trace', 'diagnostics'))
            while b'\n' not in buffers['diagnostics']:
                need(tracer.poll() is None, 'attach failed')
                pump()
            need(attachments(buffers['diagnostics']) == [pid] and tracer.poll() is None,
                 'attach not confirmed')
            attached_pid = tracer_pid(pid)
            after = target(name, agent, directory, 'after', command)
            evidence.update(pid=pid, before_attach=before, after_attach=after, tracer_pid=attached_pid)
            verify_attachment(evidence, name)
            if agent:
                import agent_m1
                agent_m1.review(directory, name, evidence)
            need(tracer_pid(pid) == attached_pid and not any(k.fd == pidfd for k, _ in poll.select(0)),
                 'lost attachment')
            poll.unregister(pidfd)
            (directory / 'attachment').write_text(json.dumps(evidence))
            (directory / 'tracer-pid').write_text(str(attached_pid))
            need(len(payload) < 32768, 'oversize input')
            # A stalled reader must never defeat the wall deadline.
            os.set_blocking(job.stdin.fileno(), False)
            remaining = payload + b'\n'
            with selectors.DefaultSelector() as writable:
                writable.register(job.stdin, selectors.EVENT_WRITE)
                while remaining:
                    need(writable.select(max(0, deadline - time.monotonic()))
                         and time.monotonic() < deadline and tracer.poll() is None, 'bootstrap timeout')
                    sent = job.stdin.write(remaining)
                    need(sent, 'incomplete bootstrap input')
                    remaining = remaining[sent:]
            job.stdin.close()
            if diagnostic == 'tracer':
                # No workload release after this point. Let the privileged
                # deadline fire first against a fixed, self-bounded sleeper.
                deadline = attach_start + limit + 4
                while tracer.poll() is None:
                    if poll.select(.05):
                        pump()
                    need(time.monotonic() < deadline, 'privileged tracer outlived grace')
                evidence.update(tracer=tracer.returncode, elapsed=time.monotonic() - attach_start)
                need(job.poll() is None and not Path(f'/proc/{attached_pid}').exists(),
                     'tracer termination unconfirmed')
                docker('kill', name)
            try:
                while poll.get_map():
                    pump()
            except Blocked as exc:
                if diagnostic != 'wall' or str(exc) != 'timeout or missing telemetry':
                    raise
                evidence['elapsed'] = time.monotonic() - started
                need(job.poll() is None and tracer.poll() is None, 'premature termination')
                docker('kill', name)
                deadline = time.monotonic() + 4
                while poll.get_map():
                    pump()
            evidence.update(tracer=tracer.wait(timeout=2), rc=job.wait(timeout=2))
            if diagnostic is None:
                need(evidence['tracer'] == 0, 'tracer failure')
                decode(buffers['trace'], buffers['diagnostics'], pid, evidence['rc'])
            return evidence
        except BaseException as exc:
            if agent and not (directory / 'attachment').exists():
                import agent_m1
                reason = str(exc)[:256] if isinstance(exc, Blocked) else type(exc).__name__
                agent_m1.private(directory, 'admission-error', reason)
                raise Blocked(reason) from exc
            raise
        finally:
            try:
                if pidfd is not None:
                    os.close(pidfd)
                finish(processes, name, directory, buffers)
            finally:
                if attached_pid is not None:
                    need(not Path(f'/proc/{attached_pid}').exists(), 'attached tracer PID remains')
