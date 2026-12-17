"""Combined-only preparation and private, pre-release process observations."""
import json
import os
from pathlib import Path
import re

from trace_m1 import Blocked, docker, need, validate_identity

# Linux PR_SET_CHILD_SUBREAPER. Reap only exited descendants of this one
# command. Never wait out a live orphan, signal a PID, or change PID 1.
PREP = """import ctypes,os,subprocess,sys
if ctypes.CDLL(None).prctl(36,1,0,0,0) != 0: sys.exit(73)
rc=subprocess.call(sys.argv[1:])
while True:
    try: pid,status=os.waitpid(-1,os.WNOHANG)
    except ChildProcessError: break
    if not pid: sys.exit(74)
    if status: sys.exit(75)
sys.exit(rc if rc >= 0 else 76)
"""
LIMIT = 128
STAGES = ('baseline', 'version', 'config', 'before', 'after')


def private(root, name, data):
    raw = json.dumps(data, sort_keys=True).encode()
    need(len(raw) <= 65536, 'process observation overflow')
    with os.fdopen(os.open(root / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
        out.write(raw)


def describe(pid, identifier, bootstrap):
    base = Path('/proc') / str(pid)
    row = dict(pid=pid, role='unexpected', command='unknown')
    try:
        stat = (base / 'stat').read_bytes()
        fields = stat.rsplit(b')', 1)[1].split()
        comm = stat.split(b'(', 1)[1].rsplit(b')', 1)[0]
        row.update(state=fields[0].decode('ascii'), ppid=int(fields[1]), start=int(fields[19]))
        if re.fullmatch(rb'sleep|opencode|python3(?:\.[0-9]+)?', comm):
            row['command'] = comm.decode()
        group = (base / 'cgroup').read_bytes().strip()
        if group in (f'0::/docker/{identifier}'.encode(),
                     f'0::/system.slice/docker-{identifier}.scope'.encode()):
            row['cgroup'] = group.decode()
        else:
            row['cgroup'] = 'foreign'
        status = (base / 'status').read_bytes()
        ids = re.search(rb'^NSpid:\s*([0-9 \t]+)$', status, re.M)[1].split()
        row['ns_pid'] = int(ids[-1])
        row['threads'] = int(re.search(rb'^Threads:\s*([0-9]+)$', status, re.M)[1])
        with (base / 'cmdline').open('rb') as source:
            argv = source.read(65537)
        # Compare in memory only. Do not retain argv, unknown names or paths.
        if (row['threads'] == 1 and len(ids) == 2 and int(ids[0]) == pid and row['state'] in ('R', 'S')
                and row['cgroup'] != 'foreign' and len(argv) <= 65536):
            if comm == b'sleep' and argv == b'sleep\0infinity\0' and row['ns_pid'] == 1:
                row['role'] = 'idle'
            elif (bootstrap and comm.startswith(b'python3') and row['command'] != 'unknown'
                  and row['ns_pid'] > 1 and argv == bootstrap):
                row['role'] = 'bootstrap'
    except (OSError, ValueError, IndexError, TypeError):
        row.update(role='unexpected', incomplete=True)
    return row


def validate(snapshot, identifier, launch):
    rows = snapshot['tasks']
    roles = ['idle', 'bootstrap'] if launch else ['idle']
    need(snapshot['container'] == identifier and not snapshot['overflow']
         and sorted(r['role'] for r in rows) == sorted(roles)
         and len({r['pid'] for r in rows}) == len(roles), 'unexpected initial tasks')
    tasks = {}
    for row in rows:
        role = row['role']
        need(row['threads'] == 1 and row['state'] in ('R', 'S') and not row.get('incomplete')
             and (row['pid'] == snapshot['init'] and row['ns_pid'] == 1 and row['command'] == 'sleep'
                  if role == 'idle' else row['ns_pid'] > 1 and row['command'].startswith('python3')),
             'wrong agent process role')
        identity = dict(pid=row['pid'], start=row['start'], container=identifier, cgroup=row['cgroup'])
        validate_identity(identity, identity, identifier, row['pid'])
        tasks[role] = dict(identity, ns_pid=row['ns_pid'], ppid=row['ppid'], command=row['command'])
    return tasks


def observe(root, stage, identifier, command=None):
    need(stage in STAGES, 'unknown observation stage')
    expected = None
    if command:
        expected = b'\0'.join(os.fsencode(x) for x in command[command.index('python3'):]) + b'\0'
    snapshot = dict(container=identifier, tasks=[], overflow=False)
    try:
        lines = docker('top', identifier, '-eo', 'pid').splitlines()[1:]
        snapshot['overflow'] = len(lines) > LIMIT
        for line in lines[:LIMIT]:
            snapshot['tasks'].append(describe(int(line), identifier, expected))
        snapshot['init'] = int(docker('inspect', '-f', '{{.State.Pid}}', identifier))
    except (OSError, ValueError) as exc:
        raise Blocked('agent inventory unavailable') from exc
    finally:
        private(root, 'process-' + stage, snapshot)
    tasks = validate(snapshot, identifier, bool(command))
    if stage != 'baseline':
        baseline = json.loads((root / 'process-baseline').read_bytes())
        need(validate(baseline, identifier, False)['idle'] == tasks['idle'], 'idle process changed')
    return tasks


def review(root, identifier, info):
    for stage in ('version', 'config'):
        need((root / ('exit-' + stage)).read_bytes() == b'0', 'failed preparation')
    stages = {}
    for stage in STAGES:
        snapshot = json.loads((root / ('process-' + stage)).read_bytes())
        stages[stage] = validate(snapshot, identifier, stage in ('before', 'after'))
    need(all(s['idle'] == stages['before']['idle'] for s in stages.values())
         and stages['before'] == stages['after'], 'agent topology changed')
    task = stages['before']['bootstrap']
    need(all(task[k] == v for k, v in info['before_attach'].items()), 'unbound bootstrap')
