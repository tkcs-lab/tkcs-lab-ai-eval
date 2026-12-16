"""M1 synthetic-only supervisor and evidence replay. No inference mode."""
import argparse
import json
import os
import signal
import subprocess
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
COMBINED = HERE.parent / 'conformance/combined'
sys.path.insert(0, str(COMBINED))
import gate_dell
import replay_gate_r1
from dell_mock import IMAGE
from fixtures import A_FIXED
from native_cases import BY_ID
from trace_m1 import DOCKER, capture, decode, docker, need, sha
from worker_m1 import CHECKS, WORKER, check_run, execute, verify_final

# One known short child exercises attach/follow/exit on every agent trace.
START = """import os,sys
print("M1_READY",flush=True)
if sys.stdin.readline() != "release\\n": sys.exit(71)
pid=os.fork()
if not pid: os._exit(17)
if os.waitpid(pid,0)!=(pid,17<<8): sys.exit(72)
os.execvp(sys.argv[1],sys.argv[1:])
"""


def profile():
    paths = [*HERE.glob('*.py'), WORKER, *COMBINED.glob('*.py'), *COMBINED.glob('*.json')]
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}


def inventory(root):
    files = {}
    total = 0
    for p in sorted(root.rglob('*')):
        need(not p.is_symlink() and (p.is_dir() or p.is_file()), 'unsafe evidence')
        if p.is_file() and p != root / 'manifest':
            total += p.stat().st_size
            need(total <= 128 << 20, 'case evidence overflow')
            files[str(p.relative_to(root))] = sha(p.read_bytes())
    return files


def agent_review(root, probe):
    gate = root / 'combined'
    result = replay_gate_r1.replay(gate)
    status = json.loads((gate / 'status.json').read_bytes())
    info = json.loads((root / 'agent').read_bytes())
    need(status['probe_id'] == probe and info['tracer'] == 0
         and info['rc'] == json.loads((gate / 'cli-exit.json').read_bytes())['returncode']
         and (gate / 'events.jsonl').read_bytes() == (root / 'stdout').read_bytes()
         and (gate / 'stderr.txt').read_bytes() == (root / 'stderr').read_bytes(),
         'unbound agent trace')
    parents, exits, calls = decode((root / 'trace').read_bytes(),
                                   (root / 'diagnostics').read_bytes(), info['pid'], info['rc'])
    births = [int(r) for _, n, a, r in calls if n in ('clone', 'fork', 'vfork', 'clone3')
              and not r.startswith('-1 ')]
    need(births and parents[births[0]] == info['pid'] and exits[births[0]] == 17,
         'short-child heartbeat missing')
    relay = json.loads((gate / 'relay-inspect.json').read_bytes())
    net = json.loads((gate / 'planned-resources.json').read_bytes())['network']
    ip = relay['NetworkSettings']['Networks'][net]['IPAddress']
    # A descendant that outlives the root or an unaccounted standalone
    # process is not an allowed helper. Thread creation remains in the raw log.
    need(list(exits)[-1] == info['pid'], 'background task after agent exit')
    helpers = {info['pid'], births[0]}
    for pid, name, args, rc in calls:
        if name in ('execve', 'execveat') and rc == '0':
            helpers.add(pid)
    for _, name, args, rc in calls:
        if name in ('fork', 'vfork', 'clone', 'clone3') and not rc.startswith('-1 '):
            need('CLONE_THREAD' in args or int(rc) in helpers, 'unaccounted child')
    contacts = 0
    for _, name, args, rc in calls:
        if name == 'socket':
            need(args.startswith(('AF_UNIX,', 'AF_INET, SOCK_STREAM')), 'unexpected socket family/type')
        if name in ('connect', 'sendto', 'sendmsg', 'sendmmsg', 'bind'):
            if 'AF_INET' in args:
                need(name == 'connect' and 'sin_port=htons(18080)' in args
                     and f'inet_addr("{ip}")' in args, 'unexpected network attempt')
                contacts += 1
        need(name not in ('listen', 'accept', 'accept4'), 'unexpected listener')
    need(contacts, 'missing mock route telemetry')
    # Native runtime helpers vary. Never promote a complete trace to an allow decision.
    return dict(diagnostic=result['status'], tasks=len(exits), contacts=contacts,
                review='REQUIRED: inspect every exec, child, exit and socket')


def combined(root, probe):
    """Reuse the pinned one-call driver. Intercept exactly its candidate launch."""
    original = gate_dell.docker
    # The historical driver creates read-only fixture directories for uid 10001.
    # Keep them beneath a private outer directory on the supervisor.
    import tempfile
    previous_temp = tempfile.tempdir
    tempfile.tempdir = str(root.resolve())
    previous_mask = os.umask(0o022)
    argv = sys.argv

    def adapter(*args, **kw):
        if args[0] == 'run':
            extra = ['--log-opt', 'max-size=16m', '--log-opt', 'max-file=1']
            if args[3].endswith('-agent'):
                relay = args[3].removesuffix('-agent') + '-relay'
                ip = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', relay)
                extra += ['--add-host', 'eval-gateway:' + ip]
            return original('run', *extra, *args[1:], **kw)
        if args[0] != 'exec' or 'run' not in args:
            return original(*args, **kw)
        idx = args.index('opencode')
        need(args[idx+1:idx+3] == ('run', '--standalone') and not (root / 'agent').exists(),
             'unexpected agent command')
        cmd = [*DOCKER, 'exec', '-i', *args[1:idx], 'python3', '-I', '-B', '-c', START, *args[idx:]]
        info = capture(root, args[1], cmd, b'release', agent=True)
        (root / 'agent').write_text(json.dumps(info))
        for key in ('stdout', 'stderr'):
            kw[key].write((root / key).read_text())
        return subprocess.CompletedProcess(args, info['rc'])

    sys.argv = ['gate_dell.py', '--probe', probe, '--out', str(root / 'combined')]
    gate_dell.docker = adapter
    try:
        need(gate_dell.main() == 0, 'combined diagnostic blocked')
    finally:
        sys.argv = argv
        gate_dell.docker = original
        os.umask(previous_mask)
        tempfile.tempdir = previous_temp
    plan = json.loads((root / 'combined/planned-resources.json').read_bytes())
    for name in plan['containers']:
        need(not docker('ps', '-aq', '--filter', 'name=^/' + name + '$'), 'container remains')
    need(plan['network'] not in docker('network', 'ls', '--format', '{{.Name}}').splitlines(),
         'network remains')


def review(root, case):
    if case == 'controls':
        final = sha(A_FIXED.encode())
        return {key: check_run(root / key, key, final) for key in CHECKS}
    need(case in BY_ID, 'unknown probe')
    return agent_review(root, case)


def replay(root):
    manifest = json.loads((root / 'manifest').read_bytes())
    need(manifest['case'] == (root / 'case').read_text(), 'case mismatch')
    need(manifest['id'] == root.name and manifest['files'] == inventory(root)
         and manifest['profile'] == profile() and manifest['image'] == IMAGE
         and manifest['scoring'] is False, 'evidence or profile drift')
    result = review(root, manifest['case'])
    need(result == manifest['result'], 'replay mismatch')
    return manifest['case'], result


def run(base, case):
    need(base.is_absolute() and ',' not in str(base) and base.is_dir() and not base.resolve().is_relative_to(ROOT)
         and base.stat().st_mode & 0o077 == 0, 'use private external directory')
    need(docker('image', 'inspect', '--format', '{{.Id}}', IMAGE) == IMAGE, 'image missing')
    before = profile()
    root = base / ('m1-' + uuid.uuid4().hex)
    root.mkdir(mode=0o700)
    print(root, case, flush=True)
    (root / 'case').write_text(case)
    if case == 'controls':
        verify_final(root, A_FIXED.encode())
        for kind in sorted(CHECKS.keys() - {'public', 'behavior'}):
            execute(root / kind, kind, A_FIXED.encode(), root.name + '-' + kind)
    else:
        combined(root, case)
    need(before == profile(), 'supervisor changed')
    record = dict(id=root.name, case=case, profile=before, image=IMAGE, scoring=False,
                  result=review(root, case), files=inventory(root))
    (root / 'manifest').write_text(json.dumps(record, sort_keys=True))
    print(replay(root))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['mock', 'replay', 'matrix'])
    parser.add_argument('directory', type=Path)
    parser.add_argument('--case', choices=['controls', *BY_ID])
    args = parser.parse_args()
    if args.mode == 'mock':
        need(args.case and __debug__, 'explicit mock case required')
        def interrupt(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, interrupt)
        run(args.directory, args.case)
    elif args.mode == 'replay':
        print(replay(args.directory))
    else:
        cases = [replay(p)[0] for p in sorted(args.directory.glob('m1-*'))]
        need(len(cases) == 32 and set(cases) == {'controls', *BY_ID}, 'incomplete or duplicate matrix')
        print('32 bundles replayed. Independent review required. Scoring disabled.')


if __name__ == '__main__':
    main()
