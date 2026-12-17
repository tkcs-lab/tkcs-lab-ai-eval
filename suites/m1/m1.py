"""M1 synthetic-only supervisor and evidence replay. No inference mode."""
import argparse
from types import SimpleNamespace
import secrets
import hashlib
import json
import os
import signal
import subprocess
import sys
import tarfile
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
from cleanup_m1 import validate as validate_cleanup, watchdog
from host_m1 import CASE_LIMIT, check_storage, preflight, private_directory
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
            need(total <= CASE_LIMIT, 'case evidence overflow')
            files[str(p.relative_to(root))] = sha(p.read_bytes())
    return files


LOG_FLAGS = ['--log-driver=json-file', '--log-opt', 'max-size=16m', '--log-opt', 'max-file=1']


def check_logging(log):
    need(log['Type'] == 'json-file' and log['Config']['max-size'] == '16m'
         and log['Config']['max-file'] == '1', 'unverified Docker log limits')


def agent_review(root, probe):
    gate = root / 'combined'
    for role in ('agent', 'relay'):
        check_logging(json.loads((gate / (role + '-inspect.json')).read_bytes())['HostConfig']['LogConfig'])
    net = json.loads((gate / 'planned-resources.json').read_bytes())['network']
    validate_cleanup((root / 'cleanup').read_bytes(), net, [
        json.loads((gate / filename).read_bytes())
        for filename in ('network.json', 'relay-inspect.json', 'agent-inspect.json')])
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


def combined(root, probe, supervisor='gnu'):
    """Reuse the pinned one-call driver. Intercept exactly its candidate launch."""
    original, output, randomness = gate_dell.docker, gate_dell.output, gate_dell.secrets
    suffix = secrets.token_hex(5)
    network = 'tkcs-lc-step2e-' + suffix

    def planned_suffix(size):
        need(size == 5, 'unexpected network plan')
        return suffix
    # The historical driver creates read-only fixture directories for uid 10001.
    # Keep them beneath a private outer directory on the supervisor.
    import tempfile
    previous_temp = tempfile.tempdir
    tempfile.tempdir = str(root.resolve())
    previous_mask = os.umask(0o022)
    argv = sys.argv

    def standalone(*args):
        if args[0] in ('inspect', 'exec', 'top', 'diff'):
            return output(args[0], guard.identifier(args[1]), *args[2:])
        if args[:2] == ('network', 'inspect'):
            return output(*args[:2], guard.identifier(args[2]))
        return output(*args)

    def adapter(*args, **kw):
        if args[:2] == ('network', 'create') or args[0] == 'run':
            bridge = args[0] == 'network'
            name = args[-1] if bridge else args[3]
            extra = [] if bridge else LOG_FLAGS.copy()
            if name == network + '-agent':
                relay = guard.identifier(network + '-relay')
                ip = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', relay)
                extra += ['--add-host', 'eval-gateway:' + ip]
            index = 2 if bridge else 1
            kw.update(stdout=subprocess.PIPE, timeout=20)
            result = original(*args[:index], *extra, *guard.arm(name), *args[index:], **kw)
            identifier = result.stdout.decode('ascii').strip()
            guard.bind(name, identifier)
            if not bridge:
                check_logging(json.loads(docker('inspect', '-f', '{{json .HostConfig.LogConfig}}', identifier)))
            return result
        if args[0] == 'rm' or args[:2] == ('network', 'rm'):
            # The frozen driver's first removal closes the whole plan before
            # workspace disposal. Never forward a name-based deletion.
            guard.finish()
            return subprocess.CompletedProcess(args, 0)
        need(args[0] in ('logs', 'exec'), 'unexpected driver operation')
        identifier = guard.identifier(args[1])
        if args[0] != 'exec' or 'run' not in args:
            return original(args[0], identifier, *args[2:], **kw)
        idx = args.index('opencode')
        need(args[idx+1:idx+3] == ('run', '--standalone') and not (root / 'agent').exists(),
             'unexpected agent command')
        cmd = [*DOCKER, 'exec', '-i', identifier, *args[2:idx], 'python3', '-I', '-B', '-c', START, *args[idx:]]
        info = capture(root, identifier, cmd, b'release', agent=True, supervisor=supervisor)
        (root / 'agent').write_text(json.dumps(info))
        for key in ('stdout', 'stderr'):
            kw[key].write((root / key).read_text())
        return subprocess.CompletedProcess(args, info['rc'])

    sys.argv = ['gate_dell.py', '--probe', probe, '--out', str(root / 'combined')]
    gate_dell.docker, gate_dell.output = adapter, standalone
    gate_dell.secrets = SimpleNamespace(token_hex=planned_suffix)
    try:
        with watchdog(network, root) as guard:
            need(gate_dell.main() == 0, 'combined diagnostic blocked')
    finally:
        sys.argv = argv
        gate_dell.docker, gate_dell.output, gate_dell.secrets = original, output, randomness
        os.umask(previous_mask)
        tempfile.tempdir = previous_temp


def review(root, case):
    if case == 'controls':
        for key in CHECKS:
            folder = root / key
            info = json.loads((folder / 'record').read_bytes())['inspect']
            validate_cleanup((folder / 'cleanup').read_bytes(), root.name + '-' + key, [info])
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
    prior = list(base.glob('m1-*'))
    need(all((folder / 'manifest').is_file() for folder in prior), 'partial prior bundle')
    if case == 'controls':
        need(not prior, 'controls require a fresh run')
    else:
        controls = [folder for folder in prior if (folder / 'case').read_text() == 'controls']
        need(len(controls) == 1 and replay(controls[0])[0] == 'controls', 'isolated worker controls required first')
    hard, supervisor = preflight(base, completed=len(prior))
    before = profile()
    root = base / ('m1-' + uuid.uuid4().hex)
    root.mkdir(mode=0o700)
    print(root, case, flush=True)
    (root / 'case').write_text(case)
    (root / 'storage-bound-bytes').write_text(str(hard))
    (root / 'deadline').write_text(supervisor)
    if case == 'controls':
        verify_final(root, A_FIXED.encode(), supervisor)
        for kind in sorted(CHECKS.keys() - {'public', 'behavior'}):
            execute(root / kind, kind, A_FIXED.encode(), root.name + '-' + kind, supervisor)
    else:
        combined(root, case, supervisor)
    need(before == profile(), 'supervisor changed')
    record = dict(id=root.name, case=case, profile=before, image=IMAGE, scoring=False,
                  result=review(root, case), files=inventory(root))
    (root / 'manifest').write_text(json.dumps(record, sort_keys=True))
    print(replay(root))


def archive(run):
    """Keep the original and any interrupted archive on the same bounded store."""
    private_directory(run)
    parent = run.parent
    device = parent.stat().st_dev
    required = 1 << 20
    for entry in (run, *run.rglob('*')):
        need(not entry.is_symlink() and entry.stat().st_dev == device
             and (entry.is_dir() or entry.is_file()), 'unsafe archive input')
        required += entry.stat().st_size + 4096
    check_storage(parent, required + required // 100)
    target = parent / (run.name + '.tar.gz')
    digest = parent / (target.name + '.sha256')
    with target.open('xb') as sink:
        with tarfile.open(fileobj=sink, mode='w:gz') as tar:
            tar.add(run, arcname='.')
    with target.open('rb') as source, digest.open('x') as out:
        out.write(hashlib.file_digest(source, 'sha256').hexdigest() + '  ' + target.name + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['preflight', 'mock', 'replay', 'matrix', 'archive'])
    parser.add_argument('directory', type=Path)
    parser.add_argument('--case', choices=['controls', *BY_ID])
    args = parser.parse_args()
    if args.mode == 'preflight':
        need(args.case is None, 'preflight takes no case')
        try:
            preflight(args.directory)
        except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError) as exc:
            sys.exit(f'PREFLIGHT BLOCKED: {exc}')
    elif args.mode == 'mock':
        need(args.case and __debug__, 'explicit mock case required')
        def interrupt(*_):
            raise KeyboardInterrupt
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, interrupt)
        run(args.directory, args.case)
    elif args.mode == 'archive':
        need(args.case is None, 'archive takes no case')
        archive(args.directory)
    elif args.mode == 'replay':
        print(replay(args.directory))
    else:
        cases = [replay(p)[0] for p in sorted(args.directory.glob('m1-*'))]
        need(len(cases) == 32 and set(cases) == {'controls', *BY_ID}, 'incomplete or duplicate matrix')
        print('32 bundles replayed. Independent review required. Scoring disabled.')


if __name__ == '__main__':
    main()
