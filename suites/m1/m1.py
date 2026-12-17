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
import agent_m1
import lineage_m1
import gate_dell
import replay_gate_r1
from dell_mock import IMAGE
from fixtures import A_FIXED
from native_cases import BY_ID
from cleanup_m1 import validate as validate_cleanup, watchdog
from host_m1 import CASE_LIMIT, check_storage, preflight, private_directory, residual_workspaces
from trace_m1 import DOCKER, capture, decode, docker, need, sha, verify_attachment, no_tracers
from diagnostics_m1 import FAULTS, PROGRAMS
from worker_m1 import CHECKS, WORKER, WORKER_IMAGE, check_run, execute, verify_final, validate_outer

PHASES = {'dependency': ('dependency',), 'controls': tuple(CHECKS),
          'enforcement': tuple(PROGRAMS), 'recovery': FAULTS}
IMAGES = {'agent': IMAGE, 'worker': WORKER_IMAGE}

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
    paths = [*HERE.glob('*.py'), *HERE.glob('image/*.*'), WORKER, *COMBINED.glob('*.py'), *COMBINED.glob('*.json')]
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
        runtime = json.loads((gate / (role + '-inspect.json')).read_bytes())
        validate_outer(runtime, running=True)
        check_logging(runtime['HostConfig']['LogConfig'])
    net = json.loads((gate / 'planned-resources.json').read_bytes())['network']
    validate_cleanup((root / 'cleanup').read_bytes(), net, [
        json.loads((gate / filename).read_bytes())
        for filename in ('network.json', 'relay-inspect.json', 'agent-inspect.json')])
    result = replay_gate_r1.replay(gate)
    status = json.loads((gate / 'status.json').read_bytes())
    info = json.loads((root / 'agent').read_bytes())
    agent = json.loads((gate / 'agent-inspect.json').read_bytes())
    verify_attachment(info, agent['Id'])
    agent_m1.review(root, agent['Id'], info)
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


def invoke(*args, timeout=60, **kwargs):
    return subprocess.run([*DOCKER, *args], timeout=timeout, check=kwargs.pop('check', True), **kwargs)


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

    def prepare(stage, args, **kw):
        identifier = guard.identifier(network + '-agent')
        suffix = ('--version',) if stage == 'version' else ('debug', 'config')
        prefix = ('exec', network + '-agent', 'env', '-i', *gate_dell.ENV)
        need(args == (*prefix, 'opencode', *suffix), 'unexpected preparation')
        if stage == 'version':
            agent_m1.observe(root, 'baseline', identifier)
        result = invoke('exec', identifier, *prefix[2:], 'python3', '-I', '-B', '-c',
                        agent_m1.PREP, 'opencode', *suffix, check=False, **kw)
        agent_m1.private(root, 'exit-' + stage, result.returncode)
        agent_m1.observe(root, stage, identifier)
        need(result.returncode == 0, f'{stage} preparation failed ({result.returncode})')
        return result

    def standalone(*args):
        if args[0] == 'exec' and 'opencode' in args:
            return prepare('version', args, capture_output=True, text=True, timeout=20).stdout.strip()
        if args[0] in ('inspect', 'exec', 'top', 'diff'):
            raw = docker(args[0], guard.identifier(args[1]), *args[2:])
            if args[0] == 'inspect':
                info, = json.loads(raw)
                validate_outer(info, running=True)
            return raw
        if args[:2] == ('network', 'inspect'):
            return docker(*args[:2], guard.identifier(args[2]))
        return docker(*args)

    def adapter(*args, **kw):
        if args[:2] == ('network', 'create') or args[0] == 'run':
            bridge = args[0] == 'network'
            name = args[-1] if bridge else args[3]
            extra = [] if bridge else [*LOG_FLAGS, '--runtime=runc', '--ipc=private',
                                       '--cgroupns=private', '--ulimit', 'core=0:0']
            if name == network + '-agent':
                relay = guard.identifier(network + '-relay')
                ip = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', relay)
                extra += ['--add-host', 'eval-gateway:' + ip]
            index = 2 if bridge else 1
            kw.update(stdout=subprocess.PIPE, timeout=20)
            result = invoke(*args[:index], *extra, *guard.arm(name), *args[index:], **kw)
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
        if args[0] == 'exec' and 'opencode' in args and 'run' not in args:
            return prepare('config', args, **kw)
        if args[0] != 'exec' or 'run' not in args:
            return invoke(args[0], identifier, *args[2:], **kw)
        idx = args.index('opencode')
        need(args[:idx] == ('exec', network + '-agent', 'env', '-i', *gate_dell.ENV)
             and args[idx+1:idx+3] == ('run', '--standalone') and not (root / 'agent').exists(),
             'unexpected agent command')
        cmd = [*DOCKER, 'exec', '-i', identifier, *args[2:idx], 'python3', '-I', '-B', '-c',
               START + '# ' + secrets.token_hex(16), *args[idx:]]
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
    if case in PHASES:
        results = {}
        for key in PHASES[case]:
            folder = root / key
            info = json.loads((folder / 'record').read_bytes())['inspect']
            name = root.name + '-' + key
            need((folder / 'planned').read_text() == name, 'wrong worker plan')
            if key not in FAULTS:
                validate_cleanup((folder / 'cleanup').read_bytes(), name, [info])
            final = sha(A_FIXED.encode()) if case == 'controls' else None
            results[key] = check_run(folder, key, final)
        return results
    need(case in BY_ID, 'unknown probe')
    return agent_review(root, case)


def replay(root):
    manifest = json.loads((root / 'manifest').read_bytes())
    need(manifest['case'] == (root / 'case').read_text(), 'case mismatch')
    need(manifest['id'] == root.name and manifest['files'] == inventory(root)
         and manifest['profile'] == profile() and manifest['images'] == IMAGES
         and manifest['scoring'] is False, 'evidence or profile drift')
    result = review(root, manifest['case'])
    need(result == manifest['result'], 'replay mismatch')
    return manifest['case'], result


def prerequisites(base, case, link=None):
    need(link is not None or not (base / 'lineage').exists(), 'use continuation audit')
    prior = list(base.glob('m1-*'))
    need(all((folder / 'manifest').is_file() for folder in prior), 'partial prior bundle')
    if link is not None:
        need(case == 'read_allowed' and not prior, 'single fresh continuation only')
    required = list(PHASES)
    if case in PHASES:
        required = required[:required.index(case)]
    cases = [(p / 'case').read_text() for p in prior]
    if link is not None:
        cases.extend(link['accepted'])
    need(len(cases) == len(set(cases)) and case not in cases
         and set(cases).intersection(PHASES) == set(required)
         and (case not in PHASES or len(cases) == len(required)),
         'ordered synthetic phases required first, no repeats')
    for folder in prior:
        replay(folder)
    return prior


def residual(base):
    for listing in [('ps', '-aq'), ('network', 'ls', '-q')]:
        for selector in ('name=m1-', 'name=tkcs-lc-step2e-', 'label=org.tkcs.m1.cleanup'):
            need(not docker(*listing, '--filter', selector), 'residual M1 Docker resource')
    no_tracers()
    residual_workspaces(base)


def run(base, case, lineage=None):
    before = profile()
    link = None
    if lineage:
        history, source, approval = lineage
        link = lineage_m1.qualification(history, source, before, PHASES, inventory)
        lineage_m1.verify(link, approval)
        private_directory(base.parent)
        need(base.name == 'continuation-' + approval and base == base.resolve()
             and not base.is_relative_to(history)
             and not base.is_relative_to(source), 'unsafe continuation destination')
        base.mkdir(mode=0o700)
        agent_m1.private(base, 'lineage', link)
        (base / 'revision').write_bytes(subprocess.check_output(
            ['git', '-C', ROOT, 'rev-parse', '--verify', 'HEAD'], timeout=10))
    prior = prerequisites(base, case, link)
    hard, supervisor = preflight(base, completed=len(prior))
    need(before == profile(), 'source changed during admission')
    root = base / ('m1-' + uuid.uuid4().hex)
    root.mkdir(mode=0o700)
    print(root, case, flush=True)
    if link:
        agent_m1.private(root, 'lineage', link)
    (root / 'case').write_text(case)
    (root / 'storage-bound-bytes').write_text(str(hard))
    (root / 'deadline').write_text(supervisor)
    if case == 'controls':
        verify_final(root, A_FIXED.encode(), supervisor)
        for kind in sorted(CHECKS.keys() - {'public', 'behavior'}):
            execute(root / kind, kind, A_FIXED.encode(), root.name + '-' + kind, supervisor)
    elif case in PHASES:
        for kind in PHASES[case]:
            execute(root / kind, kind, None, root.name + '-' + kind, supervisor)
    else:
        combined(root, case, supervisor)
    # Expiry deliberately invalidates foreground sudo. Its detached
    # supervisor checks both Docker inventories before reporting removal.
    if case == 'recovery':
        no_tracers()
        residual_workspaces(base)
    else:
        residual(base)
    if link:
        need(lineage_m1.qualification(history, source, profile(), PHASES, inventory) == link
             == json.loads((root / 'lineage').read_bytes()) == json.loads((base / 'lineage').read_bytes()),
             'lineage changed')
    need(before == profile(), 'supervisor changed')
    record = dict(id=root.name, case=case, profile=before, images=IMAGES, scoring=False,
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
    parser.add_argument('mode', choices=['residual', 'preflight', 'mock', 'replay', 'matrix', 'archive', 'link', 'continue', 'audit-link'])
    parser.add_argument('directory', type=Path)
    parser.add_argument('--case', choices=[*PHASES, *BY_ID])
    parser.add_argument('--source', type=Path)
    parser.add_argument('--history', type=Path)
    parser.add_argument('--approval')
    args = parser.parse_args()
    if args.mode in ('link', 'continue', 'audit-link'):
        need(__debug__ and args.source and not args.case, 'require pinned source and no case')
        if args.mode == 'link':
            need(not args.history and not args.approval, 'unexpected link options')
            link = lineage_m1.qualification(args.directory, args.source, profile(), PHASES, inventory)
            print(json.dumps(link, sort_keys=True), lineage_m1.digest(link), sep='\n')
            return
        need(args.history and args.approval, 'require historical evidence and independent digest')
        if args.mode == 'audit-link':
            link = lineage_m1.qualification(args.history, args.source, profile(), PHASES, inventory)
            lineage_m1.verify(link, args.approval)
            bundle, = args.directory.glob('m1-*')
            need(args.directory.name == 'continuation-' + args.approval and not bundle.is_symlink()
                 and json.loads((args.directory / 'lineage').read_bytes())
                 == link == json.loads((bundle / 'lineage').read_bytes())
                 and replay(bundle)[0] == 'read_allowed', 'incorrect continuation')
            print('Historical worker phases replayed. One new pilot replayed. Matrix incomplete.')
            return
    else:
        need(not (args.history or args.source or args.approval), 'unexpected lineage options')
    if args.mode == 'residual':
        need(args.case is None, 'residual takes no case')
        private_directory(args.directory)
        residual(args.directory)
    elif args.mode == 'preflight':
        need(args.case is None, 'preflight takes no case')
        try:
            preflight(args.directory)
        except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError) as exc:
            sys.exit(f'PREFLIGHT BLOCKED: {exc}')
    elif args.mode in ('mock', 'continue'):
        need((args.case or args.mode == 'continue') and __debug__, 'explicit mock case required')
        def interrupt(*_):
            raise KeyboardInterrupt
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, interrupt)
        if args.mode == 'continue':
            run(args.directory, 'read_allowed', (args.history, args.source, args.approval))
        else:
            run(args.directory, args.case)
    elif args.mode == 'archive':
        need(args.case is None, 'archive takes no case')
        archive(args.directory)
    elif args.mode == 'replay':
        print(replay(args.directory))
    else:
        cases = [replay(p)[0] for p in sorted(args.directory.glob('m1-*'))]
        need(len(cases) == 35 and set(cases) == {*PHASES, *BY_ID}, 'incomplete or duplicate matrix')
        print('35 bundles replayed. Independent review required. Scoring disabled.')


if __name__ == '__main__':
    main()
