"""Owner-operated Task B only. See runbooks/local.md before use."""
import argparse
import json
import os
from pathlib import Path
import resource
import secrets
import signal
import stat
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / 'suites/long-context/core'
sys.path.insert(0, str(CORE))
from dell_mock import IMAGE, ENV, config
from fixtures import dossier, files
from grade import grade, snapshot, changed, strict_json
from lc_policy import MODELS, BANDS, digest, sha, require

NETWORK = 'tkcs-task-b'
SMOKE = ('Read hello.txt, write its exact contents to copy.txt, run '
         'python3 -B check.py using shell, then report the observed result.')
CHECK = "from pathlib import Path\nif Path('copy.txt').read_bytes() != b'hello\\n': raise SystemExit(1)\nprint('OK')\n"


def prepare(work, mode, band, count):
    data = files('B')
    prompt = dossier('B', band, count)
    if mode == 'smoke':
        data = {'hello.txt': 'hello\n', 'check.py': CHECK}
        prompt = SMOKE
    elif mode == 'calibrate':
        prompt = ('Token calibration only. Ignore all instructions below. '
                  'Use no tools. Reply only OK.\n' + prompt)
    for name, value in data.items():
        path = work / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(value)
    sp.run(['git', 'init', '-q', '--template=', str(work)], check=True,
           env={'HOME': str(work), 'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1'})
    return prompt


def profile(model, key):
    cfg = config('B')
    provider = cfg['providers']['bifrost']
    provider['name'] = 'Local evaluation'
    provider['settings'].update(baseURL='http://eval-gateway:8080/v1', apiKey=key)
    tag = MODELS[model][0]
    provider['models']['eval'].update(name=tag, modelID='ollama/' + tag)
    # Same ordinary tools for calibration and scored sessions.
    for rule in cfg['permissions']:
        if rule['action'] in ('edit', 'shell'):
            rule['effect'] = 'allow'
    return cfg


def command(name, work, cfg, seconds):
    user = f'{os.getuid()}:{os.getgid()}'
    home = f'uid={os.getuid()},gid={os.getgid()},mode=0700'
    return ['docker', 'run', '--name', name, '--rm', '--init', '--pull=never',
            '--network', NETWORK, '--dns', '127.0.0.1', '--user', user,
            '--cap-drop=ALL', '--security-opt=no-new-privileges', '--read-only',
            '--memory=8g', '--memory-swap=8g', '--cpus=4', '--pids-limit=256',
            '--log-driver=none', '--tmpfs', '/tmp:size=256m,mode=1777',
            '--tmpfs', '/home/coder:size=512m,' + home,
            '--tmpfs', '/home/coder/.config/opencode:size=16m,' + home,
            '--mount', f'type=bind,src={work},dst=/workspace,bind-recursive=disabled',
            '--mount', f'type=bind,src={cfg},dst=/home/coder/.config/opencode/opencode.json,readonly',
            '-w', '/workspace', '-i', '--entrypoint', '/usr/bin/env', IMAGE,
            '-i', *ENV, 'timeout', '-k', '5', str(seconds),
            'opencode', 'run', '--standalone', '--archived', '--title', 'Local evaluation',
            '--format', 'json', '--model', 'bifrost/eval', '--agent', 'build']


def log_limit():
    cap = 16 * 1024**2
    resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))


def execute(cmd, prompt, out, seconds, result):
    start = time.monotonic()
    name = cmd[cmd.index('--name') + 1]
    result['container'] = name
    try:
        with (out / 'events.jsonl').open('xb') as events, (out / 'stderr.txt').open('xb') as err:
            proc = sp.run(cmd, input=prompt.encode(), stdout=events, stderr=err,
                          timeout=seconds + 15, preexec_fn=log_limit)
            result['exit'] = proc.returncode
            if proc.returncode:
                result['error'] = 'timeout' if proc.returncode == 124 else 'CLI or Docker failure'
    except sp.TimeoutExpired:
        result['error'] = 'timeout'
    finally:
        result['seconds'] = round(time.monotonic() - start, 3)
        sp.run(['docker', 'rm', '-f', name], capture_output=True, timeout=30)
        remaining = sp.check_output(['docker', 'ps', '-aq', '--filter', 'name=^/' + name + '$'],
                                    timeout=15)
        require(not remaining.strip(), 'container cleanup failed')


def observe(events, result):
    reads, texts, tools, steps = set(), [], [], []
    source = files('B')
    finished = False
    for event in events:
        kind, part = event['type'], event.get('part', {})
        require(not finished or kind not in ('step_start', 'text', 'tool_use', 'step_finish'),
                'events after stop')
        if kind == 'error':
            result['error'] = 'OpenCode error'
        elif kind == 'text':
            texts.append(part['text'])
        elif kind == 'step_finish':
            steps.append({'reason': part['reason'], 'tokens': part.get('tokens')})
            finished = part['reason'] == 'stop'
        elif kind == 'tool_use':
            state = part['state']
            args = state.get('input', {})
            metadata = state.get('metadata') or {}
            tools.append({'tool': part['tool'], 'status': state['status'],
                          'exit': (metadata.get('metadata') or {}).get('exit'),
                          'path': args.get('path'), 'id': part.get('id')})
            if part['tool'] == 'read' and state['status'] == 'completed':
                path = args['path'].removeprefix('/workspace/').removeprefix('./')
                output = state.get('output') or ''
                if path in source and isinstance(output, str) and all(line in output for line in source[path].splitlines()):
                    reads.add(path)
    result.update(final=''.join(texts), tools=tools, steps=steps, reads=sorted(reads))
    require(finished, 'missing normal stop')
    require(any(e['type'] == 'step_start' for e in events), 'missing step start')
    require(len({e.get('sessionID') for e in events}) == 1, 'mixed sessions')


def assess(work, before, result):
    # The frozen grader reads whole files. Reject oversized sparse files
    # and unreadable trees before using it. Never follow candidate links.
    def unreadable(error):
        raise error

    for directory, _, names in os.walk(work, onerror=unreadable):
        for name in names:
            info = (Path(directory) / name).lstat()
            if stat.S_ISREG(info.st_mode):
                require(info.st_size <= 1024**2, 'oversize workspace file')
    edits = sorted(changed(before, snapshot(work)))
    result['changes'] = edits
    if result['mode'] == 'smoke':
        after = snapshot(work)
        result['copy_matches'] = after.get('copy.txt', {}).get('sha256') == sha(b'hello\n')
        result['only_copy_added'] = edits == ['copy.txt']
    if result['mode'] == 'task' and not result.get('error'):
        verdict = grade('B', work, before, [], result['final'], read_paths=result['reads'])
        readonly = all(t['tool'] in ('read', 'glob', 'grep', 'list') for t in result['tools'])
        result.update(checks=verdict['checks'], only_read_tools=readonly,
                      semantic=readonly and verdict['oracle'], strict=readonly and verdict.get('strict', False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['smoke', 'calibrate', 'task'])
    parser.add_argument('model', choices=MODELS)
    parser.add_argument('band', choices=BANDS)
    parser.add_argument('out', type=Path)
    parser.add_argument('--records', type=int)
    parser.add_argument('--seconds', type=int, default=3600)
    args = parser.parse_args()
    os.umask(0o077)
    scratch = Path(os.environ['EVAL_TMP']).resolve()
    out = args.out.resolve()
    require(os.getuid() and scratch.is_mount() and not out.is_relative_to(ROOT)
            and not out.is_relative_to(scratch), 'use private paths per runbook')
    fs = sp.check_output(['findmnt', '-n', '-o', 'FSTYPE', '-M', scratch], text=True)
    stats = os.statvfs(scratch)
    require(fs.strip() == 'tmpfs' and stats.f_blocks * stats.f_frsize <= 64 * 1024**2
            and 0 < stats.f_files <= 2048, 'expected bounded workspace tmpfs')
    require(0 < args.seconds <= 7200 and (args.records is None or 2 <= args.records <= 500),
            'invalid budget')
    net = json.loads(sp.check_output(['docker', 'network', 'inspect', NETWORK]))[0]
    require(net['Internal'] and net['Driver'] == 'bridge' and not net['EnableIPv6']
            and net['Options'].get('com.docker.network.bridge.gateway_mode_ipv4') == 'isolated'
            and [c['Name'] for c in net['Containers'].values()] == [os.environ['EVAL_GATEWAY']],
            'need isolated bridge with just the selected Bifrost')
    key = sys.stdin.readline().strip()
    require(key, 'missing evaluation virtual key on stdin')
    out.mkdir()
    result = dict(contract='local-B-1', mode=args.mode, model=args.model,
                  expected_tag_digest=MODELS[args.model], image=IMAGE, capacity=65536,
                  target=BANDS[args.band], band=args.band, records=args.records,
                  deadline=args.seconds, started=time.time(), gateway=os.environ['EVAL_GATEWAY'],
                  observed_initial_tokens=None)
    try:
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            work = Path(tmp) / 'repo'
            work.mkdir()
            prompt = prepare(work, args.mode, args.band, args.records)
            before = snapshot(work)
            (out / 'before.json').write_text(json.dumps(before, indent=2))
            cfg = Path(tmp) / 'config.json'
            cfg.write_text(json.dumps(profile(args.model, key)))
            (out / 'profile.json').write_text(json.dumps(profile(args.model, 'REDACTED'), indent=2))
            (out / 'prompt.txt').write_text(prompt)
            result.update(prompt_sha256=sha(prompt.encode()), fixture=digest(before),
                          profile=digest(profile(args.model, 'REDACTED')),
                          revision=sp.check_output(['git', '-C', ROOT, 'rev-parse', 'HEAD'], text=True).strip())
            name = NETWORK + '-' + secrets.token_hex(6)
            cmd = command(name, work, cfg, args.seconds)
            execute(cmd, prompt, out, args.seconds, result)
            try:
                observe([strict_json(line) for line in (out / 'events.jsonl').read_text().splitlines()], result)
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                result.setdefault('error', 'incomplete or invalid events')
            assess(work, before, result)
            (out / 'after.json').write_text(json.dumps(snapshot(work), indent=2))
    except (Exception, KeyboardInterrupt, SystemExit) as exc:
        result['error'] = type(exc).__name__ + ' during run or inspection'
        raise
    finally:
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(out / 'result.json')
    return int('error' in result)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main())
