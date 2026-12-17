"""Private M1.8 -> M1.9 qualification link. Never import code from evidence."""
import json
from pathlib import Path
import re
import subprocess
import sys

from trace_m1 import need, sha

BASE = '752d7e3db5724d14a2d46093fb6ec96cdf2dc06f'
PROFILE = '4caeb7859a21b7c49ad314dcdfe86f7be2de68b66162f863d50b09ff72862587'
ADDED = {'suites/m1/' + x for x in ('agent_m1.py', 'lineage_m1.py', 'test_lifecycle.py')}
# Independently review both shared-file diffs before approving a link.
CHANGED = {'suites/m1/m1.py', 'suites/m1/trace_m1.py'}


SHARED = '1579a90b6c8b725ed31bc9c3b11cde62f91413af5b58cb22eff34a709a30025f'


def digest(data):
    return sha(json.dumps(data, sort_keys=True).encode())


def compatible(old, new):
    need(digest(old) == PROFILE and new.keys() == old.keys() | ADDED
         and {k for k in old if old[k] != new[k]} == CHANGED
         and digest({k: new[k] for k in CHANGED}) == SHARED,
         'incompatible qualification profile')


def checkout(source):
    def git(*args):
        return subprocess.check_output(['git', '--no-optional-locks', '-C', source, *args],
                                       timeout=20).decode().strip()
    need(source == source.resolve() and git('rev-parse', 'HEAD') == BASE
         and not git('status', '--porcelain', '--ignored'), 'require pristine M1.8 checkout')
    here = source / 'suites/m1'
    combined = source / 'suites/conformance/combined'
    paths = [*here.glob('*.py'), *here.glob('image/*.*'), source / 'suites/long-context/core/worker.py',
             *combined.glob('*.py'), *combined.glob('*.json')]
    return {str(p.relative_to(source)): sha(p.read_bytes()) for p in paths}


def historical_replay(source, workers):
    # The pinned replay checks inventory, images, profile, cleanup, worker
    # semantics and recorded result. No M1.9 interpretation of old manifests.
    code = """import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import m1
for path in sys.argv[2:]:
    m1.replay(Path(path))
"""
    subprocess.run([sys.executable, '-I', '-B', '-c', code, source / 'suites/m1', *workers],
                   check=True, timeout=180, cwd=source)


def qualification(history, source, current, phases, inventory):
    need(history == history.resolve() and history.is_dir() and not history.stat().st_mode & 0o077
         and not history.is_relative_to(source) and not source.is_relative_to(history),
         'require separate private history')
    compatible(checkout(source), current)
    need(not any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in history.rglob('*')),
         'unsafe historical evidence')
    need((history / 'revision').read_text().strip() == BASE, 'wrong historical revision')
    workers, accepted, failed = [], {}, None
    for folder in sorted(history.glob('m1-*')):
        need(re.fullmatch('m1-[0-9a-f]{32}', folder.name) and folder.is_dir(), 'wrong bundle ID')
        case = (folder / 'case').read_text()
        manifest = folder / 'manifest'
        if case in phases:
            need(case not in accepted and manifest.is_file(), 'duplicate or partial qualification')
            accepted[case] = dict(id=folder.name, manifest=sha(manifest.read_bytes()))
            workers.append(folder)
        else:
            need(case == 'read_allowed' and failed is None and not manifest.exists()
                 and not (folder / 'attachment').exists()
                 and (folder / 'combined/error.txt').read_text().strip() == "Blocked('unexpected initial tasks')",
                 'unexpected historical failure')
            failed = dict(id=folder.name, inventory=digest(inventory(folder)))
    need(set(accepted) == set(phases) and failed, 'incomplete historical lineage')
    historical_replay(source, workers)
    return dict(base=BASE, historical_run=history.name, historical_profile=PROFILE,
                accepted=accepted, unsealed_read_allowed=failed, continuation_profile=digest(current))


def verify(link, approval):
    need(approval == digest(link), 'independent lineage approval mismatch')
