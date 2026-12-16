#!/usr/bin/env python3
"""LC offline preparation CLI. Live mode intentionally fail-closed pending adapter validation."""
import argparse,json,sys
from pathlib import Path
from lc_policy import matrix,calibration,canonical
from fixtures import build

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('matrix');b=sub.add_parser('build');b.add_argument('out');b.add_argument('--counts',type=Path);sub.add_parser('self-test');c=sub.add_parser('limits');c.add_argument('receipt',type=Path);sub.add_parser('status');sub.add_parser('run');a=p.parse_args()
    if a.cmd=='matrix':print(json.dumps(matrix(),indent=2))
    elif a.cmd=='build':print(json.dumps(build(a.out,json.loads(a.counts.read_text()) if a.counts else None),indent=2))
    elif a.cmd=='self-test':
        import unittest; result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent),pattern="test_*.py"));return 0 if result.wasSuccessful() else 1
    elif a.cmd=='limits':
        r=json.loads(a.receipt.read_text());print(json.dumps({'arithmetic_only':True,'limits':calibration(*(r[k] for k in ('D','G','R','T_ref')))},indent=2))
    else:
        print(json.dumps({'status':'BLOCKED_LIVE','reason':'actual OpenCode adapter, measured admission, containment/telemetry and calibrated route not implemented/qualified','live_requests_sent':0},indent=2));return 2 if a.cmd=='run' else 0
    return 0
if __name__=='__main__':sys.exit(main())
