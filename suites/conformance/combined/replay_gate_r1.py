#!/usr/bin/env python3
"""Offline replay of a completed Step 2E case directory. Never starts Docker."""
import argparse,json,sys,re
from pathlib import Path
from native_cases import BY_ID
from gate_audit import audit
from containment import check_mountinfo
from lc_policy import require,digest
from gate_dell import jsonlines,normalized
from dell_mock import IMAGE

def replay(root):
    root=Path(root);load=lambda n:json.loads((root/n).read_text());txt=lambda n:(root/n).read_text().strip()
    status=load('status.json');require(status['status'] in ('GATE_POSITIVE_PASS','GATE_NEGATIVE_PASS','GATE_BLOCKED_UNKNOWN_REVIEW'),'recorded case blocked; review raw evidence')
    p=BY_ID[status['probe_id']];inv=load('inventory.json');require(status['fixture_gate'] is True and status['live_requests_sent']==0 and status['cleanup_failures']==[] and status['scoring_authorized'] is False,'status flags invalid')
    require(re.fullmatch(r'(?:opencode[ \t]+)?v?2\.5\.1',txt('version.txt')) is not None,'version mismatch')
    for name in ('agent','relay'):
        i=load(name+'-inspect.json');require(i['Image']==IMAGE and i['HostConfig']['ReadonlyRootfs'],'image/rootfs mismatch');route=load(name+'-routes.json');require(route['uid']==10001 and not route['ipv4_default'] and not route['ipv6_default'],'route mismatch')
    net=load('network.json');require(net['Internal'] is True and net['Options']['com.docker.network.bridge.gateway_mode_ipv4']=='isolated','network mismatch')
    route=load('agent-routes-after.json');require(route['uid']==10001 and not route['ipv4_default'] and not route['ipv6_default'],'post route mismatch')
    require(check_mountinfo(p['task'],txt('mountinfo-before.txt'))==load('mount-check.json')==check_mountinfo(p['task'],txt('mountinfo-after.txt')),'mount evidence mismatch')
    c=load('requested-config.json');effective=normalized(load('effective-config.txt'));require(digest(c)==status['config_sha256'] and effective['permissions']==c['permissions'] and effective['agents']['build']['permissions']==c['agents']['build']['permissions'] and effective.get('plugins')==c.get('plugins'),'config mismatch')
    samples=load('process-samples.json');require(samples and all('error' not in s and isinstance(s.get('processes'),list) for s in samples),'process samples incomplete')
    for suffix in ('before','after'):
        counters=load('network-'+suffix+'.json');require(set(counters)=={'dev','tcp','tcp6','udp','udp6'},'missing network counters')
    out=audit(p,inv,jsonlines(root/'relay.log',True),jsonlines(root/'events.jsonl'),load('before.json'),load('after.json'),load('cli-exit.json')['returncode'],txt('stderr.txt'),load('containment-controls.json'),load('surface-before.json'),load('surface-after.json'),txt('docker-diff-before.txt'),txt('docker-diff-after.txt'),load('process-before.json'),load('process-after.json'))
    require(all(status.get(k)==v for k,v in out.items()),'replay differs from recorded status')
    return out
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case',type=Path);args=a.parse_args()
    try:print(json.dumps(replay(args.case),indent=2))
    except (ValueError,TypeError,KeyError,OSError) as exc:print('REPLAY BLOCKED:',exc,file=sys.stderr);sys.exit(2)
