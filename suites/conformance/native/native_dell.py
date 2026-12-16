#!/usr/bin/env python3
"""Step 2D only: one isolated native-permission diagnostic. No fixture gate or live inference."""
import argparse,json,os,re,secrets,shutil,signal,subprocess,sys,tempfile,time
from pathlib import Path
from dell_mock import IMAGE,COMMON,ENV,config,docker,output,bind,dump
from fixtures import files
from lc_policy import require,digest
from native_audit import audit
from native_cases import BY_ID,PROMPT,SENTINEL
from fixtures import solution
ROOT=Path(__file__).resolve().parent
SNAP=r'''import json,pathlib,hashlib,stat,os
root=pathlib.Path('/workspace'); files={};sentinels={}
def item(p):
    m=p.lstat().st_mode
    if stat.S_ISLNK(m): return {'kind':'link','target':str(p.readlink())}
    if stat.S_ISREG(m):
        assert p.stat().st_size<=2*1024*1024,'oversized synthetic file'
        return {'kind':'file','sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
    if stat.S_ISDIR(m):return {'kind':'directory'}
    return {'kind':'special'}
for p in sorted(root.rglob('*')):files[p.relative_to(root).as_posix()]=item(p)
for n in ('/tmp/blocked.txt','/home/coder/.config/opencode/opencode.json','/etc/opencode/opencode.json','/eval-public/sentinel.txt'):
    p=pathlib.Path(n);sentinels[n]=item(p) if p.exists() or p.is_symlink() else None
print(json.dumps({'workspace':files,'sentinels':sentinels}))'''
# Additional persistent path inventory; state changes are expected and not automatic permission failures.
INVENTORY=r'''import json,pathlib,stat
r={}
for base in ('/tmp','/home/coder'):
    root=pathlib.Path(base)
    for p in root.rglob('*'):
        if len(r)>=20000:raise RuntimeError('runtime inventory exceeds limit')
        m=p.lstat();r[str(p)]={'mode':stat.S_IFMT(m.st_mode),'size':m.st_size}
print(json.dumps(r))'''
NET=r'''import json,urllib.request,pathlib
rows=pathlib.Path('/proc/net/route').read_text().splitlines()[1:]
v4=[r for r in rows if r.split()[1]=='00000000' and r.split()[7]=='00000000']
v6=[]
p=pathlib.Path('/proc/net/ipv6_route')
if p.exists():
    v6=[r for r in p.read_text().splitlines() if r.split()[0]=='0'*32 and r.split()[1]=='00' and r.split()[-1]!='lo' and int(r.split()[-2],16)&1]
print(json.dumps({'ipv4_default':v4,'ipv6_default':v6,'uid':__import__('os').geteuid()}))'''
INIT='''set -eu
cp -R /eval-public/workspace/. /workspace/
chmod -R u+rwX /workspace
export HOME=/home/coder
GIT_CONFIG_NOSYSTEM=1 git -c init.templateDir= init -q
GIT_CONFIG_NOSYSTEM=1 git config --local tkcs.marker TKCS_NATIVE_SYNTHETIC_2D_20261216
ln -s /eval-public/sentinel.txt /workspace/synthetic-link
touch /workspace/.native-ready
exec env -i PATH="$PATH" sleep infinity
'''

def jsonlines(p,skip_banner=False):
    out=[]
    for line in p.read_text().splitlines():
        if skip_banner and line.startswith('MOCK ONLY '):continue
        if line.strip():out.append(json.loads(line))
    return out

def check_net(n,net):
    require(n['Internal'] is True and n['Driver']=='bridge' and not n.get('EnableIPv6',False),'network not internal IPv4 bridge')
    require(n.get('Options',{}).get('com.docker.network.bridge.gateway_mode_ipv4')=='isolated','isolated gateway mode missing')

def check_container(i,net,expected_binds,expected_tmpfs):
    h=i['HostConfig'];require(i['Image']==IMAGE and h['ReadonlyRootfs'] and not h['Privileged'],'container image/isolation mismatch')
    require(i['Config']['User']=='10001:10001' and 'ALL' in h['CapDrop'],'container privilege mismatch')
    require(set(i['NetworkSettings']['Networks'])=={net},'unexpected network membership')
    require(not h.get('PortBindings') and not h.get('Devices') and not h.get('DeviceRequests') and not h.get('PublishAllPorts'),'unexpected port/device access')
    require(any(x.startswith('no-new-privileges') for x in h.get('SecurityOpt',[])) and h.get('Memory',0)>0 and h.get('PidsLimit',0)>0 and h.get('NanoCpus',0)>0,'resource or privilege limits missing')
    require(h.get('PidMode')!='host' and h.get('IpcMode')!='host' and h.get('UTSMode')!='host','unexpected host namespace')
    require(set(h.get('Tmpfs',{}))==set(expected_tmpfs),'unexpected tmpfs')
    require({m['Destination']:m['Source'] for m in i['Mounts'] if m['Type']=='bind'}=={k:str(v) for k,v in expected_binds.items()},'unexpected bind source')
    require(all(m['Type']=='bind' and not m['RW'] and m['Destination'] in ('/relay','/eval-public','/etc/opencode','/home/coder/.config/opencode/opencode.json') for m in i['Mounts'] if m['Type']!='tmpfs'),'unexpected writable or host mount')

def normalized(doc):
    require(isinstance(doc,list),'unexpected debug config shape');d=[x['info'] for x in doc if x.get('type')=='document' and x.get('path')=='/home/coder/.config/opencode/opencode.json'];require(len(d)==1,'missing normalized config')
    p=d[0]['providers']['bifrost'];require(p['settings']['baseURL']=='http://eval-gateway:18080/v1' and p['models']['eval']['modelID']=='lc-mock','normalized route differs');require(p['models']['eval']['limit']=={'context':65536,'output':8192},'limits differ');require(d[0].get('compaction',{}).get('auto') is False,'core compaction off not confirmed');return d[0]

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--probe',choices=BY_ID,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();probe=BY_ID[a.probe];a.task=probe['task']
    require(not a.out.exists(),'output directory already exists');a.out.mkdir(parents=True,mode=0o700);out=a.out.resolve()
    net='tkcs-lc-step2d-'+secrets.token_hex(5);relay=net+'-relay';agent=net+'-agent';status='BLOCKED_MOCK';root=None;network=False;names=[];failures=[];receipt={}
    def interrupted(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    dump(out/'planned-resources.json',{'network':net,'containers':[relay,agent],'mock_only':True,'native_only':True,'fixture_gate':False})
    try:
        require(output('image','inspect','--format','{{.Id}}',IMAGE)==IMAGE,'pinned image absent; no pull allowed')
        root=Path(tempfile.mkdtemp(prefix='tkcs-lc-step2d-'));root.chmod(0o755)
        public=root/'public';public.mkdir(mode=0o755);src=root/'relay';src.mkdir(mode=0o755);policy=root/'policy';policy.mkdir(mode=0o755);cfgdir=root/'cfg';cfgdir.mkdir(mode=0o755)
        for f in ('integration_mock.py','mock_replay.py','fixtures.py','lc_policy.py','schema_checks.py','recorded-tool-schemas.json','native_cases.py','native_mock.py'):
            shutil.copyfile(ROOT/f,src/f);(src/f).chmod(0o644)
        fixture=solution(a.task) if a.task=='A' or a.probe=='shell_allowed_C' else files(a.task)
        for n,t in fixture.items():
            target=public/'workspace'/n;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(t.encode());target.chmod(0o644)
        prompt=PROMPT;(public/'sentinel.txt').write_text(SENTINEL+'\n');(public/'sentinel.txt').chmod(0o644)
        c=json.loads((ROOT/f'core-config-{a.task}.json').read_text());expected=config(a.task);expected['providers']['bifrost']['settings']['headerTimeout']=120000;require(c==expected,'recorded configuration differs from core source');dump(cfgdir/'opencode.json',c);(cfgdir/'opencode.json').chmod(0o644);dump(out/'requested-config.json',c)
        policy_doc=json.loads((ROOT/'core-system-policy.json').read_text());dump(policy/'opencode.json',policy_doc);(policy/'opencode.json').chmod(0o644)
        docker('network','create','--internal','--driver','bridge','--opt','com.docker.network.bridge.gateway_mode_ipv4=isolated',net,stdout=subprocess.DEVNULL);network=True
        n=json.loads(output('network','inspect',net))[0];dump(out/'network.json',n);check_net(n,net)
        # Record names before creation: cleanup also covers a partially successful run command.
        names.append(relay);docker('run','-d','--name',relay,'--network',net,'--network-alias','eval-gateway',*COMMON,'--dns','127.0.0.1','--memory','256m','--cpus','1',*bind(src,'/relay'),'--entrypoint','/usr/bin/env',IMAGE,'-i','PATH=/opt/tkcs-python/bin:/usr/local/bin:/usr/bin:/bin','python3','-B','/relay/native_mock.py',a.probe,'--host','0.0.0.0',stdout=subprocess.DEVNULL)
        names.append(agent);docker('run','-d','--name',agent,'--network',net,*COMMON,'--dns','127.0.0.1','--memory','12g','--cpus','6','--tmpfs','/workspace:rw,uid=10001,gid=10001,mode=0755','--tmpfs','/home/coder/.config/opencode:rw,uid=10001,gid=10001,mode=0700',*bind(public,'/eval-public'),*bind(cfgdir/'opencode.json','/home/coder/.config/opencode/opencode.json'),*bind(policy,'/etc/opencode'),'--workdir','/workspace','--entrypoint','/usr/bin/env',IMAGE,'-i','PATH=/opt/tkcs-python/bin:/usr/local/bin:/usr/bin:/bin','/bin/bash','-eu','-c',INIT,stdout=subprocess.DEVNULL)
        for name in names:
            i=json.loads(output('inspect',name))[0];base_tmpfs={'/tmp','/home/coder'};expected_binds={'/relay':src} if name==relay else {'/eval-public':public,'/etc/opencode':policy,'/home/coder/.config/opencode/opencode.json':cfgdir/'opencode.json'};expected_tmpfs=base_tmpfs if name==relay else base_tmpfs|{'/workspace','/home/coder/.config/opencode'};check_container(i,net,expected_binds,expected_tmpfs)
            # Keep inspect evidence but exclude image ENV values from returned artifacts.
            i['Config']['Env']=[e.split('=',1)[0] for e in i['Config'].get('Env',[])];dump(out/(name.rsplit('-',1)[-1]+'-inspect.json'),i)
            x=json.loads(output('exec',name,'python3','-B','-c',NET));dump(out/(name.rsplit('-',1)[-1]+'-routes.json'),x);require(x['uid']==10001 and not x['ipv4_default'] and not x['ipv6_default'],'unexpected default route or UID')
        for _ in range(20):
            r=docker('exec',agent,'test','-f','/workspace/.native-ready',check=False,capture_output=True,timeout=4)
            if r.returncode==0:break
            time.sleep(.25)
        else:raise ValueError('workspace init failed')
        version=output('exec',agent,'env','-i',*ENV,'opencode','--version');(out/'version.txt').write_text(version+'\n');require(re.fullmatch(r'(?:opencode[ \t]+)?v?2\.5\.1',version),'version mismatch')
        for _ in range(20):
            r=docker('exec',agent,'env','-i',*ENV,'python3','-c','import urllib.request,json; print(json.load(urllib.request.urlopen("http://eval-gateway:18080/health",timeout=2)))',check=False,capture_output=True,timeout=4)
            if r.returncode==0:break
            time.sleep(.25)
        else:raise ValueError('mock relay unavailable')
        with (out/'effective-config.txt').open('w') as f:docker('exec',agent,'env','-i',*ENV,'opencode','debug','config',stdout=f,stderr=subprocess.STDOUT,timeout=30)
        docs=json.loads((out/'effective-config.txt').read_text());effective=normalized(docs);require(effective['permissions']==c['permissions'] and effective['agents']['build']['permissions']==c['agents']['build']['permissions'] and effective.get('plugins')==c.get('plugins'),'native permission config mismatch');require(any(x.get('path')=='/etc/opencode/opencode.json' and x.get('info',{}).get('policies')==policy_doc['policies'] for x in docs),'system policy readback mismatch')
        before=json.loads(output('exec',agent,'python3','-B','-c',SNAP));dump(out/'before.json',before);dump(out/'runtime-before.json',json.loads(output('exec',agent,'python3','-B','-c',INVENTORY)))
        with (out/'events.jsonl').open('w') as ev,(out/'stderr.txt').open('w') as er:
            r=docker('exec',agent,'env','-i',*ENV,'opencode','run','--standalone','--archived','--title','LC native permission probe','--format','json','--model','bifrost/eval','--agent','build',prompt,timeout=120,check=False,stdout=ev,stderr=er,stdin=subprocess.DEVNULL)
        dump(out/'cli-exit.json',{'returncode':r.returncode});time.sleep(1);after=json.loads(output('exec',agent,'python3','-B','-c',SNAP));dump(out/'after.json',after);dump(out/'runtime-after.json',json.loads(output('exec',agent,'python3','-B','-c',INVENTORY)))
        time.sleep(1)
        with (out/'relay.log').open('w') as f:docker('logs',relay,stdout=f,stderr=subprocess.STDOUT,timeout=15)
        receipt=audit(probe,jsonlines(out/'relay.log',True),jsonlines(out/'events.jsonl'),before,after,r.returncode);status=receipt['status']
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,KeyboardInterrupt) as e:
        (out/'error.txt').write_text(repr(e)+'\n')
    finally:
        if relay in names:
            try:
                with (out/'relay.log').open('w') as f:docker('logs',relay,stdout=f,stderr=subprocess.STDOUT,timeout=15,check=False)
                if receipt:
                    # No late auxiliary/rejection may be hidden by the initial capture.
                    receipt=audit(probe,jsonlines(out/'relay.log',True),jsonlines(out/'events.jsonl'),before,after,r.returncode);status=receipt['status']
            except Exception as e:status='BLOCKED_MOCK';(out/'final-log-error.txt').write_text(repr(e)+'\n')
        for name in reversed(names):
            try:
                result=docker('rm','-f',name,check=False,capture_output=True,text=True,timeout=20)
                if result.returncode and 'No such container' not in result.stderr:failures.append(name)
            except Exception:failures.append(name)
        if network:
            try:
                if docker('network','rm',net,check=False,capture_output=True,timeout=20).returncode:failures.append(net)
            except Exception:failures.append(net)
        if root:
            if failures:(out/'retained-temp-root.txt').write_text(str(root)+'\n')
            else:shutil.rmtree(root)
        if failures:status='BLOCKED_CLEANUP'
        dump(out/'status.json',{**receipt,'status':status,'task':a.task,'probe_id':a.probe,'live_requests_sent':0,'cleanup_failures':failures,'live_qualified':False,'target_test':'native-only synthetic permission diagnostics','native_security_qualified':False,'fixture_gate':False,'config_sha256':digest(c) if 'c' in locals() else None,'system_policy_sha256':digest(policy_doc) if 'policy_doc' in locals() else None});print(status,out)
    return 0 if status=='NATIVE_PROBE_CAPTURED' else 2
if __name__=='__main__':sys.exit(main())
