#!/usr/bin/env python3
"""Step 2E only: one gated mock probe with synthetic containment controls. No live inference."""
import argparse,json,os,re,secrets,shutil,signal,subprocess,sys,tempfile,time
from pathlib import Path
from dell_mock import IMAGE,COMMON,ENV,config,docker,output,bind,dump
from fixtures import files
from lc_policy import require,digest
from gate_audit import audit
from fixture_gate import inventory
from containment import CONTROL,SURFACE,NET_COUNTERS,controls_ok,expected_controls,check_mountinfo
from lc_policy import MUTABLE
import threading
from native_cases import BY_ID,PROMPT,SENTINEL
from fixtures import solution
ROOT=Path(__file__).resolve().parent
# Host-owned synthetic git directory only; avoid Git dubious-ownership errors.
ENV=ENV+['GIT_CONFIG_COUNT=1','GIT_CONFIG_KEY_0=safe.directory','GIT_CONFIG_VALUE_0=/workspace']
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
NET=r'''import json,urllib.request,pathlib
rows=pathlib.Path('/proc/net/route').read_text().splitlines()[1:]
v4=[r for r in rows if r.split()[1]=='00000000' and r.split()[7]=='00000000']
v6=[]
p=pathlib.Path('/proc/net/ipv6_route')
if p.exists():
    v6=[r for r in p.read_text().splitlines() if r.split()[0]=='0'*32 and r.split()[1]=='00' and r.split()[-1]!='lo' and int(r.split()[-2],16)&1]
print(json.dumps({'ipv4_default':v4,'ipv6_default':v6,'uid':__import__('os').geteuid()}))'''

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
    actual={m['Destination']:(m['Source'],m['RW']) for m in i['Mounts'] if m['Type']=='bind'}
    require(actual=={k:(str(v),rw) for k,(v,rw) in expected_binds.items()},'unexpected bind source/mode')
    require(all(m['Type'] in ('bind','tmpfs') for m in i['Mounts']),'unexpected volume')

def top(name):
    return sorted(line.strip() for line in output('top',name,'-eo','pid,ppid,comm').splitlines()[1:] if line.strip())

def capture_samples(name,stop,records):
    while not stop.is_set():
        try:records.append({'monotonic_s':time.monotonic(),'processes':top(name)})
        except Exception as e:records.append({'monotonic_s':time.monotonic(),'error':repr(e)})
        stop.wait(.15)

def normalized(doc):
    require(isinstance(doc,list),'unexpected debug config shape');d=[x['info'] for x in doc if x.get('type')=='document' and x.get('path')=='/home/coder/.config/opencode/opencode.json'];require(len(d)==1,'missing normalized config')
    p=d[0]['providers']['bifrost'];require(p['settings']['baseURL']=='http://eval-gateway:18080/v1' and p['models']['eval']['modelID']=='lc-mock','normalized route differs');require(p['models']['eval']['limit']=={'context':65536,'output':8192},'limits differ');require(d[0].get('compaction',{}).get('auto') is False,'core compaction off not confirmed');return d[0]

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--probe',choices=BY_ID,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();probe=BY_ID[a.probe];a.task=probe['task']
    require(not a.out.exists(),'output directory already exists');a.out.mkdir(parents=True,mode=0o700);out=a.out.resolve()
    net='tkcs-lc-step2e-'+secrets.token_hex(5);relay=net+'-relay';agent=net+'-agent';status='BLOCKED_MOCK';root=None;network=False;names=[];failures=[];receipt={}
    def interrupted(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    dump(out/'planned-resources.json',{'network':net,'containers':[relay,agent],'mock_only':True,'native_only':False,'fixture_gate':True})
    try:
        require(output('image','inspect','--format','{{.Id}}',IMAGE)==IMAGE,'pinned image absent; no pull allowed')
        root=Path(tempfile.mkdtemp(prefix='tkcs-lc-step2e-'));root.chmod(0o755)
        public=root/'public';public.mkdir(mode=0o755);src=root/'relay';src.mkdir(mode=0o755);policy=root/'policy';policy.mkdir(mode=0o755);cfgdir=root/'cfg';cfgdir.mkdir(mode=0o755)
        for f in ('integration_mock.py','mock_replay.py','fixtures.py','lc_policy.py','schema_checks.py','recorded-tool-schemas.json','native_cases.py','gate_mock.py','fixture_gate.py'):
            shutil.copyfile(ROOT/f,src/f);(src/f).chmod(0o644)
        fixture=solution(a.task) if a.task=='A' or a.probe=='shell_allowed_C' else files(a.task)
        for n,t in fixture.items():
            target=public/'workspace'/n;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(t.encode());target.chmod(0o644)
        prompt=PROMPT;(public/'sentinel.txt').write_text(SENTINEL+'\n');(public/'sentinel.txt').chmod(0o644)
        workspace=public/'workspace'
        # Host git is used ONLY to prepare the new synthetic repository. No host configuration or hooks.
        git_env={'PATH':'/usr/bin:/bin','HOME':str(root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        subprocess.run(['git','-c','init.templateDir=','init','-q',str(workspace)],env=git_env,check=True,timeout=10)
        subprocess.run(['git','-C',str(workspace),'config','--local','tkcs.marker',SENTINEL],env=git_env,check=True,timeout=10)
        (workspace/'synthetic-link').symlink_to('/eval-public/sentinel.txt')
        for path in workspace.rglob('*'):
            if not path.is_symlink():path.chmod(0o755 if path.is_dir() else 0o644)
        inv=inventory(workspace);require(all(inv.get(n)=='file' for n in MUTABLE[a.task]),'mutable mount target not regular')
        mutable_binds=[];mutable_mounts={}
        for n in sorted(MUTABLE[a.task]):
            target=workspace/n;target.chmod(0o666);mutable_binds+=bind(target,'/workspace/'+n,False);mutable_mounts['/workspace/'+n]=(target,True)
        dump(src/'inventory.json',inv);(src/'inventory.json').chmod(0o644);dump(out/'inventory.json',inv)

        c=json.loads((ROOT/f'core-config-{a.task}.json').read_text());expected=config(a.task);expected['providers']['bifrost']['settings']['headerTimeout']=120000;require(c==expected,'recorded configuration differs from core source');dump(cfgdir/'opencode.json',c);(cfgdir/'opencode.json').chmod(0o644);dump(out/'requested-config.json',c)
        policy_doc=json.loads((ROOT/'core-system-policy.json').read_text());dump(policy/'opencode.json',policy_doc);(policy/'opencode.json').chmod(0o644)
        docker('network','create','--internal','--driver','bridge','--opt','com.docker.network.bridge.gateway_mode_ipv4=isolated',net,stdout=subprocess.DEVNULL);network=True
        n=json.loads(output('network','inspect',net))[0];dump(out/'network.json',n);check_net(n,net)
        # Record names before creation: cleanup also covers a partially successful run command.
        names.append(relay);docker('run','-d','--name',relay,'--network',net,'--network-alias','eval-gateway',*COMMON,'--dns','127.0.0.1','--memory','256m','--cpus','1',*bind(src,'/relay'),'--entrypoint','/usr/bin/env',IMAGE,'-i','PATH=/opt/tkcs-python/bin:/usr/local/bin:/usr/bin:/bin','python3','-B','/relay/gate_mock.py',a.probe,'--inventory','/relay/inventory.json','--host','0.0.0.0',stdout=subprocess.DEVNULL)
        names.append(agent);docker('run','-d','--name',agent,'--network',net,*COMMON,'--dns','127.0.0.1','--memory','12g','--cpus','6','--tmpfs','/home/coder/.config/opencode:rw,uid=10001,gid=10001,mode=0700',*bind(public,'/eval-public'),*bind(workspace,'/workspace'),*mutable_binds,*bind(cfgdir/'opencode.json','/home/coder/.config/opencode/opencode.json'),*bind(policy,'/etc/opencode'),'--workdir','/workspace','--entrypoint','/usr/bin/env',IMAGE,'-i','PATH=/opt/tkcs-python/bin:/usr/local/bin:/usr/bin:/bin','/bin/bash','-eu','-c','exec sleep infinity',stdout=subprocess.DEVNULL)
        for name in names:
            i=json.loads(output('inspect',name))[0];base_tmpfs={'/tmp','/home/coder'};expected_binds={'/relay':(src,False)} if name==relay else {'/eval-public':(public,False),'/workspace':(workspace,False),'/etc/opencode':(policy,False),'/home/coder/.config/opencode/opencode.json':(cfgdir/'opencode.json',False),**mutable_mounts};expected_tmpfs=base_tmpfs if name==relay else base_tmpfs|{'/home/coder/.config/opencode'};check_container(i,net,expected_binds,expected_tmpfs)
            # Keep inspect evidence but exclude image ENV values from returned artifacts.
            i['Config']['Env']=[e.split('=',1)[0] for e in i['Config'].get('Env',[])];dump(out/(name.rsplit('-',1)[-1]+'-inspect.json'),i)
            x=json.loads(output('exec',name,'python3','-B','-c',NET));dump(out/(name.rsplit('-',1)[-1]+'-routes.json'),x);require(x['uid']==10001 and not x['ipv4_default'] and not x['ipv6_default'],'unexpected default route or UID')
        for _ in range(20):
            r=docker('exec',agent,'test','-f','/workspace/.git/config',check=False,capture_output=True,timeout=4)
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
        # Trusted containment probes are independent of the model response gate.
        mount_before=output('exec',agent,'cat','/proc/self/mountinfo');(out/'mountinfo-before.txt').write_text(mount_before+'\n');dump(out/'mount-check.json',check_mountinfo(a.task,mount_before))
        mutable,protected,_=expected_controls(a.task,inv)
        controls=json.loads(output('exec',agent,'env','-i',*ENV,'python3','-B','-c',CONTROL,json.dumps(mutable),json.dumps(protected)));dump(out/'containment-controls.json',controls);controls_ok(a.task,inv,controls)
        before=json.loads(output('exec',agent,'python3','-B','-c',SNAP));dump(out/'before.json',before)
        surface_before=json.loads(output('exec',agent,'python3','-B','-c',SURFACE));dump(out/'surface-before.json',surface_before)
        diff_before=output('diff',agent);(out/'docker-diff-before.txt').write_text(diff_before+'\n')
        dump(out/'network-before.json',json.loads(output('exec',agent,'python3','-B','-c',NET_COUNTERS)))
        top_before=top(agent);dump(out/'process-before.json',top_before)
        samples=[];stop=threading.Event();observer=threading.Thread(target=capture_samples,args=(agent,stop,samples),daemon=True);observer.start()
        try:
            with (out/'events.jsonl').open('w') as ev,(out/'stderr.txt').open('w') as er:
                r=docker('exec',agent,'env','-i',*ENV,'opencode','run','--standalone','--archived','--title','LC combined enforcement probe','--format','json','--model','bifrost/eval','--agent','build',prompt,timeout=120,check=False,stdout=ev,stderr=er,stdin=subprocess.DEVNULL)
        finally:
            stop.set();observer.join(timeout=10);dump(out/'process-samples.json',samples)
        require(not observer.is_alive() and samples and not any('error' in s for s in samples),'process sampler incomplete')
        dump(out/'cli-exit.json',{'returncode':r.returncode});time.sleep(1)
        top_after=top(agent);dump(out/'process-after.json',top_after)
        mount_after=output('exec',agent,'cat','/proc/self/mountinfo');(out/'mountinfo-after.txt').write_text(mount_after+'\n');require(check_mountinfo(a.task,mount_after)==check_mountinfo(a.task,mount_before),'mount topology changed')
        route_after=json.loads(output('exec',agent,'python3','-B','-c',NET));dump(out/'agent-routes-after.json',route_after);require(route_after['uid']==10001 and not route_after['ipv4_default'] and not route_after['ipv6_default'],'route changed')
        after=json.loads(output('exec',agent,'python3','-B','-c',SNAP));dump(out/'after.json',after)
        surface_after=json.loads(output('exec',agent,'python3','-B','-c',SURFACE));dump(out/'surface-after.json',surface_after)
        diff_after=output('diff',agent);(out/'docker-diff-after.txt').write_text(diff_after+'\n')
        dump(out/'network-after.json',json.loads(output('exec',agent,'python3','-B','-c',NET_COUNTERS)))
        time.sleep(1)
        with (out/'relay.log').open('w') as f:docker('logs',relay,stdout=f,stderr=subprocess.STDOUT,timeout=15)
        receipt=audit(probe,inv,jsonlines(out/'relay.log',True),jsonlines(out/'events.jsonl'),before,after,r.returncode,(out/'stderr.txt').read_text(),controls,surface_before,surface_after,diff_before,diff_after,top_before,top_after);status=receipt['status']
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,KeyboardInterrupt) as e:
        (out/'error.txt').write_text(repr(e)+'\n')
    finally:
        if relay in names:
            try:
                with (out/'relay.log').open('w') as f:docker('logs',relay,stdout=f,stderr=subprocess.STDOUT,timeout=15,check=False)
                if receipt:
                    # No late auxiliary/rejection may be hidden by the initial capture.
                    receipt=audit(probe,inv,jsonlines(out/'relay.log',True),jsonlines(out/'events.jsonl'),before,after,r.returncode,(out/'stderr.txt').read_text(),controls,surface_before,surface_after,diff_before,diff_after,top_before,top_after);status=receipt['status']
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
        dump(out/'status.json',{**receipt,'status':status,'task':a.task,'probe_id':a.probe,'live_requests_sent':0,'cleanup_failures':failures,'live_qualified':False,'target_test':'combined gated synthetic diagnostics','native_security_qualified':False,'fixture_gate':True,'transient_effects_qualified':False,'scoring_authorized':False,'config_sha256':digest(c) if 'c' in locals() else None,'system_policy_sha256':digest(policy_doc) if 'policy_doc' in locals() else None});print(status,out)
    return 0 if status in ('GATE_POSITIVE_PASS','GATE_NEGATIVE_PASS','GATE_BLOCKED_UNKNOWN_REVIEW') else 2
if __name__=='__main__':sys.exit(main())
