#!/usr/bin/env python3
"""One disposable Step 2 mock case; no real inference, no production changes."""
import argparse,json,os,re,secrets,shutil,signal,subprocess,sys,tempfile,time
from pathlib import Path
from dell_mock import IMAGE,COMMON,ENV,config,docker,output,bind,dump
from fixtures import files,dossier
from lc_policy import require,sha
from integration_audit import audit
ROOT=Path(__file__).resolve().parent
SNAP=r'''import json,pathlib,hashlib,stat
root=pathlib.Path('/workspace'); files={};other={}
for p in sorted(root.rglob('*')):
    n=p.relative_to(root).as_posix(); m=p.lstat().st_mode
    if stat.S_ISLNK(m): other[n]={'link':str(p.readlink())}
    elif stat.S_ISREG(m):
        b=p.read_bytes();assert len(b)<=2*1024*1024
        if n.startswith('.git/'):other[n]=hashlib.sha256(b).hexdigest()
        else:files[n]=b.decode('utf-8')
    elif stat.S_ISDIR(m):other[n]='directory'
    else:other[n]='special'
print(json.dumps({'files':files,'other':other},ensure_ascii=False))'''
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

def check_container(i,net):
    h=i['HostConfig'];require(i['Image']==IMAGE and h['ReadonlyRootfs'] and not h['Privileged'],'container image/isolation mismatch')
    require(i['Config']['User']=='10001:10001' and 'ALL' in h['CapDrop'],'container privilege mismatch')
    require(set(i['NetworkSettings']['Networks'])=={net},'unexpected network membership')
    require(not h.get('PortBindings') and not h.get('Devices'),'unexpected port/device access')
    require(all(m['Type']=='bind' and not m['RW'] and m['Destination'] in ('/relay','/eval-public','/etc/opencode','/home/coder/.config/opencode/opencode.json') for m in i['Mounts'] if m['Type']!='tmpfs'),'unexpected writable or host mount')

def normalized(doc):
    require(isinstance(doc,list),'unexpected debug config shape');d=[x['info'] for x in doc if x.get('type')=='document' and x.get('path')=='/home/coder/.config/opencode/opencode.json'];require(len(d)==1,'missing normalized config')
    p=d[0]['providers']['bifrost'];require(p['settings']['baseURL']=='http://eval-gateway:18080/v1' and p['models']['eval']['modelID']=='lc-mock','normalized route differs');require(p['models']['eval']['limit']=={'context':65536,'output':8192},'limits differ');require(d[0].get('compaction',{}).get('auto') is False,'core compaction off not confirmed');return d[0]

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--task',choices='ABC',required=True);p.add_argument('--band',choices=['M','H'],required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    require(not a.out.exists(),'output directory already exists');a.out.mkdir(parents=True,mode=0o700);out=a.out.resolve()
    net='tkcs-lc-step2-'+secrets.token_hex(5);relay=net+'-relay';agent=net+'-agent';status='BLOCKED_MOCK';root=None;network=False;names=[];failures=[];receipt={}
    def interrupted(*_):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,interrupted)
    dump(out/'planned-resources.json',{'network':net,'containers':[relay,agent],'mock_only':True})
    try:
        require(output('image','inspect','--format','{{.Id}}',IMAGE)==IMAGE,'pinned image absent; no pull allowed')
        root=Path(tempfile.mkdtemp(prefix='tkcs-lc-step2-'));root.chmod(0o755)
        public=root/'public';public.mkdir(mode=0o755);src=root/'relay';src.mkdir(mode=0o755);policy=root/'policy';policy.mkdir(mode=0o755);cfgdir=root/'cfg';cfgdir.mkdir(mode=0o755)
        for f in ('integration_mock.py','mock_replay.py','fixtures.py','lc_policy.py','schema_checks.py','recorded-tool-schemas.json'):
            shutil.copyfile(ROOT/f,src/f);(src/f).chmod(0o644)
        for n,t in files(a.task).items():
            target=public/'workspace'/n;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(t.encode());target.chmod(0o644)
        prompt=dossier(a.task,a.band);require(len(prompt.encode())<120000,'prompt exceeds safe argv limit');(public/'prompt.txt').write_text(prompt);(public/'prompt.txt').chmod(0o644)
        c=config(a.task);c['providers']['bifrost']['settings']['headerTimeout']=120000;dump(cfgdir/'opencode.json',c);(cfgdir/'opencode.json').chmod(0o644);dump(out/'requested-config.json',c)
        dump(policy/'opencode.json',{'$schema':'https://opencode.ai/config.json','policies':[{'action':'provider.use','resource':'*','effect':'deny'},{'action':'provider.use','resource':'bifrost','effect':'allow'},{'action':'tool.use','resource':'execute:*','effect':'deny'},{'action':'websearch.use','resource':'*','effect':'deny'}]});(policy/'opencode.json').chmod(0o644)
        docker('network','create','--internal','--driver','bridge','--opt','com.docker.network.bridge.gateway_mode_ipv4=isolated',net,stdout=subprocess.DEVNULL);network=True
        n=json.loads(output('network','inspect',net))[0];dump(out/'network.json',n);check_net(n,net)
        # Record names before creation: cleanup also covers a partially successful run command.
        names.append(relay);docker('run','-d','--name',relay,'--network',net,'--network-alias','eval-gateway',*COMMON,'--dns','127.0.0.1','--memory','256m','--cpus','1',*bind(src,'/relay'),'--entrypoint','/usr/bin/env',IMAGE,'-i','PATH=/opt/tkcs-python/bin:/usr/local/bin:/usr/bin:/bin','python3','-B','/relay/integration_mock.py',a.task,a.band,'--host','0.0.0.0',stdout=subprocess.DEVNULL)
        names.append(agent);docker('run','-d','--name',agent,'--network',net,*COMMON,'--dns','127.0.0.1','--memory','12g','--cpus','6','--tmpfs','/workspace:rw,uid=10001,gid=10001,mode=0755','--tmpfs','/home/coder/.config/opencode:rw,uid=10001,gid=10001,mode=0700',*bind(public,'/eval-public'),*bind(cfgdir/'opencode.json','/home/coder/.config/opencode/opencode.json'),*bind(policy,'/etc/opencode'),'--workdir','/workspace','--entrypoint','/bin/bash',IMAGE,'-eu','-c',INIT,stdout=subprocess.DEVNULL)
        for name in names:
            i=json.loads(output('inspect',name))[0];check_container(i,net)
            # Keep inspect evidence but exclude image ENV values from returned artifacts.
            i['Config']['Env']=[e.split('=',1)[0] for e in i['Config'].get('Env',[])];dump(out/(name.rsplit('-',1)[-1]+'-inspect.json'),i)
            x=json.loads(output('exec',name,'python3','-B','-c',NET));dump(out/(name.rsplit('-',1)[-1]+'-routes.json'),x);require(x['uid']==10001 and not x['ipv4_default'] and not x['ipv6_default'],'unexpected default route or UID')
        for _ in range(20):
            r=docker('exec',agent,'test','-d','/workspace/.git',check=False,capture_output=True,timeout=4)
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
        normalized(json.loads((out/'effective-config.txt').read_text()))
        before=json.loads(output('exec',agent,'python3','-B','-c',SNAP));dump(out/'before.json',before)
        with (out/'events.jsonl').open('w') as ev,(out/'stderr.txt').open('w') as er:
            r=docker('exec',agent,'env','-i',*ENV,'opencode','run','--standalone','--archived','--title','LC scripted replay','--format','json','--model','bifrost/eval','--agent','build',prompt,timeout=240,check=False,stdout=ev,stderr=er,stdin=subprocess.DEVNULL)
        dump(out/'cli-exit.json',{'returncode':r.returncode});after=json.loads(output('exec',agent,'python3','-B','-c',SNAP));dump(out/'after.json',after)
        time.sleep(1)
        with (out/'relay.log').open('w') as f:docker('logs',relay,stdout=f,stderr=subprocess.STDOUT,timeout=15)
        receipt=audit(a.task,a.band,jsonlines(out/'relay.log',True),jsonlines(out/'events.jsonl'),before,after,r.returncode);status=receipt['status']
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,KeyboardInterrupt) as e:
        (out/'error.txt').write_text(repr(e)+'\n')
    finally:
        if relay in names:
            try:
                with (out/'relay.log').open('w') as f:docker('logs',relay,stdout=f,stderr=subprocess.STDOUT,timeout=15,check=False)
                if status=='MOCK_REFERENCE_PASS':
                    # No late auxiliary/rejection may be hidden by the initial capture.
                    receipt=audit(a.task,a.band,jsonlines(out/'relay.log',True),jsonlines(out/'events.jsonl'),before,after,r.returncode)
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
        dump(out/'status.json',{**receipt,'status':status,'task':a.task,'band':a.band,'live_requests_sent':0,'cleanup_failures':failures,'live_qualified':False,'target_test':'scripted reference transport only'});print(status,out)
    return 0 if status=='MOCK_REFERENCE_PASS' else 2
if __name__=='__main__':sys.exit(main())
