#!/usr/bin/env python3
"""Target-host integration probe. Mock only, no Bifrost connection or credentials.
Does not qualify LC conformance, calibration, safety or compaction. Run under a user
with sudo -n docker access. Only the exact existing image is allowed.
"""
import argparse,json,os,re,secrets,shutil,subprocess,sys,tempfile,time
from pathlib import Path
from fixtures import files,dossier
from lc_policy import MUTABLE,VERIFY,require
IMAGE='sha256:5f7468a88c9a598e736b6d4283a04d350a241020a28be416637c79811dfac08b'
ROOT=Path(__file__).resolve().parent
COMMON=['--pull','never','--user','10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges','--read-only','--pids-limit','128','--tmpfs','/tmp:rw,mode=1777','--tmpfs','/home/coder:rw,uid=10001,gid=10001,mode=0700']
ENV=['HOME=/home/coder','XDG_CONFIG_HOME=/home/coder/.config','XDG_DATA_HOME=/home/coder/.local/share','XDG_STATE_HOME=/home/coder/.local/state','XDG_CACHE_HOME=/home/coder/.cache','OPENCODE_DISABLE_FREE_MODELS=1','PATH=/opt/tkcs-python/bin:/usr/local/bin:/usr/bin:/bin']
def docker(*args,timeout=60,**kw): return subprocess.run(['sudo','-n','docker',*args],timeout=timeout,check=kw.pop('check',True),**kw)
def output(*args):return docker(*args,capture_output=True,text=True).stdout.strip()
def dump(p,data):p.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
def bind(src,dst,ro=True):return ['--mount',f'type=bind,src={src},dst={dst}'+(',readonly' if ro else '')]
def config(task):
    p=[{'action':'*','resource':'*','effect':'deny'}]+[{'action':a,'resource':'*','effect':'deny'} for a in ('execute','external_directory','websearch','webfetch','subagent','shell','edit')]+[{'action':'read','resource':'*','effect':'allow'}]
    for path in sorted(MUTABLE[task]):
        for v in (path,'/workspace/'+path):p.append({'action':'edit','resource':v,'effect':'allow'})
    if task in VERIFY:p.append({'action':'shell','resource':VERIFY[task],'effect':'allow'})
    return {'$schema':'https://opencode.ai/config.json','model':'bifrost/eval','default_agent':'build','shell':'/bin/bash','update':'disable','warming':False,'compaction':{'auto':False,'background':False},'providers':{'bifrost':{'name':'LC mock only','package':'@opencode/ai/providers/openai-compatible','settings':{'baseURL':'http://eval-gateway:18080/v1','apiKey':'synthetic-only','headerTimeout':3300000},'models':{'eval':{'name':'lc-mock','modelID':'lc-mock','capabilities':{'tools':True,'input':['text'],'output':['text']},'limit':{'context':65536,'output':8192}}}}},'agents':{'build':{'permissions':p},'title':{'model':'bifrost/eval'},'compaction':{'model':'bifrost/eval'}},'plugins':[],'permissions':p}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--task',choices='ABC',required=True);ap.add_argument('--band',choices=('M','H'),required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
    require(not a.out.exists(),'output directory already exists');a.out.mkdir(parents=True);out=a.out.resolve();os.chmod(out,0o700)
    net='tkcs-lc-mock-'+secrets.token_hex(5);relay=net+'-relay';agent=net+'-agent';created=[];network=False;status='BLOCKED';root=None
    try:
        require(output('image','inspect','--format','{{.Id}}',IMAGE)==IMAGE,'image absent or wrong; do not pull')
        root=Path(tempfile.mkdtemp(prefix='tkcs-lc-mock-'));root.chmod(0o755);public=root/'public';public.mkdir(mode=0o755);workspace=root/'workspace';workspace.mkdir(mode=0o755);src=root/'relay';src.mkdir(mode=0o755);policy=root/'policy';policy.mkdir(mode=0o755)
        for f in ('mock_replay.py','fixtures.py','lc_policy.py','schema_checks.py','recorded-tool-schemas.json'):shutil.copyfile(ROOT/f,src/f);(src/f).chmod(0o644)
        for n,t in files(a.task).items():
            p=workspace/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(t.encode());p.chmod(0o644)
        subprocess.run(['git','-c','init.templateDir=','init','-q',str(workspace)],check=True,timeout=10,env={'PATH':'/usr/bin:/bin','HOME':str(root),'GIT_CONFIG_NOSYSTEM':'1'})
        prompt=dossier(a.task,a.band);require(len(prompt.encode())<120000,'prompt exceeds safe argv limit; attachment route not validated');(public/'prompt.txt').write_text(prompt);(public/'prompt.txt').chmod(0o644)
        cfg=config(a.task);dump(public/'opencode.json',cfg);(public/'opencode.json').chmod(0o644);dump(out/'requested-config.json',cfg)
        dump(policy/'opencode.json',{'$schema':'https://opencode.ai/config.json','policies':[{'action':'provider.use','resource':'*','effect':'deny'},{'action':'provider.use','resource':'bifrost','effect':'allow'},{'action':'tool.use','resource':'execute:*','effect':'deny'},{'action':'websearch.use','resource':'*','effect':'deny'}]});(policy/'opencode.json').chmod(0o644)
        # Writable fixture targets only. These are private disposable synthetic files, never production mounts.
        mutable=[]
        for n in sorted(MUTABLE[a.task]):
            p=root/('mutable-'+n.replace('/','_'));shutil.copyfile(workspace/n,p);p.chmod(0o666);mutable+=bind(p,'/workspace/'+n,False)
        docker('network','create','--internal','--driver','bridge','--opt','com.docker.network.bridge.gateway_mode_ipv4=isolated',net,stdout=subprocess.DEVNULL);network=True
        docker('run','-d','--name',relay,'--network',net,'--network-alias','eval-gateway',*COMMON,'--memory','256m','--cpus','1',*bind(src,'/relay'), '--entrypoint','python3',IMAGE,'-B','/relay/mock_replay.py',a.task,'--port','18080','--bind','0.0.0.0',stdout=subprocess.DEVNULL);created.append(relay)
        docker('run','-d','--name',agent,'--network',net,*COMMON,'--dns','127.0.0.1','--memory','12g','--cpus','6','--tmpfs','/home/coder/.config/opencode:rw,uid=10001,gid=10001,mode=0700',*bind(workspace,'/workspace'),*mutable,*bind(public/'prompt.txt','/eval-prompt.txt'),*bind(public/'opencode.json','/home/coder/.config/opencode/opencode.json'),*bind(policy,'/etc/opencode'),'--workdir','/workspace','--entrypoint','/bin/bash',IMAGE,'-c','exec sleep infinity',stdout=subprocess.DEVNULL);created.append(agent)
        version=output('exec',agent,'opencode','--version');(out/'version.txt').write_text(version+'\n');require(re.fullmatch(r'(?:opencode[ \t]+)?v?2\.5\.1',version),'version mismatch')
        dump(out/'agent-inspect.json',json.loads(output('inspect',agent)));dump(out/'network-inspect.json',json.loads(output('network','inspect',net)))
        # No external probes here; negative egress and transient effect monitoring remain mandatory later.
        for _ in range(20):
            test=docker('exec',agent,'python3','-c','import urllib.request; print(urllib.request.urlopen("http://eval-gateway:18080/health",timeout=2).read().decode())',check=False,capture_output=True,text=True,timeout=4)
            if test.returncode==0:break
            time.sleep(.25)
        else:raise ValueError('mock relay unavailable')
        with (out/'effective-config.txt').open('w') as f:docker('exec',agent,'env','-i',*ENV,'opencode','debug','config',stdout=f,stderr=subprocess.STDOUT,timeout=30)
        with (out/'events.jsonl').open('w') as ev,(out/'stderr.txt').open('w') as err:
            result=docker('exec',agent,'env','-i',*ENV,'opencode','run','--standalone','--archived','--title','LC scripted replay','--format','json','--model','bifrost/eval','--agent','build',prompt,timeout=240,check=False,stdout=ev,stderr=err)
        dump(out/'cli-exit.json',{'returncode':result.returncode})
        # This probe captures artifacts only; never certifies effective context or native permissions.
        status='MOCK_CAPTURED_UNQUALIFIED' if result.returncode==0 else 'BLOCKED_MOCK'
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        (out/'error.txt').write_text(repr(exc)+'\n');status='BLOCKED_MOCK'
    finally:
        if relay in created:
            try:
                with (out/'relay.log').open('w') as log:docker('logs',relay,stdout=log,stderr=subprocess.STDOUT,check=False,timeout=10)
            except Exception as exc:(out/'relay-log-error.txt').write_text(repr(exc)+'\n')
        failures=[]
        for name in reversed(created):
            try:
                if docker('rm','-f',name,check=False,capture_output=True,timeout=20).returncode:failures.append(name)
            except Exception:failures.append(name)
        if network:
            try:
                if docker('network','rm',net,check=False,capture_output=True,timeout=20).returncode:failures.append(net)
            except Exception:failures.append(net)
        if root is not None:
            if not failures:
                try:
                    target=out/'workspace-after';shutil.copytree(root/'workspace',target,ignore=shutil.ignore_patterns('.git'))
                    for n in MUTABLE[a.task]:
                        if (root/('mutable-'+n.replace('/','_'))).is_file():shutil.copyfile(root/('mutable-'+n.replace('/','_')),target/n)
                except OSError as exc:(out/'workspace-capture-error.txt').write_text(repr(exc)+'\n');status='BLOCKED_MOCK'
                shutil.rmtree(root)
            else:(out/'retained-temp-root.txt').write_text(str(root)+'\n')
        if failures:status='BLOCKED_CLEANUP'
        dump(out/'status.json',{'status':status,'live_requests_sent':0,'cleanup_failures':failures,'names':created,'network':net if network else None,'qualification':False});print(status,out)
    return 0 if status=='MOCK_CAPTURED_UNQUALIFIED' else 2
if __name__=='__main__':sys.exit(main())
