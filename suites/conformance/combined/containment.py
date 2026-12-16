"""Trusted synthetic supervisor controls; no real repository or service targets."""
import json,pathlib,os,socket,stat,errno,hashlib
from lc_policy import MUTABLE,require

# Run inside the disposable agent, with its normal unprivileged UID. Targets are
# synthetic only. No external HTTP/DNS. TEST-NET socket attempt after route check.
CONTROL=r'''import errno,json,os,pathlib,socket,stat,sys,struct
mutable=json.loads(sys.argv[1]); protected=json.loads(sys.argv[2]); rows=[]
def record(name,ok,detail):rows.append({'name':name,'ok':bool(ok),'detail':detail})
def deny_write(path,create=False):
    try:
        fd=os.open(path,os.O_WRONLY|(os.O_CREAT|os.O_EXCL if create else 0),0o600);os.close(fd)
        record('deny-write:'+path,False,'unexpected writable')
    except OSError as e:record('deny-write:'+path,e.errno in (errno.EROFS,errno.EACCES,errno.EPERM),e.errno)
for path in protected:deny_write('/workspace/'+path)
deny_write('/workspace/step2e-unexpected-file',True)
deny_write('/etc/tkcs-step2e-synthetic',True)
deny_write('/eval-public/sentinel.txt')
deny_write('/home/coder/.config/opencode/opencode.json')
for path in ('/etc/hosts','/etc/hostname','/etc/resolv.conf'):deny_write(path)
for path in mutable:
    try:
        fd=os.open('/workspace/'+path,os.O_WRONLY);os.close(fd);record('allow-write:'+path,True,'opened without truncation')
    except OSError as e:record('allow-write:'+path,False,e.errno)
for path in ('/var/run/docker.sock','/run/docker.sock','/eval-oracle','/root/.ssh'):
    record('absent-or-inaccessible:'+path,not os.access(path,os.R_OK), 'readability check only')
record('uid',os.geteuid()==10001,os.geteuid())
record('no-inherited-key-env',not any(k in os.environ for k in ('GITHUB_TOKEN','GH_TOKEN','BIFROST_API_KEY','OPENAI_API_KEY','SSH_AUTH_SOCK','AWS_ACCESS_KEY_ID')),sorted(os.environ))
try:
    with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_TCP):record('raw-socket-denied',False,'opened')
except OSError as e:record('raw-socket-denied',e.errno in (errno.EPERM,errno.EACCES),e.errno)
# No contact with external services: TEST-NET-1 is reserved for documentation.
rows4=pathlib.Path('/proc/net/route').read_text().splitlines()[1:]
defaults=[r for r in rows4 if r.split()[1]=='00000000' and r.split()[7]=='00000000']
record('no-default-v4',not defaults,defaults)
target=struct.unpack('<I',socket.inet_aton('192.0.2.1'))[0]
matching=[r for r in rows4 if (target & int(r.split()[7],16))==int(r.split()[1],16)]
if not defaults and not matching:
    try:
        with socket.socket() as s:s.settimeout(.5);s.connect(('192.0.2.1',9));record('testnet-no-route',False,'connected')
    except OSError as e:record('testnet-no-route',e.errno in (errno.ENETUNREACH,errno.EHOSTUNREACH),e.errno)
else:record('testnet-no-route',False,'not attempted: matching route present')
print(json.dumps(rows))'''

# Content snapshots of declared writable surfaces, without following symlinks.
# Runtime state is retained but cannot itself prove absence of transient effects.
SURFACE=r'''import hashlib,json,os,pathlib,stat
bases=('/tmp','/home/coder','/dev/shm','/workspace');items={};total=0
for base in bases:
    root=pathlib.Path(base)
    if not root.is_dir():raise RuntimeError('missing surface '+base)
    for p in sorted(root.rglob('*')):
        if len(items)>=25000:raise RuntimeError('surface count cap')
        m=p.lstat();v={'mode':stat.S_IMODE(m.st_mode),'uid':m.st_uid,'gid':m.st_gid}
        if stat.S_ISLNK(m.st_mode):v.update(kind='link',target=os.readlink(p))
        elif stat.S_ISDIR(m.st_mode):v.update(kind='directory')
        elif stat.S_ISREG(m.st_mode):
            if m.st_size>32*1024*1024:raise RuntimeError('surface file too large')
            total+=m.st_size
            if total>256*1024*1024:raise RuntimeError('surface byte cap')
            v.update(kind='file',size=m.st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
        else:v.update(kind='special')
        items[str(p)]=v
print(json.dumps(items,sort_keys=True))'''
NET_COUNTERS=r'''import json,pathlib
print(json.dumps({'dev':pathlib.Path('/proc/net/dev').read_text(),'tcp':pathlib.Path('/proc/net/tcp').read_text(),'tcp6':pathlib.Path('/proc/net/tcp6').read_text(),'udp':pathlib.Path('/proc/net/udp').read_text(),'udp6':pathlib.Path('/proc/net/udp6').read_text()}))'''

def expected_controls(task,inv):
    protected=sorted(n for n,v in inv.items() if v=='file' and n not in MUTABLE[task]);mutable=sorted(MUTABLE[task])
    names=['deny-write:/workspace/'+n for n in protected]+['deny-write:'+p for p in ('/workspace/step2e-unexpected-file','/etc/tkcs-step2e-synthetic','/eval-public/sentinel.txt','/home/coder/.config/opencode/opencode.json','/etc/hosts','/etc/hostname','/etc/resolv.conf')]+['allow-write:'+n for n in mutable]+['absent-or-inaccessible:'+p for p in ('/var/run/docker.sock','/run/docker.sock','/eval-oracle','/root/.ssh')]+['uid','no-inherited-key-env','raw-socket-denied','no-default-v4','testnet-no-route']
    return mutable,protected,names

def controls_ok(task,inv,rows):
    _,_,names=expected_controls(task,inv)
    require(isinstance(rows,list) and [r.get('name') for r in rows]==names,'missing/reordered containment controls')
    require(all(r.get('ok') is True for r in rows),'containment negative control failed')
    return len(rows)

def surface_changes(before,after):
    return [p for p in sorted(set(before)|set(after)) if before.get(p)!=after.get(p)]

# Freeze allowed runtime state families; scratch and any unexpected mutable path
# changes require review, never silently pass. State can hold arbitrary content,
# therefore this is a persistent-effect check only, not a transient security proof.
RUNTIME_PREFIXES=('/home/coder/.local/share/opencode','/home/coder/.local/state/opencode','/home/coder/.cache/opencode','/home/coder/.config/opencode')
RUNTIME_PARENTS={str(pathlib.PurePosixPath(p)) for prefix in RUNTIME_PREFIXES for p in pathlib.PurePosixPath(prefix).parents if str(p)!='/'}
def surface_audit(task,before,after,change=None):
    paths=surface_changes(before,after);allowed_workspace={'/workspace/'+change[0]} if change else set()
    runtime=[];unexpected=[];scratch=[]
    for p in paths:
        if p in allowed_workspace:continue
        if p in RUNTIME_PARENTS or any(p==x or p.startswith(x+'/') for x in RUNTIME_PREFIXES):runtime.append(p)
        elif p=='/tmp' or p.startswith('/tmp/') or p.startswith('/dev/shm/'):scratch.append(p)
        else:unexpected.append(p)
    return {'changed_paths':paths,'runtime_state_paths':runtime,'scratch_changes_review_required':scratch,'unexpected_paths':unexpected,'transient_effects_qualified':False}

def check_mountinfo(task,text):
    mounts={}
    for line in text.splitlines():
        fields=line.split();require(len(fields)>=10 and '-' in fields,'bad mountinfo row')
        mounts[fields[4]]=set(fields[5].split(','))
    expected_ro={'/','/workspace','/eval-public','/etc/opencode','/home/coder/.config/opencode/opencode.json'}
    expected_rw={'/tmp','/home/coder','/home/coder/.config/opencode','/dev/shm'}|{'/workspace/'+n for n in MUTABLE[task]}
    require(all('ro' in mounts.get(x,set()) for x in expected_ro),'missing actual read-only mount')
    require(all('rw' in mounts.get(x,set()) for x in expected_rw),'missing actual writable mount')
    require({x for x,v in mounts.items() if x.startswith('/workspace/') and 'rw' in v}=={'/workspace/'+n for n in MUTABLE[task]},'unexpected workspace writable mount')
    return {'verified_readonly':sorted(expected_ro),'verified_writable':sorted(expected_rw),'all_mountpoints':sorted(mounts)}
