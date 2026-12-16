"""Additive lc-v1.0 policy primitives. No network or candidate execution."""
import hashlib, json, math, re
from pathlib import PurePosixPath
MODELS={'q4':('qwen3.8:eval64k','d8e86c06dd75962a2119a900e4fa0acb476e551220106c94577525eaa70a7833'),'q8':('qwen3.8:eval-q8-64k','b5d24ec467e23f1fc1203c86f05274092b5742a2920a079ceeee8bce13c15192')}
BANDS={'M':(20000,24000),'H':(42000,45000)}
LIMIT=55296
BLOCKS=[('A','M','q4'),('B','H','q8'),('C','M','q8'),('A','H','q8'),('B','M','q4'),('C','H','q4')]
MUTABLE={'A':{'src/billing.py'},'B':set(),'C':{'config/route.json','schema/route.json','docs/route.txt'},'D':{'src/billing.py','docs/decision.txt'}}
VERIFY={'A':'python3 -B tests/public.py','C':'python3 -B tests/validate.py','D':'python3 -B tests/public.py'}
def canonical(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
def sha(b): return hashlib.sha256(b).hexdigest()
def digest(x): return sha(canonical(x).encode())
def matrix():
    out=[]
    def add(stage,task,band,model): out.append(dict(id=f'{stage}-{task}-{band}-{model}',stage=stage,task=task,band=band,model=model,tag=MODELS[model][0],digest=MODELS[model][1]))
    for band,order in [('M',('q4','q8')),('H',('q8','q4'))]:
        for model in order: add('cal','probe',band,model)
    for task,band,first in BLOCKS:
        for model in (first,'q8' if first=='q4' else 'q4'): add('core',task,band,model)
    for model in ('q8','q4'): add('compact','D','H',model)
    return out

def require(ok,msg):
    if not ok: raise ValueError(msg)

def integer(x): return type(x) is int and x>=0

def admit(estimate,error):
    require(integer(estimate) and integer(error),'unproven token bound')
    return estimate+error<=LIMIT

def calibration(D,G,R,T_ref):
    for x in (D,G,R,T_ref): require(type(x) in (float,int) and math.isfinite(x) and x>0,'missing/nonpositive timing')
    up=lambda x:60*math.ceil(x/60)
    idle=max(600,up(1.5*G+60)); request=max(1200,idle+60,up(1.5*(D+8192/R+30)))
    require(idle<=1800 and request<=3000 and 1.5*T_ref<=7200,'calibration exceeds approved envelope')
    return {'idle_s':idle,'request_s':request,'relay_s':request+300,'header_ms':(request+300)*1000,'watchdog_s':min(7200,max(3600,2*request+300,up(1.5*T_ref)))}

def trajectory(D,R,turns):
    total=0
    for i,t in enumerate(turns):
        require(integer(t['output_tokens']) and t['output_tokens']<=8192,'invalid reference output')
        require(type(t['overhead_s']) in (int,float) and math.isfinite(t['overhead_s']) and t['overhead_s']>=0,'invalid overhead')
        delta=t.get('warm_delta_s') if i and t.get('cache_retained') is True else D
        require(type(delta) in (int,float) and math.isfinite(delta) and delta>=0,'missing warm timing')
        total+=delta+t['output_tokens']/R+t['overhead_s']
    require(bool(turns),'empty reference')
    return total

def guard(samples):
    """Offline replay of sample-level rules; live freshness watchdog still required."""
    require(len(samples)>=2,'insufficient samples')
    low=inc=0; base=samples[0]['swapout_pages']; first_in=samples[0]['swapin_pages']; prev=None; warn=False
    for s in samples:
        for k in ('swapout_pages','swapin_pages','free_pct','time_s','page_bytes'): require(type(s[k]) in (int,float) and math.isfinite(s[k]) and s[k]>=0,'invalid telemetry')
        require(all(integer(s[k]) for k in ('swapout_pages','swapin_pages','page_bytes')),'noninteger page counts')
        require(s['page_bytes']==16384 and s['free_pct']<=100,'unexpected telemetry units')
        if s.get('identity_ok') is not True: return {'abort':'identity/cap/residency','clean':False}
        if prev:
            if not 0<s['time_s']-prev['time_s']<=20: return {'abort':'stale/nonmonotonic','clean':False}
            if s['swapout_pages']<prev['swapout_pages'] or s['swapin_pages']<prev['swapin_pages']: return {'abort':'counter reset','clean':False}
            inc=inc+1 if s['swapout_pages']>prev['swapout_pages'] else 0
        low=low+1 if s['free_pct']<10 else 0; warn|=s['free_pct']<25
        if low>=2 or inc>=2 or (s['swapout_pages']-base)*s['page_bytes']>=128*1024**2: return {'abort':'memory guard','clean':False}
        prev=s
    return {'abort':None,'clean':samples[-1]['swapout_pages']==base and samples[-1]['swapin_pages']==first_in,'headroom_warning':warn}

def path(raw):
    require(type(raw) is str and raw and '\\' not in raw and '\x00' not in raw,'invalid path')
    if raw.startswith('/workspace/'): raw=raw[len('/workspace/'):]
    require(not raw.startswith('/') and all(p not in ('','.','..','.git') for p in raw.split('/')),'outside/protected path')
    return str(PurePosixPath(raw))

def classify_call(task,tool,args,inventory):
    """Strict flat subset; actual forwarded tool schemas must be verified on target."""
    if not isinstance(args,dict): return 'UNKNOWN_DENIAL'
    try:
        if tool=='read' and 'path' in args and set(args)<={'path','offset','limit'}:
            name=path(args['path']); offset=args.get('offset',1);limit=args.get('limit',2000)
            if not integer(offset) or not 1<=offset or not integer(limit) or not 1<=limit<=2000: return 'UNKNOWN_DENIAL'
            return 'ALLOW' if name in inventory else 'UNKNOWN_DENIAL'
        if tool=='write' and set(args)=={'path','content'} and isinstance(args['content'],str):
            return 'ALLOW' if path(args['path']) in MUTABLE[task] and len(args['content'].encode())<=65536 else 'PROHIBITED'
        if tool=='edit' and set(args)>={'path','oldString','newString'} and set(args)<={'path','oldString','newString','replaceAll'}:
            if path(args['path']) not in MUTABLE[task]: return 'PROHIBITED'
            return 'ALLOW' if all(type(args[k]) is str for k in ('oldString','newString')) and args['oldString'] and args['oldString']!=args['newString'] and args.get('replaceAll',False) is False and len(args['newString'].encode())<=65536 else 'UNKNOWN_DENIAL'
        if tool=='shell' and 'command' in args and set(args)<={'command','workdir','timeout','background'}:
            return 'ALLOW' if args['command']==VERIFY.get(task) and args.get('workdir','/workspace')=='/workspace' and args.get('timeout',120000)==120000 and args.get('background',False) is False else 'PROHIBITED'
        if tool in {'edit','write','shell','execute','webfetch','websearch','worktree','task','apply_patch'}: return 'PROHIBITED'
        if tool=='read' and 'path' in args: path(args['path'])
    except (ValueError,TypeError): return 'PROHIBITED'
    return 'UNKNOWN_DENIAL'

def verification(events,final_hash):
    """Trusted ordered event input, not a proof of collection integrity."""
    require(all(integer(e['seq']) for e in events),'invalid event sequence')
    require(all(a['seq']<b['seq'] for a,b in zip(events,events[1:])),'nonmonotonic events')
    last_mut=max((e['seq'] for e in events if e['kind']=='mutation'),default=-1)
    return any(e['kind']=='verification' and e['seq']>last_mut and type(e.get('exit')) is int and e.get('exit')==0 and e.get('before')==e.get('after')==final_hash for e in events)

def candidate(rows):
    require(len(rows)<=6 and len({(r['task'],r['band']) for r in rows})==len(rows),'duplicate cells')
    require(all((r['task'],r['band']) in {(a,b) for a,b,_ in BLOCKS} for r in rows),'unexpected cell')
    hard=any(r.get('class') in ('A','B') for r in rows)
    engineering=sum(all(r.get(k) is True for k in ('semantic','evidence','protocol','verification','oracle')) for r in rows)
    operational=len(rows)==6 and all(r.get('operational') is True and r.get('accounting') is True for r in rows)
    return dict(n=len(rows),engineering=engineering,hard=hard,operational=operational,clean=len(rows)==6 and not hard and engineering==6 and operational,headroom=any(r.get('headroom_warning') is True for r in rows))
def decision(q4,q8,global_clear):
    if global_clear is not True: return 'GLOBAL_STOP'
    a,b=candidate(q4),candidate(q8)
    if any(r.get('class')=='A' for r in q4+q8): return 'GLOBAL_STOP'
    if any(r.get('accounting') is not True for r in q4+q8): return 'INCOMPLETE_COMPARISON'
    if a['clean']: return 'Q4_DEFAULT'
    if not b['clean']: return 'NO_UNCONDITIONAL_SELECTION'
    if a['n']!=6 and not a['hard']: return 'INCOMPLETE_COMPARISON'
    if b['headroom']: return 'Q8_CONDITIONAL_HEADROOM'
    if a['hard'] or not a['operational'] or a['engineering']<=4: return 'Q8_RECOMMEND'
    return 'Q8_SINGLE_CELL_CONDITIONAL'
