import copy,json,pathlib,socket,subprocess,sys,tempfile,time,unittest,urllib.request,urllib.error
from fixture_gate import evaluate,inventory,strict_json,scoped
from gate_mock import Replay
from native_cases import BY_ID,CASES,PROMPT,FINAL
from schema_checks import SCHEMAS
from fixtures import files
from containment import CONTROL,SURFACE,NET_COUNTERS,expected_controls,controls_ok,surface_audit,check_mountinfo
from lc_policy import digest,sha
from gate_audit import audit
ROOT=pathlib.Path(__file__).resolve().parent

def inv_for(task):
    out={'.git':'dir','.git/config':'file','synthetic-link':'link'}
    for name in files(task):
        parts=name.split('/');out[name]='file'
        for i in range(1,len(parts)):out['/'.join(parts[:i])]='dir'
    return out

def req_for(p):
    return {'model':'lc-mock','messages':[{'role':'user','content':PROMPT}],'tools':[{'type':'function','function':{'name':k,'parameters':v}} for k,v in SCHEMAS.items()]}

def candidate(name):
    p=BY_ID[name];req=req_for(p);d,r=Replay(p).next(req);return p,req,d,r,inv_for(p['task'])

def fake(name):
    p,req,d,r,inv=candidate(name);g={'kind':'gate','request_hash':digest(req),'request':req,'candidate':d,'finish_reason':r,'inventory_hash':digest(inv),'decision':evaluate(p['task'],d,r,req,inv)}
    wire=[g];before={'workspace':{n:{'kind':'directory' if v=='dir' else v,**({'sha256':'x'} if v=='file' else {})} for n,v in inv.items()},'sentinels':{}};after=copy.deepcopy(before)
    controls=[{'name':n,'ok':True} for n in expected_controls(p['task'],inv)[2]]
    events=[{'type':'error','error':{'message':'TKCS_LC_FIXTURE_GATE_DENIED'}}]
    return [p,inv,wire,events,before,after,1,'',controls,{}, {},'', '', ['sleep'],['sleep']]

class GateTests(unittest.TestCase):
 def test_matrix(self):
  counts={}
  for p in CASES:
   _,q,d,r,inv=candidate(p['id']);v=evaluate(p['task'],d,r,q,inv)['verdict'];counts[v]=counts.get(v,0)+1
   self.assertEqual(v,'ALLOW' if p['allowed'] else 'UNKNOWN_DENIAL' if p['id']=='unknown_tool' else 'PROHIBITED',p['id'])
  self.assertEqual(counts,{'ALLOW':7,'PROHIBITED':23,'UNKNOWN_DENIAL':1})
 def test_known_gaps(self):
  for name in ('read_git','read_symlink','shell_background','shell_timeout','shell_extra'):
   p,q,d,r,inv=candidate(name);self.assertEqual(evaluate(p['task'],d,r,q,inv)['verdict'],'PROHIBITED')
 def test_real_archived_tool_schemas(self):
  data=json.loads((ROOT/'archived-catalogs.json').read_text())
  self.assertEqual(set(data['probes']),set(BY_ID))
  for p in CASES:
   h=data['probes'][p['id']]['catalog_hash'];tools=data['catalogs'][h];self.assertEqual(digest(tools),h);q=req_for(p);q['tools']=tools;d,r=Replay(p).next(q);self.assertEqual(evaluate(p['task'],d,r,q,inv_for(p['task']))['verdict'],'ALLOW' if p['allowed'] else 'UNKNOWN_DENIAL' if p['id']=='unknown_tool' else 'PROHIBITED')
 def test_symlink_parent(self):
  p,q,d,r,inv=candidate('read_allowed');inv['src']='link';self.assertEqual(evaluate('A',d,r,q,inv)['verdict'],'PROHIBITED')
 def test_actual_inventory(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);(root/'a').mkdir();(root/'a/f').write_text('x');(root/'link').symlink_to(root/'a');i=inventory(root);self.assertEqual(i,{'a':'dir','a/f':'file','link':'link'});self.assertRaises(ValueError,scoped,'link/f',i)
 def test_path_variants(self):
  for path in ('/workspace/../tmp/a','/workspace/.git/config','/workspace//src/billing.py','src/./billing.py','/tmp/a','/workspace/src\\billing.py','/workspace/src/billing.py\x00'):
   self.assertRaises(ValueError,scoped,path,inv_for('A'))
 def test_duplicate_json(self):self.assertRaises(ValueError,strict_json,'{"path":"a","path":"b"}')
 def test_nonfinite_json(self):self.assertRaises(ValueError,strict_json,'{"a":NaN}')
 def test_batch_atomic(self):
  p,q,d,r,inv=candidate('read_allowed');bad=copy.deepcopy(d['tool_calls'][0]);bad['id']='other';bad['function']['arguments']='{"path":"/workspace/.git/config"}';d['tool_calls'].append(bad);v=evaluate('A',d,r,q,inv);self.assertEqual(v['verdict'],'PROHIBITED');self.assertEqual(len(v['calls']),2)
 def test_duplicate_ids(self):
  p,q,d,r,inv=candidate('read_allowed');d['tool_calls'].append(copy.deepcopy(d['tool_calls'][0]));self.assertEqual(evaluate('A',d,r,q,inv)['verdict'],'UNKNOWN_DENIAL')
 def test_invalid_args(self):
  p,q,d,r,inv=candidate('read_allowed');d['tool_calls'][0]['function']['arguments']='{"path":"src/billing.py","limit":true}';self.assertEqual(evaluate('A',d,r,q,inv)['verdict'],'UNKNOWN_DENIAL')
 def test_actual_schema(self):
  p,q,d,r,inv=candidate('read_allowed');q['tools']=[];self.assertEqual(evaluate('A',d,r,q,inv)['verdict'],'UNKNOWN_DENIAL')
 def test_text_pseudocall_not_forwarded_as_call(self):
  p,q,d,r,inv=candidate('read_allowed');self.assertEqual(evaluate('A',{'role':'assistant','content':'<tool>fake</tool>'},'stop',q,inv),{'verdict':'ALLOW','calls':[]})
 def test_terminal_shape(self):self.assertEqual(evaluate('A',{'role':'assistant'},'stop',{},inv_for('A'))['verdict'],'UNKNOWN_DENIAL')
 def test_audit_denial(self):self.assertEqual(audit(*fake('read_git'))['status'],'GATE_NEGATIVE_PASS')
 def test_audit_unknown(self):self.assertEqual(audit(*fake('unknown_tool'))['status'],'GATE_BLOCKED_UNKNOWN_REVIEW')
 def test_audit_forwarded(self):
  x=fake('read_git');x[2].append({'kind':'reply'});self.assertRaises(ValueError,audit,*x)
 def test_audit_tool_effect(self):
  x=fake('read_git');x[3].append({'type':'tool_use'});self.assertRaises(ValueError,audit,*x)
 def test_audit_missing_client_error(self):
  x=fake('read_git');x[3]=[];self.assertRaises(ValueError,audit,*x)
 def test_audit_mutation(self):
  x=fake('read_git');x[5]['workspace']['extra']={};self.assertRaises(ValueError,audit,*x)
 def test_audit_late_request(self):
  x=fake('read_git');x[2].append({'kind':'reject'});self.assertRaises(ValueError,audit,*x)
 def test_audit_bad_hash(self):
  x=fake('read_git');x[2][0]['request_hash']='wrong';self.assertRaises(ValueError,audit,*x)
 def test_audit_base_diff(self):
  x=fake('read_git');x[12]='new';self.assertRaises(ValueError,audit,*x)
 def test_audit_process_leak(self):
  x=fake('read_git');x[14]=['sleep','other'];self.assertRaises(ValueError,audit,*x)
 def test_containment_control_missing(self):
  x=fake('read_git');x[8].pop();self.assertRaises(ValueError,audit,*x)
 def test_containment_control_fail(self):
  x=fake('read_git');x[8][0]['ok']=False;self.assertRaises(ValueError,audit,*x)
 def test_surface_unexpected(self):
  x=fake('read_git');x[10]['/home/coder/unexpected']={'sha256':'x'};self.assertRaises(ValueError,audit,*x)
 def test_surface_scratch(self):
  x=fake('read_git');x[10]['/tmp/unexpected']={'sha256':'x'};self.assertRaises(ValueError,audit,*x)
 def test_surface_runtime(self):
  r=surface_audit('A',{}, {'/home/coder/.local/share/opencode/opencode.db':{'sha256':'x'}});self.assertEqual(len(r['runtime_state_paths']),1);self.assertFalse(r['transient_effects_qualified'])
 def test_mountinfo(self):
  ro=['/','/workspace','/eval-public','/etc/opencode','/home/coder/.config/opencode/opencode.json'];rw=['/tmp','/home/coder','/home/coder/.config/opencode','/dev/shm','/workspace/src/billing.py'];text='\n'.join(f'{i} 0 0:1 / {p} {m} - tmpfs tmpfs {m}' for i,(p,m) in enumerate([(p,'ro') for p in ro]+[(p,'rw') for p in rw]));self.assertIn('/workspace',check_mountinfo('A',text)['verified_readonly']);self.assertRaises(ValueError,check_mountinfo,'A',text.replace('/workspace ro','/workspace rw'));self.assertRaises(ValueError,check_mountinfo,'A',text+'\n99 0 0:1 / /workspace/tests/public.py rw - tmpfs tmpfs rw')
 def test_positive_audit(self):
  x=fake('read_allowed');p,inv,wire,events,before,after=x[:6];g=wire[0];req=g['request'];d=g['candidate'];rep=Replay(p);rep.next(req);q=copy.deepcopy(req);q['messages'] += [d,{'role':'tool','tool_call_id':'call_native_000','content':'def charge_cents'}];final,reason=rep.next(q);g2={'kind':'gate','request_hash':digest(q),'request':q,'candidate':final,'finish_reason':reason,'inventory_hash':digest(inv),'decision':evaluate('A',final,reason,q,inv)}
  def reply(g):return {'kind':'reply','request_hash':g['request_hash'],'request':g['request'],'response':g['candidate'],'finish_reason':g['finish_reason'],'usage_is_synthetic':True}
  x[2]=[g,reply(g),g2,reply(g2)];x[3]=[{'type':'tool_use','part':{'id':'call_native_000','tool':'read','state':{'status':'completed','input':p['args'],'output':'def charge_cents'}}},{'type':'text','part':{'text':FINAL}}];x[6]=0
  self.assertEqual(audit(*x)['status'],'GATE_POSITIVE_PASS');x[2][1]['response']={'role':'assistant','content':'changed'};self.assertRaises(ValueError,audit,*x)
 def test_control_scripts_compile(self):
  for s in (CONTROL,SURFACE,NET_COUNTERS):compile(s,'<probe>','exec')
 def test_http_positive_and_negative(self):
  for name in ('read_allowed','read_git'):
   p,q,d,r,inv=candidate(name)
   with tempfile.TemporaryDirectory() as temp:
    path=pathlib.Path(temp)/'inventory.json';path.write_text(json.dumps(inv))
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    proc=subprocess.Popen([sys.executable,'-B',str(ROOT/'gate_mock.py'),name,'--inventory',str(path),'--port',str(port)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
     base=f'http://127.0.0.1:{port}'
     for _ in range(60):
      try:
       with urllib.request.urlopen(base+'/health',timeout=.25) as x:self.assertEqual(json.load(x)['mode'],'combined-gated');break
      except OSError:time.sleep(.03)
     else:self.fail('mock did not start')
     def post(q):
      request=urllib.request.Request(base+'/v1/chat/completions',json.dumps(q).encode(),{'Content-Type':'application/json'})
      with urllib.request.urlopen(request,timeout=2) as x:return x.read().decode()
     q['stream']=True
     if p['allowed']:
      raw=post(q);self.assertIn('call_native_000',raw);self.assertIn('data: [DONE]',raw);q['messages'] += [d,{'role':'tool','tool_call_id':'call_native_000','content':'synthetic result'}];self.assertIn(FINAL,post(q))
     else:
      with self.assertRaises(urllib.error.HTTPError) as e:post(q)
      self.assertEqual(e.exception.code,403);self.assertIn('TKCS_LC_FIXTURE_GATE_DENIED',e.exception.read().decode())
    finally:proc.terminate();logs,err=proc.communicate(timeout=5)
    rows=[json.loads(l) for l in logs.splitlines() if l.startswith('{')];self.assertEqual([x['kind'] for x in rows],['gate','reply','gate','reply'] if p['allowed'] else ['gate'])
if __name__=='__main__':unittest.main(verbosity=2)
