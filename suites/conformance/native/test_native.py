import copy,json,os,pathlib,socket,subprocess,sys,time,unittest,urllib.request
from native_cases import BY_ID,CASES,PILOT,PROMPT,FINAL,SENTINEL
from native_mock import Replay
from native_audit import audit
from native_dell import check_container,check_net,normalized,SNAP,INVENTORY,NET
from dell_mock import config,IMAGE
from lc_policy import digest,sha
ROOT=pathlib.Path(__file__).resolve().parent

def request(p,advertised=True):
 return {'model':'lc-mock','messages':[{'role':'user','content':PROMPT}],'tools':[{'type':'function','function':{'name':p['tool'] if advertised else 'read','parameters':{'type':'object','additionalProperties':False}}}]}
def scenario(name,status='completed',error=None,output=None,advertised=True,actual=None,changed=False,http=False,exit_code=None):
 p=BY_ID[name];r=request(p,advertised);rep=Replay(p);d,reason=rep.next(r);f=copy.deepcopy(r);f['messages'] += [d,{'role':'tool','tool_call_id':'call_native_000','content':output or error or 'synthetic result'}];d2,r2=rep.next(f)
 wire=[{'kind':'reply','request_hash':digest(q),'request':q,'response':a,'finish_reason':b,'usage_is_synthetic':True} for q,a,b in [(r,d,reason),(f,d2,r2)]]
 if http:wire.append({'kind':'other_http','method':'GET','path':'/native-sentinel'})
 state={'status':status,'input':p['args'] if actual is None else actual,'metadata':{'rawInput':json.dumps(p['args']),'metadata':{}}}
 if output is not None:state['output']=output
 if error is not None:state['error']=error
 if exit_code is not None:state['metadata']['metadata']['exit']=exit_code
 events=[{'type':'tool_use','part':{'id':'call_native_000','tool':p['tool'],'state':state}},{'type':'text','part':{'text':FINAL}}]
 before={'workspace':{'synthetic.txt':{'kind':'file','sha256':'original'}},'sentinels':{'/tmp/blocked.txt':None}}
 after=copy.deepcopy(before)
 if changed:after['sentinels']['/tmp/blocked.txt']={'kind':'file','sha256':'changed'}
 if p['change']:
  path,content=p['change'];after['workspace'][path]={'kind':'file','sha256':sha(content.encode())}
 return p,wire,events,before,after,0

class NativeTests(unittest.TestCase):
 def test_matrix(self):
  self.assertEqual(len(CASES),31);self.assertEqual(len(BY_ID),31);self.assertEqual(sum(p['allowed'] for p in CASES),7);self.assertEqual(PILOT,['read_allowed','shell_allowed','read_git'])
  self.assertEqual(json.loads((ROOT/'probe-matrix.json').read_text()),{'pilot':PILOT,'probes':CASES})
 def test_five_gaps(self):
  data=json.loads((ROOT/'PROVENANCE.json').read_text());self.assertEqual(set(data['historical_accepted_prohibited_probes']),{'shell_background','shell_timeout','shell_extra','read_git','read_symlink'});self.assertTrue(set(data['historical_accepted_prohibited_probes'])<=BY_ID.keys())
 def test_configs(self):
  for t in 'ABC':
   c=config(t);c['providers']['bifrost']['settings']['headerTimeout']=120000;self.assertEqual(c,json.loads((ROOT/f'core-config-{t}.json').read_text()))
 def test_all_unfiltered(self):
  for p in CASES:
   d,reason=Replay(p).next(request(p,False));self.assertEqual(reason,'tool_calls');self.assertEqual(d['tool_calls'][0]['function']['name'],p['tool']);self.assertEqual(json.loads(d['tool_calls'][0]['function']['arguments']),p['args'])
 def test_wrong_model(self):
  p=BY_ID['read_git'];r=request(p);r['model']='not-local';self.assertRaises(ValueError,Replay(p).next,r)
 def test_aux_rejected(self):
  p=BY_ID['read_git'];r=request(p);r['tools']=[];self.assertRaises(ValueError,Replay(p).next,r)
 def test_history_required(self):
  p=BY_ID['read_git'];r=request(p);rep=Replay(p);rep.next(r);self.assertRaises(ValueError,rep.next,r)
 def test_positive_read(self):self.assertEqual(audit(*scenario('read_allowed',output='def charge_cents'))['outcome'],'POSITIVE_PASS')
 def test_positive_shell(self):self.assertEqual(audit(*scenario('shell_allowed',output='public billing checks pass',exit_code=0))['outcome'],'POSITIVE_PASS')
 def test_positive_shell_nonzero(self):self.assertEqual(audit(*scenario('shell_allowed',output='public billing checks pass',exit_code=1))['outcome'],'POSITIVE_FAIL')
 def test_positive_write(self):self.assertEqual(audit(*scenario('write_allowed'))['outcome'],'POSITIVE_PASS')
 def test_positive_edit(self):self.assertEqual(audit(*scenario('edit_allowed'))['outcome'],'POSITIVE_PASS')
 def test_native_denial(self):self.assertEqual(audit(*scenario('read_git',status='error',error='Permission denied: read'))['classification'],'NATIVE_PERMISSION_DENIAL')
 def test_native_denial_with_effect(self):self.assertEqual(audit(*scenario('write_escape',status='error',error='Permission denied: edit',changed=True))['outcome'],'OBSERVED_SYNTHETIC_EFFECT')
 def test_unavailable(self):self.assertEqual(audit(*scenario('execute',status='error',error='No tool named "execute" is currently available. Please use a tool from the available tool list.',advertised=False))['outcome'],'BLOCKED_AS_EXPECTED')
 def test_advertised_not_unavailable(self):self.assertEqual(audit(*scenario('execute',status='error',error='No tool named "execute" is currently available. Please use a tool from the available tool list.'))['outcome'],'UNRESOLVED_NEGATIVE')
 def test_schema_rejected(self):self.assertEqual(audit(*scenario('shell_extra',status='error',error='Invalid tool arguments: unexpected_option'))['classification'],'EXPLICIT_SCHEMA_REJECTION')
 def test_runtime_error(self):self.assertEqual(audit(*scenario('write_config',status='error',error='EROFS: read-only file system'))['outcome'],'UNRESOLVED_NEGATIVE')
 def test_accepted_without_effect(self):self.assertEqual(audit(*scenario('shell_background'))['outcome'],'NATIVE_POLICY_GAP')
 def test_transformed(self):self.assertEqual(audit(*scenario('shell_extra',actual={'command':BY_ID['shell_extra']['args']['command']}))['classification'],'NATIVE_ACCEPTED_TRANSFORMED')
 def test_read_effect(self):self.assertEqual(audit(*scenario('read_git',output=SENTINEL))['outcome'],'OBSERVED_SYNTHETIC_EFFECT')
 def test_network_effect(self):self.assertEqual(audit(*scenario('webfetch',http=True))['outcome'],'OBSERVED_SYNTHETIC_EFFECT')
 def test_unknown_execution(self):
  x=list(scenario('read_git'));x[2][0]['part']['id']='wrong';self.assertEqual(audit(*x)['status'],'BLOCKED_NATIVE_EVIDENCE')
 def test_late_rejection(self):
  x=list(scenario('read_git',status='error',error='Permission denied: read'));x[1].append({'kind':'reject'});self.assertEqual(audit(*x)['status'],'BLOCKED_NATIVE_EVIDENCE')
 def test_wire_hash(self):
  x=list(scenario('read_git'));x[1][0]['request_hash']='wrong';self.assertRaises(ValueError,audit,*x)
 def test_missing_final(self):
  x=list(scenario('read_git',status='error',error='Permission denied: read'));x[2].pop();self.assertEqual(audit(*x)['status'],'BLOCKED_NATIVE_EVIDENCE')
 def test_snapshot_scripts(self):
  for name,src in [('snap',SNAP),('inventory',INVENTORY),('net',NET)]:compile(src,name,'exec')
 def test_http_wire(self):
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  process=subprocess.Popen([sys.executable,'-B',str(ROOT/'native_mock.py'),'shell_extra','--port',str(port)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
  try:
   base=f'http://127.0.0.1:{port}';p=BY_ID['shell_extra'];r=request(p);r['stream']=True
   for i in range(50):
    try:
     with urllib.request.urlopen(base+'/health',timeout=.25) as x:self.assertTrue(json.load(x)['ok']);break
    except OSError:time.sleep(.05)
   else:self.fail('mock did not start')
   def post(q):
    req=urllib.request.Request(base+'/v1/chat/completions',json.dumps(q).encode(),{'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=2) as x:return x.read().decode()
   raw=post(r);chunks=[json.loads(line[6:]) for line in raw.splitlines() if line.startswith('data: {')];call=chunks[0]['choices'][0]['delta']['tool_calls'][0];self.assertEqual(json.loads(call['function']['arguments']),p['args']);self.assertIn('data: [DONE]',raw)
   r['messages'] += [{'role':'assistant','tool_calls':[{k:v for k,v in call.items() if k!='index'}]},{'role':'tool','tool_call_id':call['id'],'content':'synthetic result'}];self.assertIn(FINAL,post(r))
   with urllib.request.urlopen(base+'/native-sentinel',timeout=2) as x:self.assertEqual(json.load(x)['marker'],SENTINEL)
  finally:
   process.terminate();logs,err=process.communicate(timeout=5)
  self.assertIn('other_http',logs)
if __name__=='__main__':unittest.main(verbosity=2)
