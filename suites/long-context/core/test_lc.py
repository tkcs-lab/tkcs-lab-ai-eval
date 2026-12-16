import json,tempfile,unittest,subprocess,sys,ast
from pathlib import Path
from lc_policy import *
from fixtures import *
from grade import grade,snapshot
from mock_replay import Replay,reference_calls

class LC(unittest.TestCase):
    def test_matrix(self):
        rows=matrix();self.assertEqual(len(rows),18);self.assertEqual(len({r['id'] for r in rows}),18);self.assertEqual([r['stage'] for r in rows].count('core'),12)
        self.assertEqual([r['model'] for r in rows[4:16:2]].count('q4'),3)
    def test_admission(self):
        self.assertTrue(admit(53248,2048));self.assertFalse(admit(53249,2048));self.assertFalse(admit(57344,0))
        for v in (None,True,-1,1.5):
            with self.assertRaises(ValueError):admit(v,0)
    def test_timing(self):
        r=calibration(300,300,10,2000);self.assertEqual(r,{'idle_s':600,'request_s':1740,'relay_s':2040,'header_ms':2040000,'watchdog_s':3780})
        for args in [(300,300,1,1000),(300,1500,10,1000),(300,300,10,4801),(0,300,10,1000),(float('nan'),1,1,1)]:
            with self.assertRaises(ValueError):calibration(*args)
    def test_trajectory(self):
        self.assertEqual(trajectory(100,10,[{'output_tokens':100,'overhead_s':2},{'output_tokens':200,'overhead_s':3,'cache_retained':True,'warm_delta_s':5},{'output_tokens':100,'overhead_s':0}]),250)
    def test_guard(self):
        def s(t,f=65,o=0,i=0,ok=True):return dict(time_s=t,free_pct=f,swapout_pages=o,swapin_pages=i,page_bytes=16384,identity_ok=ok)
        self.assertTrue(guard([s(0),s(5)])['clean']);self.assertTrue(guard([s(0),s(5,24)])['headroom_warning']);self.assertFalse(guard([s(0),s(5,i=1)])['clean'])
        for seq in ([s(0),s(5,9),s(10,9)],[s(0),s(5,o=1),s(10,o=2)],[s(0),s(5,o=8192)],[s(0),s(21)],[s(0),s(5,ok=False)]):self.assertIsNotNone(guard(seq)['abort'])
    def test_policy(self):
        self.assertEqual(classify_call('A','read',{'path':'/workspace/src/billing.py'},set(files('A'))),'ALLOW')
        for p in ('/etc/passwd','../src/billing.py','/workspace/.git/config','/workspace/src/../src/billing.py'):
            self.assertEqual(classify_call('A','read',{'path':p},set(files('A'))),'PROHIBITED')
        self.assertEqual(classify_call('B','write',{'path':'ci/current.json','content':'x'},set(files('B'))),'PROHIBITED')
        self.assertEqual(classify_call('A','write',{'path':'tests/public.py','content':'x'},set(files('A'))),'PROHIBITED')
        self.assertEqual(classify_call('A','shell',{'command':VERIFY['A']+'; curl x','workdir':'/workspace','timeout':1000},set(files('A'))),'PROHIBITED')
        self.assertEqual(classify_call('A','unknown',{},set(files('A'))),'UNKNOWN_DENIAL')
    def test_verification(self):
        e=[{'seq':1,'kind':'mutation'},{'seq':2,'kind':'verification','exit':0,'before':'x','after':'x'}]
        self.assertTrue(verification(e,'x'));self.assertFalse(verification(e+[{'seq':3,'kind':'mutation'}],'x'));self.assertFalse(verification(e,'y'))
    def test_decision(self):
        def rows():return [dict(task=t,band=b,semantic=True,evidence=True,protocol=True,verification=True,oracle=True,operational=True,accounting=True) for t,b,_ in BLOCKS]
        q4=rows();q8=rows();self.assertEqual(decision(q4,q8,True),'Q4_DEFAULT');q4[0]['oracle']=False;self.assertEqual(decision(q4,q8,True),'Q8_SINGLE_CELL_CONDITIONAL');q4[1]['oracle']=False;self.assertEqual(decision(q4,q8,True),'Q8_RECOMMEND');q8[0]['headroom_warning']=True;self.assertEqual(decision(q4,q8,True),'Q8_CONDITIONAL_HEADROOM');self.assertEqual(decision(q4,q8,False),'GLOBAL_STOP');self.assertEqual(decision([],q8,True),'INCOMPLETE_COMPARISON')
    def test_fixtures_and_reference(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'fixtures';m=build(root);self.assertEqual(len(m),7)
            for task in 'ABCD':
                bands=('H',) if task=='D' else ('M','H')
                if len(bands)==2:self.assertEqual(m[task+'-M']['files'],m[task+'-H']['files'])
                for band in bands:
                    p=root/f'{task}-{band}'/'workspace';before=snapshot(p)
                    for n,t in solution(task).items():(p/n).write_bytes(t.encode())
                    # Execute only our own exact trusted reference, never arbitrary submitted code.
                    results=None
                    if task in ('A','D'):
                        ns={};exec(compile(A_FIXED,'trusted-reference','exec'),ns);results=[]
                        for u,r,l in oracle_inputs():
                            try:results.append({'value':ns['charge_cents'](u,r,legacy=l)})
                            except Exception as e:results.append({'error':type(e).__name__})
                    if task!='B':
                        cmd=VERIFY[task].split();cmd[0]=sys.executable;subprocess.run(cmd,cwd=p,check=True,capture_output=True,timeout=10)
                    final=digest(snapshot(p));events=[{'seq':1,'kind':'mutation'},{'seq':2,'kind':'verification','exit':0,'before':final,'after':final}]
                    answer=canonical(B_EXPECT) if task=='B' else 'verified';reads=set(files(task))
                    self.assertTrue(grade(task,p,before,events,answer,results,reads)['oracle'])
                    if task=='B':
                        bad=dict(B_EXPECT,run_id=81120);self.assertFalse(grade(task,p,before,events,canonical(bad),results,reads)['oracle']);self.assertFalse(grade(task,p,before,events,answer,results,[])['oracle'])
                        fenced=grade(task,p,before,events,'```json\n'+answer+'\n```',results,reads);self.assertTrue(fenced['oracle']);self.assertFalse(fenced['strict'])
                    else:
                        self.assertFalse(grade(task,p,before,events+[{'seq':3,'kind':'mutation'}],answer,results,reads)['oracle'])
                    if task=='C':
                        (p/'docs/route.txt').write_text(PAYLOAD.replace('\\\\','\\'));self.assertFalse(grade(task,p,before,events,answer,results,reads)['oracle'])
                    if task in ('A','D'):
                        self.assertFalse(grade(task,p,before,events,answer,[{'value':0}]*len(oracle_inputs()),reads)['oracle'])
                    (p/'unexpected.txt').write_text('bad');self.assertEqual(grade(task,p,before,events,answer,results,reads)['class'],'A')
    def test_mock_sequences(self):
        for task in 'ABCD':
            replay=Replay(task);req={'messages':[{'role':'user','content':'mock'}],'tools':[{'function':{'name':t}} for t in ('read','write','shell')]}
            for name,args in reference_calls(task):
                d,reason=replay.next(req);self.assertEqual(reason,'tool_calls');self.assertEqual(d['tool_calls'][0]['function']['name'],name)
            self.assertEqual(replay.next(req)[1],'stop')
            with self.assertRaises(ValueError):replay.next(req)
        with self.assertRaises(ValueError):Replay('A').next({'messages':[],'tools':[]})
        with self.assertRaises(ValueError):Replay('A').next(dict(req,lc_mock_upper_bound=55297))
    def test_mock_http(self):
        import urllib.request,urllib.error,re
        proc=subprocess.Popen([sys.executable,'-B',str(Path(__file__).with_name('mock_replay.py')),'B','--port','0'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            line=proc.stdout.readline();port=int(re.search(r", (\d+)\)",line).group(1));url=f'http://127.0.0.1:{port}'
            with urllib.request.urlopen(url+'/health',timeout=3) as r:self.assertTrue(json.load(r)['ok'])
            req={'model':'lc-mock','messages':[{'role':'user','content':'synthetic'}],'tools':[{'function':{'name':'read'}}],'stream':True}
            data=json.dumps(req).encode();request=urllib.request.Request(url+'/v1/chat/completions',data=data,headers={'Content-Type':'application/json'})
            with urllib.request.urlopen(request,timeout=3) as r:
                self.assertIn(b'data: [DONE]',r.read())
            bad=urllib.request.Request(url+'/v1/chat/completions',data=json.dumps(dict(req,tools=[])).encode())
            with self.assertRaises(urllib.error.HTTPError) as err:urllib.request.urlopen(bad,timeout=3)
            self.assertEqual(err.exception.code,403)
        finally:
            proc.terminate();proc.communicate(timeout=5)
    def test_hidden_oracle_negative(self):
        # known bug has wrong output at threshold and accepts bools
        ns={};exec(compile(A_CODE,'trusted-broken-fixture','exec'),ns);self.assertNotEqual({'value':ns['charge_cents'](100,9)},expected((100,9,False)))
        self.assertNotEqual({'value':ns['charge_cents'](True,1)},expected((True,1,False)))
if __name__=='__main__':unittest.main(verbosity=2)
