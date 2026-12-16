import copy,json,unittest,subprocess,sys,urllib.request,urllib.error,re
from integration_mock import StrictReplay,FINAL,MODEL
from integration_audit import audit
from integration_dell import check_net,normalized,config
from fixtures import files,solution,dossier,B_EXPECT
from mock_replay import reference_calls
from schema_checks import SCHEMAS
from lc_policy import canonical,digest

def trace(task,band):
    p=StrictReplay(task,band);req={'model':MODEL,'messages':[{'role':'user','content':dossier(task,band)}],'tools':[{'function':{'name':k,'parameters':s}} for k,s in SCHEMAS.items()]};rows=[];events=[]
    for i in range(len(p.calls)+1):
        d,r=p.next(req);rows.append({'kind':'reply','request_hash':digest(req),'request':copy.deepcopy(req),'response':d,'finish_reason':r,'usage_is_synthetic':True})
        if r=='stop':events.append({'type':'text','part':{'text':d['content']}});break
        c=d['tool_calls'][0];name=c['function']['name'];args=json.loads(c['function']['arguments']);result=files(task)[args['path'].removeprefix('/workspace/')] if name=='read' else ('public billing checks pass' if task=='A' else 'public route checks pass') if name=='shell' else 'Edited file'
        events.append({'type':'tool_use','part':{'id':c['id'],'tool':name,'state':{'status':'completed','input':args,'output':result,'metadata':{'metadata':{'exit':0}}}}})
        req['messages']+=[d,{'role':'tool','tool_call_id':c['id'],'content':result}]
    return rows,events,{'files':files(task),'other':{}},{'files':solution(task),'other':{}}

class Integration(unittest.TestCase):
    def test_six_reference_histories(self):
        for task in 'ABC':
            for band in 'MH':
                self.assertEqual(audit(task,band,*trace(task,band),0)['status'],'MOCK_REFERENCE_PASS')
    def test_history_missing_or_reordered(self):
        rows,*_=trace('A','M');r=StrictReplay('A','M');r.next(rows[0]['request']);q=copy.deepcopy(rows[1]['request']);q['messages'].pop()
        with self.assertRaises(ValueError):r.next(q)
        q=copy.deepcopy(rows[1]['request']);q['messages'][-1]['tool_call_id']='wrong'
        with self.assertRaises(ValueError):r.next(q)
        q=copy.deepcopy(rows[1]['request']);q['messages'][-1]['content']='wrong read content'
        with self.assertRaises(ValueError):r.next(q)
    def test_auxiliary_wrong_model_and_prompt(self):
        rows,*_=trace('B','H');req=rows[0]['request']
        for q in (dict(req,tools=[]),dict(req,model='external'),dict(req,messages=[{'role':'user','content':'not the fixture'}])):
            with self.assertRaises(ValueError):StrictReplay('B','H').next(q)
    def test_audit_denial_missing_event_and_mutation(self):
        rows,e,b,a=trace('C','M')
        for args in [(rows+[{'kind':'reject'}],e,b,a,0),(rows,e[:-1],b,a,0),(rows,e,b,dict(a,files=dict(a['files'],unexpected='bad')),0),(rows,e,b,a,1)]:
            with self.assertRaises(ValueError):audit('C','M',*args)
        e=copy.deepcopy(e);next(x for x in e if x.get('part',{}).get('tool')=='shell')['part']['state']['metadata']['metadata']['exit']=1
        with self.assertRaises(ValueError):audit('C','M',rows,e,b,a,0)
    def test_network_and_normalized(self):
        n={'Internal':True,'Driver':'bridge','EnableIPv6':False,'Options':{'com.docker.network.bridge.gateway_mode_ipv4':'isolated'}};check_net(n,'x')
        with self.assertRaises(ValueError):check_net(dict(n,Internal=False),'x')
        c=config('A');doc=[{'type':'document','path':'/home/coder/.config/opencode/opencode.json','info':c}];normalized(doc);c['providers']['bifrost']['settings']['baseURL']='http://other'
        with self.assertRaises(ValueError):normalized(doc)
    def test_http_strict_sse(self):
        from pathlib import Path
        p=subprocess.Popen([sys.executable,'-B',str(Path(__file__).with_name('integration_mock.py')),'B','M','--port','0'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            line=p.stdout.readline();port=int(re.search(r', (\d+)\)',line).group(1));url=f'http://127.0.0.1:{port}/v1/chat/completions';rows,*_=trace('B','M');q=dict(rows[0]['request'],stream=True)
            with urllib.request.urlopen(urllib.request.Request(url,data=canonical(q).encode(),headers={'Content-Type':'application/json'}),timeout=5) as r:
                body=r.read();self.assertIn(b'data: [DONE]',body);self.assertIn(b'prompt_tokens',body);self.assertIn(b'call_lc_000',body)
        finally:p.terminate();p.communicate(timeout=5)
