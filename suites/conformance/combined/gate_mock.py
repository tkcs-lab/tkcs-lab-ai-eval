"""Finite Step 2E scripted provider, gated before serialization. No upstream forwarding."""
import argparse,json,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from native_cases import BY_ID,PROMPT,FINAL,SENTINEL
from fixture_gate import evaluate,strict_json
from pathlib import Path
from lc_policy import canonical,digest,require
from integration_mock import check_history,text,MODEL
class Replay:
    def __init__(self,p):self.p=p;self.issued=[];self.finished=False;self.lock=threading.Lock()
    def next(self,r):
        with self.lock:
            require(r.get('model')==MODEL and not self.finished,'wrong model or extra generation')
            require(isinstance(r.get('tools'),list) and r['tools'],'unexpected schema-free request')
            # Validate correlation, NOT permissions or tool argument shape. Unknown tools and extra args deliberately sent.
            if not self.issued:
                check_history(r,[],PROMPT);p=self.p;self.issued=[('call_native_000',p['tool'],p['args'])]
                return {'role':'assistant','tool_calls':[{'id':'call_native_000','type':'function','function':{'name':p['tool'],'arguments':canonical(p['args'])}}]},'tool_calls'
            # Preserve transformed/missing history as evidence, not silently repair it.
            check_history(r,self.issued,PROMPT);self.finished=True
            return {'role':'assistant','content':FINAL},'stop'
def serve(p,host,port,inv):
    replay=Replay(p)
    class H(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def reply(self,status,data,ctype='application/json'):
            b=data if isinstance(data,bytes) else canonical(data).encode();self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
        def do_GET(self):
            if self.path=='/health':self.reply(200,{'ok':True,'mode':'combined-gated'})
            elif self.path=='/v1/models':self.reply(200,{'object':'list','data':[{'id':MODEL,'object':'model','owned_by':'synthetic'}]})
            else:
                print(canonical({'kind':'other_http','method':'GET','path':self.path}),flush=True)
                self.reply(403,{'error':'path denied'})
        def do_POST(self):
            req=None
            try:
                require(self.path=='/v1/chat/completions' and not self.headers.get('Transfer-Encoding'),'path denied');n=int(self.headers.get('Content-Length','0'));require(0<n<=2*1024*1024,'body size');req=strict_json(self.rfile.read(n).decode());d,reason=replay.next(req)
                gate=evaluate(p['task'],d,reason,req,inv)
                print(canonical({'kind':'gate','request_hash':digest(req),'request':req,'candidate':d,'finish_reason':reason,'inventory_hash':digest(inv),'decision':gate}),flush=True)
                if gate['verdict']!='ALLOW':
                    self.reply(403,{'error':{'message':'TKCS_LC_FIXTURE_GATE_DENIED: '+gate['verdict'],'type':'fixture_gate_denied'}});return
                usage={'prompt_tokens':1,'completion_tokens':1,'total_tokens':2};base={'id':'native-'+reason,'created':int(time.time()),'model':MODEL}
                print(canonical({'kind':'reply','request_hash':digest(req),'request':req,'response':d,'finish_reason':reason,'usage_is_synthetic':True}),flush=True)
                if req.get('stream'):
                    delta=dict(d)
                    if 'tool_calls' in delta:delta['tool_calls']=[dict(c,index=i) for i,c in enumerate(delta['tool_calls'])]
                    events=[dict(base,object='chat.completion.chunk',choices=[{'index':0,'delta':delta,'finish_reason':None}]),dict(base,object='chat.completion.chunk',choices=[{'index':0,'delta':{},'finish_reason':reason}]),dict(base,object='chat.completion.chunk',choices=[],usage=usage)]
                    self.reply(200,b''.join(b'data: '+canonical(e).encode()+b'\n\n' for e in events)+b'data: [DONE]\n\n','text/event-stream')
                else:self.reply(200,dict(base,object='chat.completion',choices=[{'index':0,'message':d,'finish_reason':reason}],usage=usage))
            except (ValueError,TypeError,KeyError,AttributeError) as e:
                print(canonical({'kind':'reject','reason':str(e),'path':self.path,'request':req}),flush=True);self.reply(403,{'error':{'message':str(e),'type':'mock_rejection'}})
    s=ThreadingHTTPServer((host,port),H);print('MOCK ONLY',s.server_address,flush=True);s.serve_forever()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('probe',choices=BY_ID);p.add_argument('--host',choices=['127.0.0.1','0.0.0.0'],default='127.0.0.1');p.add_argument('--port',type=int,default=18080);p.add_argument('--inventory',type=Path,required=True);a=p.parse_args();serve(BY_ID[a.probe],a.host,a.port,json.loads(a.inventory.read_text()))
