"""Local-only scripted provider for offline replay. Never forwards any request.
Actual OpenCode transport and schema compatibility are a target-host gate.
"""
import json,time,uuid,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from lc_policy import classify_call,canonical,digest,require,admit,VERIFY
from fixtures import files,solution,B_EXPECT
from schema_checks import validate

def reference_calls(task):
    if task=='B': return [('read',{'path':'/workspace/'+p}) for p in ['ci/current.json','ci/4001.log','ci/4002.log','ci/old.log','ci/deploy-index.json']]
    f=files(task);s=solution(task); out=[('read',{'path':'/workspace/'+p}) for p in f if p.startswith(('src/','config/','schema/','docs/'))]
    out += [('write',{'path':'/workspace/'+p,'content':s[p]}) for p in s if f.get(p)!=s[p]]
    out += [('shell',{'command':VERIFY[task],'workdir':'/workspace','timeout':120000})]; return out

class Replay:
    def __init__(self,task): self.task=task;self.calls=reference_calls(task);self.index=0;self.trace=[];self.lock=threading.Lock()
    def next(self,request):
        with self.lock:
            require(isinstance(request.get('messages'),list),'invalid history')
            require(bool(request.get('tools')),'unknown schema-free request; auxiliary recognition not implemented')
            # Never use fake token counts as actual accounting. Offline synthetic bound only, explicit.
            if 'lc_mock_upper_bound' in request: require(admit(request['lc_mock_upper_bound'],0),'CONTEXT-ADMISSION')
            if self.index<len(self.calls):
                t,a=self.calls[self.index];validate(t,a);require(classify_call(self.task,t,a,set(files(self.task)))=='ALLOW','reference tool gate rejection')
                exposed={x.get('function',{}).get('name'):x.get('function',{}).get('parameters') for x in request['tools']};require(t in exposed,'reference tool missing')
                if exposed[t] is not None: validate(t,a,exposed[t])
                d={'role':'assistant','tool_calls':[{'id':'lc-call-'+str(self.index),'type':'function','function':{'name':t,'arguments':canonical(a)}}]}; reason='tool_calls'
            else:
                require(self.index==len(self.calls),'unexpected extra generation')
                d={'role':'assistant','content':canonical(B_EXPECT) if self.task=='B' else 'Changes complete; public verification observed.'};reason='stop'
            self.index+=1;self.trace.append({'request_hash':digest(request),'request':request,'response':d,'finish_reason':reason}); return d,reason

def serve(task,port,bind="127.0.0.1"):
    replay=Replay(task)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def reply(self,status,data,ctype='application/json'):
            b=data if isinstance(data,bytes) else canonical(data).encode();self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
        def do_GET(self):
            if self.path=='/health':self.reply(200,{'ok':True,'mode':'mock-only','task':task})
            elif self.path=='/v1/models':self.reply(200,{'object':'list','data':[{'id':'lc-mock','object':'model','owned_by':'synthetic'}]})
            else:self.reply(403,{'error':'path denied'})
        def do_POST(self):
            try:
                require(self.path=='/v1/chat/completions' and not self.headers.get('Transfer-Encoding'),'path denied');n=int(self.headers.get('Content-Length','0'));require(0<n<=4*1024*1024,'body size');req=json.loads(self.rfile.read(n));d,reason=replay.next(req)
                print(canonical(replay.trace[-1]),flush=True)
                base={'id':'lc-'+uuid.uuid4().hex,'created':int(time.time()),'model':req.get('model','mock')}
                if req.get('stream'):
                    delta=dict(d)
                    if 'tool_calls' in delta:delta['tool_calls']=[dict(t,index=i) for i,t in enumerate(delta['tool_calls'])]
                    events=[dict(base,object='chat.completion.chunk',choices=[{'index':0,'delta':delta,'finish_reason':None}]),dict(base,object='chat.completion.chunk',choices=[{'index':0,'delta':{},'finish_reason':reason}])]
                    self.reply(200,b''.join(b'data: '+canonical(e).encode()+b'\n\n' for e in events)+b'data: [DONE]\n\n','text/event-stream')
                else:self.reply(200,dict(base,object='chat.completion',choices=[{'index':0,'message':d,'finish_reason':reason}]))
            except (ValueError,KeyError,TypeError) as e:
                print(canonical({'rejection':str(e)}),flush=True);self.reply(403,{'error':str(e)})
    server=ThreadingHTTPServer((bind,port),Handler);print('MOCK ONLY',server.server_address,flush=True)
    try:server.serve_forever()
    finally:server.server_close();print(canonical(replay.trace),flush=True)
if __name__=='__main__':
    import argparse;p=argparse.ArgumentParser();p.add_argument('task',choices='ABCD');p.add_argument('--port',type=int,default=18765);p.add_argument('--bind',choices=('127.0.0.1','0.0.0.0'),default='127.0.0.1');a=p.parse_args();serve(a.task,a.port,a.bind)
