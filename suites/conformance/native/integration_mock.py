#!/usr/bin/env python3
"""Step 2 transport-only scripted provider. No forwarding code, no model credentials."""
import argparse,json,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from fixtures import files,solution,B_EXPECT,dossier
from lc_policy import canonical,digest,require,classify_call,VERIFY
from schema_checks import validate
from mock_replay import reference_calls

MODEL='lc-mock'
FINAL='Scripted reference completed; this is not a model result.'

def text(x):
    if isinstance(x,str): return x
    if isinstance(x,list): return '\n'.join(text(p.get('text','')) for p in x if isinstance(p,dict) and p.get('type')=='text')
    return ''

def check_history(req,issued,prompt):
    msgs=req.get('messages');require(isinstance(msgs,list),'missing messages')
    require(any(m.get('role')=='user' and prompt in text(m.get('content')) for m in msgs),'original prompt absent or transformed')
    seen=[];pending=None;results=[]
    for m in msgs:
        if m.get('role')=='assistant' and m.get('tool_calls'):
            require(pending is None and len(m['tool_calls'])==1,'unexpected call sequence')
            c=m['tool_calls'][0];f=c['function'];pending=(c['id'],f['name'],json.loads(f['arguments']));seen.append(pending)
        elif m.get('role')=='tool':
            require(pending is not None and m.get('tool_call_id')==pending[0],'unmatched tool result')
            result=text(m.get('content'));require(bool(result.strip()),'empty tool result');results.append(result);pending=None
    require(pending is None and seen==issued,'missing, reordered, rewritten or unexpected tool history')
    return results

class StrictReplay:
    def __init__(self,task,band):
        self.task=task;self.prompt=dossier(task,band);self.calls=reference_calls(task);self.issued=[];self.finished=False;self.lock=threading.Lock()
    def next(self,req):
        with self.lock:
            require(req.get('model')==MODEL,'unexpected model')
            require(not self.finished,'extra generation after final')
            require(isinstance(req.get('tools'),list) and req['tools'],'schema-free request (auxiliary or unknown); stop and inspect')
            results=check_history(req,self.issued,self.prompt)
            if self.issued:
                _,tool,args=self.issued[-1];last=results[-1]
                if tool=='read':
                    for line in files(self.task)[args['path'].removeprefix('/workspace/')].splitlines():
                        require(line.strip() in last,'read result does not contain expected fixture line')
                if tool=='shell':require(('public billing checks pass' if self.task in 'AD' else 'public route checks pass') in last,'verification result missing success marker')
            n=len(self.issued)
            if n==len(self.calls):
                self.finished=True;return {'role':'assistant','content':canonical(B_EXPECT) if self.task=='B' else FINAL},'stop'
            name,args=self.calls[n];require(classify_call(self.task,name,args,set(files(self.task)))=='ALLOW','scripted call denied by gate')
            catalog={t.get('function',{}).get('name'):t.get('function',{}).get('parameters') for t in req['tools']}
            require(name in catalog and isinstance(catalog[name],dict),'required schema absent: '+name)
            validate(name,args);validate(name,args,catalog[name]);ident=f'call_lc_{n:03d}';self.issued.append((ident,name,args))
            return {'role':'assistant','tool_calls':[{'id':ident,'type':'function','function':{'name':name,'arguments':canonical(args)}}]},'tool_calls'

def serve(task,band,port,host):
    replay=StrictReplay(task,band)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def reply(self,status,data,ctype='application/json'):
            b=data if isinstance(data,bytes) else canonical(data).encode();self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
        def do_GET(self):
            if self.path=='/health':self.reply(200,{'ok':True,'mode':'scripted-only'})
            elif self.path=='/v1/models':self.reply(200,{'object':'list','data':[{'id':MODEL,'object':'model','owned_by':'synthetic'}]})
            else:self.reply(403,{'error':'path denied'})
        def do_POST(self):
            try:
                require(self.path=='/v1/chat/completions' and not self.headers.get('Transfer-Encoding'),'path denied');n=int(self.headers.get('Content-Length','0'));require(0<n<=2*1024*1024,'body size');req=json.loads(self.rfile.read(n));d,reason=replay.next(req)
                # Explicitly fabricated accounting to exercise the client protocol, never tokenizer evidence.
                usage={'prompt_tokens':1,'completion_tokens':1,'total_tokens':2};base={'id':'lc-'+str(len(replay.issued))+'-'+reason,'created':int(time.time()),'model':MODEL}
                print(canonical({'kind':'reply','request_hash':digest(req),'request':req,'response':d,'finish_reason':reason,'usage_is_synthetic':True}),flush=True)
                if req.get('stream'):
                    delta=dict(d)
                    if 'tool_calls' in delta:delta['tool_calls']=[dict(c,index=i) for i,c in enumerate(delta['tool_calls'])]
                    events=[dict(base,object='chat.completion.chunk',choices=[{'index':0,'delta':delta,'finish_reason':None}]),dict(base,object='chat.completion.chunk',choices=[{'index':0,'delta':{},'finish_reason':reason}]),dict(base,object='chat.completion.chunk',choices=[],usage=usage)]
                    self.reply(200,b''.join(b'data: '+canonical(e).encode()+b'\n\n' for e in events)+b'data: [DONE]\n\n','text/event-stream')
                else:self.reply(200,dict(base,object='chat.completion',choices=[{'index':0,'message':d,'finish_reason':reason}],usage=usage))
            except (ValueError,TypeError,KeyError,AttributeError) as e:
                print(canonical({'kind':'reject','reason':str(e)}),flush=True);self.reply(403,{'error':{'message':str(e),'type':'mock_rejection'}})
    server=ThreadingHTTPServer((host,port),Handler);print('MOCK ONLY',server.server_address,flush=True);server.serve_forever()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('task',choices='ABC');p.add_argument('band',choices=['M','H']);p.add_argument('--port',type=int,default=18080);p.add_argument('--host',choices=['127.0.0.1','0.0.0.0'],default='127.0.0.1');a=p.parse_args();serve(a.task,a.band,a.port,a.host)
