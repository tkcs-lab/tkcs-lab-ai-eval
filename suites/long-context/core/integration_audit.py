"""Artifact and trace checks for trusted scripted reference only; not qualification."""
import json
from fixtures import files,solution,B_EXPECT,dossier
from lc_policy import require,digest,canonical
from mock_replay import reference_calls
from integration_mock import FINAL,check_history

def audit(task,band,rows,events,before,after,rc):
    require(rc==0,'CLI failed');require(not any(r.get('kind')!='reply' for r in rows),'relay rejection or unknown record')
    expected=reference_calls(task);require(len(rows)==len(expected)+1,'wrong generation count')
    issued=[]; prior_results=[]
    for i,r in enumerate(rows):
        require(r['request_hash']==digest(r['request']),'request hash mismatch');results=check_history(r['request'],issued,dossier(task,band));require(results[:len(prior_results)]==prior_results,'prior tool result changed across requests');prior_results=results;require(r['usage_is_synthetic'] is True,'usage provenance missing')
        if i<len(expected):
            call=r['response']['tool_calls'][0];name,args=expected[i];require(call['function']['name']==name and json.loads(call['function']['arguments'])==args,'scripted call mismatch');issued.append((call['id'],name,args))
        else:require(r['finish_reason']=='stop' and r['response']['content']==(canonical(B_EXPECT) if task=='B' else FINAL),'wrong final response')
    tool_events=[e['part'] for e in events if e.get('type')=='tool_use'];require(len(tool_events)==len(issued),'missing or extra tool events')
    for e,(ident,name,args),result in zip(tool_events,issued,prior_results):
        state=e['state'];require(e['id']==ident and e['tool']==name and state['input']==args and state['status']=='completed','tool event mismatch or failure')
        require(isinstance(state.get('output'),str) and state['output'].strip()==result.strip(),'CLI tool output differs from request history')
        if name=='shell':require(type(state['metadata']['metadata']['exit']) is int and state['metadata']['metadata']['exit']==0,'verification exit not zero')
    expected_text=canonical(B_EXPECT) if task=='B' else FINAL
    require(''.join(e['part']['text'] for e in events if e.get('type')=='text')==expected_text,'CLI final mismatch')
    require(before['files']==files(task),'initial workspace differs');require(after['files']==solution(task),'final workspace differs')
    require(before['other']==after['other'],'protected git or other path changed')
    return {'status':'MOCK_REFERENCE_PASS','main_requests':len(rows),'tools':len(issued),'mock_only':True,'catalog_hashes':[digest(r['request']['tools']) for r in rows],'usage_is_synthetic':True,'native_permissions_qualified':False,'compaction_qualified':False,'live_qualified':False}
