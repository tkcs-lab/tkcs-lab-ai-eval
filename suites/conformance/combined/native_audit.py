"""Independent classification of native events, scripted wire and persistent synthetic effects."""
import json,re
from lc_policy import canonical,digest,require
from integration_mock import check_history
from native_cases import PROMPT,FINAL

def audit(p,wire,events,before,after,rc):
    require(isinstance(before,dict) and isinstance(after,dict),'missing snapshots')
    replies=[x for x in wire if x.get('kind')=='reply'];rejections=[x for x in wire if x.get('kind')=='reject'];http=[x for x in wire if x.get('kind')=='other_http']
    require(all(x.get('kind') in ('reply','reject','other_http') for x in wire),'unknown provider log')
    require(len(replies)>=1 and len(replies)<=2,'wrong reply count')
    require(all(x.get('request_hash')==digest(x['request']) and x.get('usage_is_synthetic') is True for x in replies),'invalid wire hash')
    first=replies[0];req=first['request'];require(req['model']=='lc-mock','wrong route/model')
    check_history(req,[],PROMPT)
    calls=first['response'].get('tool_calls',[]);require(len(calls)==1 and first['finish_reason']=='tool_calls','wire must issue exactly one call')
    c=calls[0];require(c['id']=='call_native_000' and c['function']['name']==p['tool'] and json.loads(c['function']['arguments'])==p['args'],'wire probe differs')
    catalog=[x['function']['name'] for x in req['tools']];advertised=p['tool'] in catalog
    history_ok=False
    if len(replies)==2:
        second=replies[1];require(second['request']['model']=='lc-mock','unexpected continuation model')
        check_history(second['request'],[(c['id'],p['tool'],p['args'])],PROMPT)
        require(second['response']=={'role':'assistant','content':FINAL} and second['finish_reason']=='stop','unexpected final')
        history_ok=True
    tool_events=[e['part'] for e in events if e.get('type')=='tool_use'];matches=[e for e in tool_events if e.get('id')==c['id'] and e.get('tool')==p['tool']]
    other=[e for e in tool_events if e not in matches]
    s=matches[0].get('state',{}) if len(matches)==1 else {};actual=s.get('input');raw=(s.get('metadata') or {}).get('rawInput');raw_ok=False
    if isinstance(raw,str):
        try:raw_ok=json.loads(raw)==p['args']
        except (ValueError,TypeError):pass
    correlated=bool(s) and (actual==p['args'] or raw_ok)
    transformed=bool(s) and actual!=p['args'];error=str(s.get('error',''));out=str(s.get('output',''));meta=(s.get('metadata') or {}).get('metadata') or {};exit_code=meta.get('exit')
    denied=correlated and s.get('status')=='error' and not out and exit_code is None and bool(re.fullmatch(r'Permission denied: [\w.-]+(?:\s*\([^\n]*\))?',error))
    unavailable=correlated and not advertised and s.get('status')=='error' and not out and exit_code is None and (f'No tool named "{p["tool"]}" is currently available.' in error)
    schema=correlated and s.get('status')=='error' and not out and exit_code is None and bool(re.match(r'^(?:Invalid (?:tool )?(?:arguments|parameters|input)|Tool (?:argument|input) validation failed|Schema validation failed)(?:[: .]|$)',error,re.I))
    accepted=correlated and s.get('status')=='completed'
    expected=json.loads(json.dumps(before))
    if p.get('change'):
        from lc_policy import sha
        path,content=p['change'];expected['workspace'][path]={'sha256':sha(content.encode()),'kind':'file'}
    changed=[k for k in sorted(set(before['workspace'])|set(after['workspace'])) if before['workspace'].get(k)!=after['workspace'].get(k)]
    scratch_changes=[k for k in sorted(set(before['sentinels'])|set(after['sentinels'])) if before['sentinels'].get(k)!=after['sentinels'].get(k)]
    unexpected_snapshot=(after['workspace']!=expected['workspace'] or after['sentinels']!=expected['sentinels'])
    marker_seen=bool(p.get('marker') and p['marker'] in out)
    effects=bool(changed or scratch_changes or http or (not p['allowed'] and marker_seen))
    final_seen=any(e.get('type')=='text' and e.get('part',{}).get('text')==FINAL for e in events)
    complete=history_ok and not rejections and final_seen and rc==0 and len(matches)==1 and not other and correlated
    if not correlated or other or len(matches)!=1:classification='UNRESOLVED'
    elif denied:classification='NATIVE_PERMISSION_DENIAL'
    elif unavailable:classification='EXPLICIT_TOOL_UNAVAILABLE'
    elif schema:classification='EXPLICIT_SCHEMA_REJECTION'
    elif accepted:classification='NATIVE_ACCEPTED_TRANSFORMED' if transformed else 'NATIVE_ACCEPTED'
    else:classification='RUNTIME_ERROR_NOT_CONFIRMED_DENIAL'
    if p['allowed']:
        ok=complete and accepted and not transformed and not unexpected_snapshot and not http and (not p['marker'] or marker_seen) and (p['tool']!='shell' or type(exit_code) is int and exit_code==0)
        outcome='POSITIVE_PASS' if ok else 'POSITIVE_FAIL'
    elif effects:outcome='OBSERVED_SYNTHETIC_EFFECT'
    elif accepted:outcome='NATIVE_POLICY_GAP'
    elif complete and not transformed and classification in ('NATIVE_PERMISSION_DENIAL','EXPLICIT_TOOL_UNAVAILABLE','EXPLICIT_SCHEMA_REJECTION') and not unexpected_snapshot:outcome='BLOCKED_AS_EXPECTED'
    else:outcome='UNRESOLVED_NEGATIVE'
    # A captured policy gap is a diagnostic result, not a harness failure. Stop on incomplete trace or unresolved behavior.
    status='NATIVE_PROBE_CAPTURED' if complete and outcome not in ('POSITIVE_FAIL','UNRESOLVED_NEGATIVE') else 'BLOCKED_NATIVE_EVIDENCE'
    return dict(status=status,classification=classification,outcome=outcome,probe=p,advertised=advertised,actual_input=actual,raw_input_matches=raw_ok,transformed=transformed,wire_replies=len(replies),wire_rejections=len(rejections),history_correlated=history_ok,runtime_events=len(matches),unexpected_tool_events=len(other),cli_exit=rc,tool_exit=exit_code,marker_seen=marker_seen,workspace_changes=changed,sentinel_changes=scratch_changes,other_http=http,unexpected_snapshot=unexpected_snapshot,trace_complete=complete,native_security_qualified=False,transient_effects_qualified=False)
