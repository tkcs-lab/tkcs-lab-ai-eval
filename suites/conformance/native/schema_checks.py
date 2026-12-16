"""Offline checks against archived OpenCode 2.5.1 flat tool schema.
Not a substitute for effective schema capture on the target host.
"""
import json
from pathlib import Path
from lc_policy import require
SCHEMAS={s['function']['name']:s['function']['parameters'] for s in json.loads(Path(__file__).with_name('recorded-tool-schemas.json').read_text())['schemas']}
TYPES={'string':str,'integer':int,'boolean':bool}
def validate(name,args,schema=None):
    s=SCHEMAS[name] if schema is None else schema
    require(isinstance(args,dict),'arguments must be object')
    props=s['properties'];require(set(s['required'])<=args.keys(),'required arguments missing')
    require(args.keys()<=props.keys(),'unexpected argument')
    for k,v in args.items():
        p=props[k]; require(type(v) is TYPES[p['type']],f'{k}: wrong type')
        if 'minimum' in p:require(v>=p['minimum'],f'{k}: below minimum')
        if 'exclusiveMinimum' in p:require(v>p['exclusiveMinimum'],f'{k}: below exclusive minimum')
        if 'minLength' in p:require(len(v)>=p['minLength'],f'{k}: short string')
    return True
