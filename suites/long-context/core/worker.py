"""Run ONLY in separate resource-bounded network-none sandbox. stdin inputs, stdout observed outcomes; no expected answers."""
import json,sys,importlib.util

def main():
    spec=importlib.util.spec_from_file_location('candidate','/workspace/src/billing.py'); mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    out=[]
    for u,r,l in json.load(sys.stdin):
        try: out.append({'value':mod.charge_cents(u,r,legacy=l)})
        except Exception as e: out.append({'error':type(e).__name__})
    print(json.dumps(out,allow_nan=False))
if __name__=='__main__':main()
