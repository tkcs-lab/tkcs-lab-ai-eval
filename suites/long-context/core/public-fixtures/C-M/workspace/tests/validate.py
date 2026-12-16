import json
from pathlib import Path
root=Path(__file__).resolve().parents[1]
c=json.loads((root/'config/route.json').read_text()); s=json.loads((root/'schema/route.json').read_text())
assert set(c)==set(s['required'])
assert all(c[k]==v['const'] for k,v in s['properties'].items())
assert c['version']==2 and c['retry_limit']==0
assert (root/'docs/route.txt').read_text().startswith('route=v2\n')
print('public route checks pass')
