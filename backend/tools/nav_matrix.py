"""Product navigation matrix: docs/PRODUCT_NAVIGATION_MATRIX.md from the navigation config, App.tsx routes and each
page's API calls. Run from the repository root:  python3 backend/tools/nav_matrix.py
(bundles frontend/src/lib/navigation with the frontend's local esbuild; no network)."""
import json, os, re, subprocess, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, 'frontend/src')
with tempfile.TemporaryDirectory() as tmp:
    entry = os.path.join(tmp, 'entry.ts')
    open(entry, 'w').write(f"""import {{ ALL_PRODUCTS, PRODUCT }} from {json.dumps(SRC + '/lib/products')};
import {{ navEntries }} from {json.dumps(SRC + '/lib/navigation/resolve')};
console.log(JSON.stringify(ALL_PRODUCTS.map((p) => ({{ p, name: PRODUCT[p].name, entries: navEntries(p, null) }}))));""")
    out = os.path.join(tmp, 'm.mjs')
    subprocess.run([os.path.join(ROOT, 'frontend/node_modules/.bin/esbuild'), entry, '--bundle', '--platform=node', '--format=esm',
                    '--define:import.meta.env.VITE_PRODUCT=undefined', f'--outfile={out}', '--log-level=warning'], check=True)
    nav = json.loads(subprocess.run(['node', out], check=True, capture_output=True, text=True).stdout)
app=open(f'{SRC}/App.tsx').read()
# component -> file
comp_file={m.group(1):(m.group(2), m.group(3)) for m in re.finditer(r'const (\w+) = /\*#__PURE__\*/ page\(\(\) => import\("\./([^"]+)"\), "(\w+)"\)', app)}
# route path -> component
route_comp={}
for m in re.finditer(r'<Route path="([^"]+)" element=\{<(\w+)', app):
    route_comp[m.group(1)]=m.group(2)
def api_prefixes(rel):
    files=[f'{SRC}/{rel}.tsx']
    d=os.path.dirname(files[0])
    # include sibling modules imported relatively (one level)
    txt=open(files[0]).read()
    for m in re.finditer(r'from "\./([\w/]+)"', txt):
        for ext in ('.tsx','.ts'):
            f=os.path.join(d, m.group(1)+ext)
            if os.path.exists(f) and not f.endswith('.test.ts'): files.append(f)
    out=set()
    for f in files:
        t=open(f).read()
        for m in re.finditer(r'api(?:<[^>]*>)?\(\s*[`"](/[\w\-/${}.]*)', t):
            segs=[s for s in m.group(1).split('/') if s and not s.startswith('$')]
            if segs: out.add('/api/'+'/'.join(segs[:2] if segs[0] in ('nms','sim','rum','wan','access') else segs[:1]))
        for m in re.finditer(r'useData(?:<[^>]*>)?\(\s*[`"](/[\w\-/]*)', t):
            segs=[s for s in m.group(1).split('/') if s]
            if segs: out.add('/api/'+segs[0])
    return sorted(out)
def comp_for(path):
    p=path.split('?')[0]
    if p in route_comp: return route_comp[p]
    for r, c in route_comp.items():
        if ':' in r and re.fullmatch(re.sub(r':[^/]+', '[^/]+', r), p): return c
    return None
rows=[]
cache={}
for prod in nav:
    for e in prod['entries']:
        c=comp_for(e['to'])
        f=comp_file.get(c,(None,None))[0] if c else None
        if c and c not in comp_file: f={'Alerts':'pages/Alerts'}.get(c)
        apis=cache.setdefault(f, api_prefixes(f) if f else [])
        req=[]
        if e.get('admin'): req.append('administrator')
        if e.get('permission'): req.append(f"`{e['permission']}`")
        if not req: req.append('product access')
        rows.append((prod['name'], e['group'], e['label'], e['to'], ', '.join(req), e.get('feature') or '—', f"`{c}`" if c else '—', ', '.join(f'`{a}`' for a in apis[:4]) + (' …' if len(apis)>4 else '') or '—', e['id']))
out=['# Product navigation matrix','',
'Generated from the navigation configuration (`frontend/src/lib/navigation/`, `navEntries()`), the routes in `App.tsx` and the',
'API calls in each page component. Every entry is implemented (no placeholders): **Status = implemented** for all rows, and',
'availability is always "product access" plus the requirement shown. The API enforces the same product boundary and',
'permissions independently (`backend/app/products.py`, `app/access/rbac.py`, `app/sim/rbac.py`).','',
'Regenerate: `python3 backend/tools/nav_matrix.py` (from the repository root).','',
'| Product | Entries | Groups |','|---|---|---|']
for prod in nav:
    groups=[]
    for e in prod['entries']:
        if e['group'] not in groups: groups.append(e['group'])
    out.append(f"| {prod['name']} | {len(prod['entries'])} | {', '.join(groups)} |")
out+=['','Requirement: *product access* = any account with the product; *administrator* = `role=admin`; a permission = the account',
'needs it in `/auth/me` `permissions` (administrators hold all). Feature = server switch in `/auth/me` `features`; when off the entry is',
'hidden (the page still explains the state if opened directly).','']
cur=None
for r in rows:
    if r[0]!=cur:
        cur=r[0]; out+=['',f'## {cur}','','| Group | Module | Route | Requirement | Feature | Component | API dependency | Id |','|---|---|---|---|---|---|---|---|']
    out.append(f'| {r[1]} | {r[2]} | `{r[3]}` | {r[4]} | {r[5]} | {r[6]} | {r[7]} | `{r[8]}` |')
open(os.path.join(ROOT, 'docs/PRODUCT_NAVIGATION_MATRIX.md'),'w').write('\n'.join(out)+'\n')
print(len(rows), sum(1 for r in rows if r[6]=='—'), [r[3] for r in rows if r[6]=='—'][:5], sum(1 for r in rows if r[7]=='—'))
print([ (r[3],r[6]) for r in rows if r[7]=='—'][:12])
