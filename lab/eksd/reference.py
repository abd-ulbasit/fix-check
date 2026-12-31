#!/usr/bin/env python3
"""reference.py: compiled packages without and with an upstream fix, in many contexts. Used by run.py.

Input is only public upstream source: the official Go source of the version that the program records, and commits of the
upstream release branches. The vendor's patches are never read here."""
import subprocess, os, re, json, shutil, hashlib, threading, functools
H = os.path.dirname(os.path.abspath(__file__)); L = os.path.normpath(H + '/../../.lab')
BASE = {'1.18.10': '2023-01-10', '1.19.12': '2023-08-01', '1.19.13': '2023-09-06', '1.20.14': '2024-02-06'}   # release dates
BRANCH = {'1.18': ['go1.19', 'go1.20', 'go1.21'], '1.19': ['go1.20', 'go1.21'], '1.20': ['go1.21']}
EXTRA = {'CVE-2024-24785': 'html/template: escape additional tokens in MarshalJSON errors', 'CVE-2024-24784': 'net/mail: properly handle special characters'}
ENV = {k: v for k, v in os.environ.items() if k in ('HOME', 'PATH', 'TMPDIR', 'USER')}
ENV.update(GOCACHE=L + '/gocache-ref', GOFLAGS='-p=2', GOTOOLCHAIN='local', GOPROXY='off', GOMAXPROCS='3', GOENV='off')
def sh(c, **k): return subprocess.run(c, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace', **k)
def branch(b):
    """commits of a release branch, oldest first: (sha, date, title, cves)"""
    r = []
    for l in open(f'{H}/upstream/{b}.tsv'):
        s, d, t, c = (l.rstrip('\n').split('\t') + [''])[:4]; cs = [x for x in c.split(',') if x]
        cs += [k for k, v in EXTRA.items() if v in t]; r.append((s, d, t, cs))
    return r[::-1]
PC = {}
def parts(sha):
    if sha not in PC:
        o = {}
        for x in re.split(r'(?m)^(?=diff --git )', open(f'{L}/patches/{sha}.patch', encoding='utf-8', errors='surrogateescape').read()):
            m = re.match(r'diff --git a/(\S+) b/(\S+)', x)
            if m and m[2].startswith('src/') and not m[2].startswith('src/cmd/') and re.search(r'\.(go|s)$', m[2]) and not m[2].endswith('_test.go') and '/testdata/' not in m[2]: o[m[2]] = x
        PC[sha] = o
    return PC[sha]
def fix_of(ver, cve):
    """commits that fix this CVE on the oldest upstream branch that has a fix newer than the program's version"""
    for b in BRANCH[ver.rsplit('.', 1)[0]]:
        cs = [c for c in branch(b) if cve in c[3] and c[1] >= BASE[ver] and os.path.exists(f'{L}/patches/{c[0]}.patch')]
        if cs: return b, cs
    return None, []
def database(cve):
    """what the Go vulnerability database says about a flaw: the systems for which it counts (empty: all), and the packages outside
    of Go that hold the same code"""
    idx = {a: v['id'] for v in json.load(open(f'{L}/osv/index.json')) for a in v.get('aliases', [])}
    if cve not in idx: return [], []
    d = json.load(open(f'{L}/osv/{idx[cve]}.json')); s, o = set(), set()
    for a in d['affected']:
        for i in a.get('ecosystem_specific', {}).get('imports', []):
            s |= set(i.get('goos') or ['all'])
            if a['package']['name'] not in ('stdlib', 'toolchain'): o.add(i['path'])
    if re.search(r'\bon Windows\b', d.get('summary', '')): s = {'windows'}
    return [] if 'all' in s else sorted(s), sorted(o)
@functools.lru_cache(None)
def importers(ver, pkgs):
    """packages of the standard library that import one of these directly: small functions may have been inlined there"""
    r = sh([f'{L}/tc/go{ver}/bin/go', 'list', '-f', '{{.ImportPath}} {{join .Imports " "}}', 'std'], env=dict(ENV, GOROOT=f'{L}/tc/go{ver}', GOOS='linux', GOARCH='amd64', CGO_ENABLED='0'), cwd='/').stdout
    q = [l.split() for l in r.splitlines()]; q = sorted(x[0] for x in q if set(pkgs) & set(x[1:]) and x[0] not in pkgs)
    return q if len(q) <= 30 else []
LK, LOCKS, DEPS = threading.Lock(), {}, {}
def tree(ver, shas):
    """official source of the touched files with these commits applied in order. Returns (overlay file, packages) or (None, reason)"""
    key = hashlib.sha256((ver + ','.join(shas)).encode()).hexdigest()[:16]; d = f'{L}/ov/{ver}-{key}'
    with LK: l = LOCKS.setdefault(d, threading.Lock())
    with l:
        if os.path.exists(d + '/result.json'): return tuple(json.load(open(d + '/result.json')))
        shutil.rmtree(d, ignore_errors=True); os.makedirs(d); gr = f'{L}/tc/go{ver}'; mp = {}; res = None
        for s in shas:
            ps = parts(s)
            for f in ps:
                t = f'{d}/{f}'; os.makedirs(os.path.dirname(t), exist_ok=True)
                if f not in mp and os.path.exists(f'{gr}/{f}'): shutil.copy(f'{gr}/{f}', t); os.chmod(t, 0o644)
                mp[f] = t
            open(d + '/p.diff', 'w', encoding='utf-8', errors='surrogateescape').write(''.join(ps.values()))
            r = sh(['patch', '-p1', '--batch', '-N', '--no-backup-if-mismatch', '-F2', '-i', 'p.diff'], cwd=d)
            if r.returncode or 'previously applied' in r.stdout:
                bad = re.findall(r"saving rejects to '?([^'\n]+)", r.stdout); res = (None, f'{s[:10]} ' + ('is already in go' + ver if 'previously applied' in r.stdout else 'does not apply: ' + ','.join(os.path.basename(x) for x in bad))); break
        if not res:
            json.dump({'Replace': {f'{gr}/{f}': (t if os.path.exists(t) else '') for f, t in mp.items()}}, open(d + '/overlay.json', 'w')); res = (d + '/overlay.json', '')
        json.dump(res, open(d + '/result.json', 'w')); return res
def build(ver, overlay, pkgs, st, cwd='/'):
    e = dict(ENV, GOROOT=f'{L}/tc/go{ver}', GOOS='linux', GOARCH='amd64', CGO_ENABLED=st.get('CGO_ENABLED', '0'), GOAMD64=st.get('GOAMD64', 'v1'))
    c = [f'{L}/tc/go{ver}/bin/go', 'list', '-export', '-deps', '-f', '{{.ImportPath}} {{.Export}}'] + (['-overlay', overlay] if overlay else [])
    if st.get('-tags'): c += ['-tags', st['-tags']]
    if st.get('-buildmode') == 'pie': c += ['-buildmode=pie']
    r = sh(c + pkgs, env=e, cwd=cwd); m = dict(re.findall(r'(?m)^(\S+) (/\S+)$', r.stdout))
    if any(p not in m for p in pkgs): return None, 'build: ' + r.stdout[-300:].replace('\n', ' ')
    DEPS.update({m[p]: m for p in pkgs})   # the other packages of the same build, for names that an archive holds only as a number
    return [f'{p}={m[p]}' for p in pkgs], ''   # Go 1.18 and 1.19 archives do not hold their own import path
def contexts(ver, b, fix):
    """other upstream commits on the same branch that touch the same files and are newer than the program's version"""
    fs = {f for c in fix for f in parts(c[0])}; ids = {c[0] for c in fix}; k = []
    for c in branch(b):
        if c[0] in ids or c[1] < BASE[ver] or not os.path.exists(f'{L}/patches/{c[0]}.patch'): continue
        if fs & set(parts(c[0])) and tree(ver, [c[0]])[1].find('already in') < 0: k.append(c[0])
    return k
K8S = {'1.22.5': 'src', '1.21.9': 'src14'}   # Go version of the kubelet -> its official Kubernetes source (v1.27.16, v1.27.14)
def kubelet(ver, st):
    """the one Kubernetes claim. The upstream fix on release-1.28 is 6622b002f70a. No other commit there touches the file after 1.27"""
    pkg = 'k8s.io/kubernetes/pkg/volume/git_repo'; f = 'pkg/volume/git_repo/git_repo.go'; src = f'{L}/k8s/{K8S[ver]}'; d = f'{L}/ov/k8s-{ver}'; log = ['release-1.28 6622b002f7']
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d + '/pkg/volume/git_repo'); shutil.copy(f'{src}/{f}', f'{d}/{f}')
    x = [q for q in re.split(r'(?m)^(?=diff --git )', open(f'{L}/patches/k8s-6622b002f70a.patch').read()) if ' b/' + f in q][0]; open(d + '/p.diff', 'w').write(x)
    r = sh(['patch', '-p1', '--batch', '-N', '--no-backup-if-mismatch', '-F2', '-i', 'p.diff'], cwd=d)
    if r.returncode: return [], [pkg], log + ['6622b002f7 does not apply; 0 of 1 contexts built']
    json.dump({'Replace': {f'{src}/{f}': f'{d}/{f}'}}, open(d + '/overlay.json', 'w'))
    o1, r1 = build(ver, '', [pkg], st, src); o2, r2 = build(ver, d + '/overlay.json', [pkg], st, src)
    if not o1 or not o2: return [], [pkg], log + [(r1 or r2)[:300], '0 of 1 contexts built']
    return [dict(name='official source', before=o1, after=o2)], [pkg], log + ['1 of 1 contexts built, 0 other commits']
def variants(ver, cve, st):
    """-> (contexts, packages, log). A context is dict(name, before archives, after archives)"""
    if cve == 'CVE-2024-10220': return kubelet(ver, st)
    b, fix = fix_of(ver, cve)
    if not fix: return [], [], ['no upstream fix on a tested branch']
    fs = {f for c in fix for f in parts(c[0])}; pk = sorted({os.path.dirname(f)[4:] for f in fs}); log = [b + ' ' + ' '.join(c[0][:10] for c in fix)]
    if not fs: return [], [], log + ['the fix only touches cmd/']
    order = {c[0]: i for i, c in enumerate(branch(b))}; K = contexts(ver, b, fix); sets = [[]] + [[k] for k in K] + [K[:i] for i in range(2, len(K) + 1)]
    near = importers(ver, tuple(pk)); seen, C = set(), []; exist = [p for p in pk if os.path.isdir(f'{L}/tc/go{ver}/src/{p}')]
    for s in sets:
        w = sorted(s + [c[0] for c in fix], key=order.get)
        if tuple(w) in seen: continue
        seen.add(tuple(w)); o1, e1 = tree(ver, s) if s else ('', ''); o2, e2 = tree(ver, w)
        if o1 is None or o2 is None: log.append(f'context {[x[:8] for x in s]}: {e1 or e2}'); continue
        x, r1 = build(ver, o1, exist + near, st); y, r2 = build(ver, o2, pk + near, st)
        if not x or not y: log.append(f'context {[q[:8] for q in s]}: {(r1 or r2)[:200]}'); continue
        C.append(dict(name='+'.join(q[:8] for q in s) or 'official source', before=x, after=y))
    log.append(f'{len(C)} of {len(seen)} contexts built, {len(K)} other commits'); return C, pk, log
