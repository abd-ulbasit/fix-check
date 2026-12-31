#!/usr/bin/env python3
"""truth.py: what is true for every (program group, CVE), without the tool that is being measured.

fixed or not : the vendor's patch files that were current when the program was published
in the program: names of the functions that the VENDOR's patch changes in the source, looked up as plain text in the file
other systems : the "goos" list of the Go vulnerability database
Writes claims.tsv. Shares no code with the tool."""
import subprocess, os, re, json, sys, shutil, glob, tempfile, datetime, hashlib
H = os.path.dirname(os.path.abspath(__file__)); L = os.path.normpath(H + '/../../.lab')
# group: folder of programs, Go version, vendor patch folder, how many of its patches were current, published
G = [('coredns-2', '1.18.10', 'go1.18', 9), ('cni-4', '1.18.10', 'go1.18', 12),
     ('coredns-12', '1.19.12', 'go1.19', 2),
     ('etcd-17', '1.19.13', 'go1.19', 5), ('snap-17', '1.19.13', 'go1.19', 5), ('iam-18', '1.19.13', 'go1.19', 5),
     ('metrics-21', '1.19.13', 'go1.19', 8), ('etcd-29', '1.20.14', 'go1.20', 6), ('cni-40', '1.20.14', 'go1.20', 6),
     # controls: same component before the vendor had any patch
     ('etcd-11', '1.19.12', 'go1.19', 0), ('metrics-11', '1.19.12', 'go1.19', 0), ('coredns-11', '1.19.12', 'go1.19', 0),
     ('etcd-24', '1.20.14', 'go1.20', 0), ('cni-24', '1.20.14', 'go1.20', 0)]
NAMED = {'0005-go-1.20.14-eks-html-template': ['CVE-2024-24785'], '0006-go-1.20.14-eks-net-mail': ['CVE-2024-24784'],
         '0008-go-1.19.13-eks-cmd-go-internal-vcs': ['CVE-2023-45285'], '0007-go-1.19.13-eks-path-filepath': ['CVE-2023-45283'],
         '0004-go-1.20.14-eks-net-http-keep': []}   # patch files without a CVE number in their text; a follow-up fix without a CVE
def sh(c, **k): return subprocess.run(c, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace', **k)
def cves(p):
    b = os.path.basename(p)
    for k, v in NAMED.items():
        if b.startswith(k): return v
    return sorted(set(re.findall(r'CVE-20\d\d-\d+', open(p, errors='replace').read())))
def patches(d, n): return sorted(glob.glob(f'{H}/vendor/{d}/00*.patch'))[:n]
def parts(p):
    for x in re.split(r'(?m)^(?=diff --git )', open(p, encoding='utf-8', errors='surrogateescape').read()):
        m = re.match(r'diff --git a/(\S+) b/(\S+)', x)
        if m and m[2].startswith('src/') and re.search(r'\.(go|s)$', m[2]) and not m[2].endswith('_test.go') and 'testdata' not in m[2]:
            yield m[2], x.split('\n-- \n')[0] + '\n'
def changed(ver, d, n):
    """apply the vendor's patches one after another to the official source; say which functions each one changes"""
    gr = f'{L}/tc/go{ver}'; w = f'{L}/truth/{ver}-{n}'; shutil.rmtree(w, ignore_errors=True); out = {}
    for p in patches(d, n):
        fs = dict(parts(p)); old = {}
        for f in fs:
            t = f'{w}/{f}'; os.makedirs(os.path.dirname(t), exist_ok=True)
            if not os.path.exists(t) and os.path.exists(f'{gr}/{f}'): shutil.copy(f'{gr}/{f}', t); os.chmod(t, 0o644)
            old[f] = t + '.old' if os.path.exists(t) else '-'
            if old[f] != '-': shutil.copy(t, old[f])
        open(w + '/p.diff', 'w', encoding='utf-8', errors='surrogateescape').write(''.join(fs.values()))
        r = sh(['patch', '-p1', '--batch', '-N', '--no-backup-if-mismatch', '-i', 'p.diff'], cwd=w)
        if r.returncode: sys.exit(f'{os.path.basename(p)} does not apply to official go{ver}: {r.stdout[-400:]}')
        names = []
        for f in fs:
            t = f'{w}/{f}'; asm = f.endswith('.s')
            if asm: names.append('asm ' + f); continue
            r = sh([L + '/bin/srcfuncs', os.path.dirname(f)[4:], old[f], t if os.path.exists(t) else '-'])
            if r.returncode: sys.exit(r.stdout)
            names += [l.split('\t')[1] + ' @' + f for l in r.stdout.splitlines()]
        out[os.path.basename(p)] = (cves(p), sorted(fs), names)
    return out
IDX = {a: v['id'] for v in json.load(open(L + '/osv/index.json')) for a in v.get('aliases', [])}
def goos(cve):
    i = IDX.get(cve)
    if not i: return None
    f = f'{L}/osv/{i}.json'
    if not os.path.exists(f): open(f, 'w').write(sh(['curl', '-s', '--retry', '5', f'https://vuln.go.dev/ID/{i}.json']).stdout)
    d = json.load(open(f)); s = set()
    # GO-2023-2186 (CVE-2023-45284) has no goos list, but its summary says "on Windows"
    if re.search(r'\bon Windows\b', d.get('summary', '')): return ['windows']
    for a in d.get('affected', []):
        for im in a.get('ecosystem_specific', {}).get('imports', []): s |= set(im.get('goos') or ['any'])
    return sorted(s)
def symbols(cve):
    """functions that the Go vulnerability database lists for a CVE, as linker names"""
    i = IDX.get(cve); r = set()
    if not i: return r
    goos(cve)
    for a in json.load(open(f'{L}/osv/{i}.json')).get('affected', []):
        for im in a.get('ecosystem_specific', {}).get('imports', []):
            for y in im.get('symbols') or []:
                t = y.split('.'); r |= {f'{im["path"]}.{y}'} | ({f'{im["path"]}.(*{t[0]}).{t[1]}'} if len(t) == 2 else set())
    return r
BASE = {'1.18.10': ('go1.18', '2023-01-10'), '1.19.12': ('go1.19', '2023-08-01'), '1.19.13': ('go1.19', '2023-09-06'), '1.20.14': ('go1.20', '2024-02-06')}
def later(ver):
    """CVE fixes on the upstream branches 1.19, 1.20 and 1.21 that are newer than this Go version: cve -> newest commits"""
    own, d = BASE[ver]; r = {}
    for b in ('go1.19', 'go1.20', 'go1.21'):
        if b <= own: continue
        for l in open(f'{H}/upstream/{b}.tsv'):
            s, dt, t, c = (l.rstrip('\n').split('\t') + [''])[:4]
            for x in c.split(','):
                if x and dt >= d: r.setdefault(x, []).append(s)
    return r
def absent(ver, shas):
    """the fix is not in the official source: its Go code applies forwards there, or most of its added blocks are missing.
    A block counts as present only as a whole: single lines such as "return nil, err" are found anywhere."""
    new = tot = 0; ps = []
    for s in shas[::-1]:   # oldest first
        for f, x in parts(f'{L}/patches/{s}.patch'):
            if f.startswith('src/cmd/') or not os.path.exists(f'{L}/tc/go{ver}/{f}'): continue
            ps.append(x); src = '\n' + '\n'.join(z.strip() for z in open(f'{L}/tc/go{ver}/{f}', errors='replace')) + '\n'
            for m in re.finditer(r'(?m)(?:^\+(?!\+\+).*\n)+', x):
                q = [z[1:].strip() for z in m[0].split('\n') if z[1:].strip()]
                if q: tot += 1; new += '\n' + '\n'.join(z[1:].strip() for z in m[0].rstrip('\n').split('\n')) + '\n' not in src
    if ps:
        with tempfile.NamedTemporaryFile('w', suffix='.diff', errors='surrogateescape') as t:
            t.write(''.join(dict.fromkeys(ps))); t.flush()
            r = subprocess.run(['patch', '-p1', '--dry-run', '--batch', '-N', '-F2', '-i', t.name], cwd=f'{L}/tc/go{ver}', capture_output=True, text=True)
            if r.returncode == 0 and 'previously applied' not in r.stdout: return True
    return tot > 0 and new * 2 > tot
def texts(p):
    """every NUL-ended text in the file that could be a function name"""
    return {x.decode('latin1') for x in re.findall(rb'(?<=\0)[!-~\x80-\xff]{3,400}(?=\0)', open(p, 'rb').read())}
def inside(data, fn): return fn in data
def recorded(p):
    """what the program says about itself: Go version, and for each module its version and checksum"""
    t = sh(['go', 'version', '-m', p]).stdout; mods = {}; last = None
    for l in t.split('\n'):
        c = l.strip().split('\t')
        if c[0] == 'dep': last = c[1]; mods[last] = (c[2], c[3] if len(c) > 3 else '')
        elif c[0] == '=>' and last: mods[last] = (c[2], c[3] if len(c) > 3 else '')
    return re.search(r': go(\S+)', t)[1], mods
def affected(ver, cve):
    """what the Go vulnerability database says about the official Go of this version"""
    r = False
    for a in json.load(open(f'{L}/osv/{IDX[cve]}.json'))['affected']:
        if a['package']['name'] != 'stdlib': continue
        for e in a['ranges'][0]['events']:
            if 'introduced' in e and (e['introduced'] == '0' or num(ver) >= num(e['introduced'])): r = True
            if 'fixed' in e and num(ver) >= num(e['fixed']): r = False
    return r
def num(v): return tuple(int(x) for x in re.match(r'v?(\d+)\.(\d+)(?:\.(\d+))?', v).groups(default='0'))
def other_copies(cve, p, names):
    """the same flaw in a module next to the standard library. The checksum in the program shows that it is the official module,
    so its version says which source it is. Returns (still vulnerable, already fixed)"""
    i = IDX.get(cve); old, new = [], []; mods = recorded(p)[1]
    for a in json.load(open(f'{L}/osv/{i}.json'))['affected'] if i else []:
        m = a['package']['name']
        if m in ('stdlib', 'toolchain') or m not in mods: continue
        pk = [x['path'] for x in a['ecosystem_specific']['imports']]
        if not any(n.startswith(q + '.') for q in pk for n in names): continue
        v, h = mods[m]; ev = a['ranges'][0]['events']; bad = False
        for e in ev:
            if 'introduced' in e and (e['introduced'] == '0' or num(v) >= num(e['introduced'])): bad = True
            if 'fixed' in e and num(v) >= num(e['fixed']): bad = False
        (old if bad else new).append(f'{m} {v}' + ('' if h else ' (no checksum)'))
    return old, new
def kubelet():
    """the one Kubernetes claim: the vendor's patch 0013 is in release 40 and not in release 33. Its one changed function must be in the program"""
    fn = 'k8s.io/kubernetes/pkg/volume/git_repo.validateVolume'
    for g, ver, kind, truth in (('kubelet-40', '1.22.5', 'patch', 'fixed'), ('kubelet-33', '1.21.9', 'before', 'vulnerable')):
        ok = inside(texts(f'{L}/prog/{g}/kubelet'), fn)
        yield '\t'.join([kind, g, ver, 'CVE-2024-10220', truth, 'yes' if ok else 'no', '' if ok else 'no changed function in the program', 'kubelet' if ok else '', fn if ok else '']) + '\n'
LINE = {'1.18.10': 'go1.18', '1.19.12': 'go1.19', '1.19.13': 'go1.19', '1.20.14': 'go1.20'}
def second():
    """the second set: the patch level of each program follows from its creation date and the dates of the vendor's Go builds"""
    day = datetime.date.fromisoformat; builds = {}
    for l in open(H + '/raw/eks-go-releases.txt'):
        m = re.match(r'(\S+) \S+ tag=go(\S+) rel=\d+ npatch=(\d+)', l)
        if m: builds.setdefault(m[2], []).append((day(m[1]), int(m[3])))
    made = {l.split('\t')[0]: day(l.split('\t')[1]) for l in open(H + '/raw/second-set-list.tsv')}   # creation dates, read once from the images and archives
    seen = {hashlib.sha256(open(p, 'rb').read()).hexdigest(): p.split('/')[-2] for g in G for p in glob.glob(f'{L}/prog/{g[0]}/*')}; r = []
    for g in sorted(made, key=lambda g: (made[g], g)):
        ps = [p for p in glob.glob(f'{L}/prog/{g}/*') if not p.endswith(('.txt', '.json'))]; why = ''
        if not ps: print(g, made[g], 'dropped: no Go program found', sep='\t'); continue
        ver = recorded(ps[0])[0]; h = [hashlib.sha256(open(p, 'rb').read()).hexdigest() for p in ps]
        if ver not in LINE: why = 'Go ' + ver
        elif all(x in seen for x in h): why = 'same file as in ' + seen[h[0]]
        else:
            old = [n for d, n in builds[ver] if (made[g] - d).days >= 3]; new = [n for d, n in builds[ver] if 0 <= (made[g] - d).days < 3]
            if new: why = 'timing unclear: a Go build came out less than 3 days before'
            elif not old: why = 'no Go build of the vendor before this date'
        for x in h: seen.setdefault(x, g)
        if why: print(g, made[g], ver, 'dropped: ' + why, sep='\t'); continue
        print(g, made[g], ver, f'kept, {old[-1]} patches', sep='\t'); r.append((g, ver, LINE[ver], old[-1]))
    return r
if __name__ == '__main__':
    out_name = H + '/claims.tsv'
    if sys.argv[1:] == ['second']: G = second(); kubelet = lambda: []; out_name = H + '/claims2.tsv'
    if sys.argv[1:] == ['kubelet']:
        old = [l for l in open(H + '/claims.tsv') if '\tkubelet-' not in l]; open(H + '/claims.tsv', 'w').writelines(old + list(kubelet())); sys.exit()
    out = open(out_name + '.new', 'w'); out.write('kind\tgroup\tgo\tcve\ttruth\tapplicable\twhy\tprograms with the code\tchanged functions found\n'); memo = {}
    for g, ver, d, n in G:
        ps = sorted(p for p in glob.glob(f'{L}/prog/{g}/*') if not p.endswith(('.txt', '.json')))
        if not ps: print('no programs yet:', g); continue
        blobs = {os.path.basename(p): texts(p) for p in ps}
        for p in ps:
            if recorded(p)[0] != ver: sys.exit(f'{p} was built with {recorded(p)[0]}, the table says {ver}')
        full = len(patches(d, 99)); ch = memo.setdefault((ver, d), changed(ver, d, full)); byc = {}
        for i, p in enumerate(patches(d, 99)):
            cs, fs, names = ch[os.path.basename(p)]
            for c in cs: e = byc.setdefault(c, dict(i=[], fs=set(), names=set())); e['i'].append(i); e['fs'] |= set(fs); e['names'] |= set(names)
        for c, e in sorted(byc.items()):
            have = [i < n for i in e['i']]
            truth = 'fixed' if all(have) else 'vulnerable' if not any(have) else 'partly'
            fs = [f for f in e['fs'] if not f.startswith('src/cmd/')]; o = goos(c)
            fn = sorted({x.split(' @')[0][5:] for x in e['names'] if x.startswith('func ')}); hit = {}
            for b, data in blobs.items():
                h = [f for f in fn if inside(data, f)]
                if h: hit[b] = h
            if not fs: ap, why = 'no', 'patch only touches cmd/'
            elif o is not None and 'any' not in o and 'linux' not in o: ap, why = 'no', 'counts only on ' + ','.join(o)
            elif not hit: ap, why = 'no', 'no changed function in the program'
            else: ap, why = 'yes', ''
            if ap == 'yes' and truth == 'fixed':
                old = sorted({x for p in ps for x in other_copies(c, p, blobs[os.path.basename(p)])[0]})
                if old: truth, ap, why = 'partly', 'no', 'Go is patched, but a second copy is not: ' + ', '.join(old)
            out.write('\t'.join(['patch' if n else 'before', g, ver, c, truth, ap, why, ','.join(hit), ';'.join(sorted({f for h in hit.values() for f in h}))]) + '\n')
        for c, shas in sorted(later(ver).items()):
            if c in byc: continue
            o = goos(c); fn = symbols(c); hit = {b: h for b, data in blobs.items() if (h := [f for f in fn if inside(data, f)])}
            if all(f.startswith('src/cmd/') for s in shas for f, _ in parts(f'{L}/patches/{s}.patch')): ap, why = 'no', 'patch only touches cmd/'
            elif o is not None and 'any' not in o and 'linux' not in o: ap, why = 'no', 'counts only on ' + ','.join(o)
            elif not absent(ver, shas): ap, why = 'no', 'the fix, or most of it, is already in the official source'
            elif not hit: ap, why = 'no', 'no listed function in the program'
            else: ap, why = 'yes', ''
            kind, truth = 'never', 'vulnerable'
            if why.startswith('the fix, or most of it') and not affected(ver, c): kind, truth, why = 'own', 'fixed', f'Go {ver} itself has this fix: not a claim of the vendor'
            out.write('\t'.join([kind, g, ver, c, truth, ap, why, ','.join(hit), ';'.join(sorted({f for h in hit.values() for f in h})[:8])]) + '\n')
    out.writelines(kubelet()); out.close(); os.replace(out_name + '.new', out_name)
