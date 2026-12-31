#!/usr/bin/env python3
"""run.py TOOL OUT.tsv [GROUP ...]: ask the tool about every CVE of claims.tsv, for every program of a group.

It reads only the CVE numbers and the group names from claims.tsv, never the truth columns. TOOL is a program that is called as
  TOOL verdict GOROOT PROGRAM PKG=BEFORE.a,... PKG=AFTER.a,...   with PKGS=changed packages in the environment
and prints one line that starts with the answer."""
import sys, os, glob, subprocess, re, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reference import variants, ENV, L, H, sh
def settings(p):
    t = sh(['/opt/homebrew/bin/go', 'version', '-m', p]).stdout; st = dict(re.findall(r'(?m)^\tbuild\t([^=\n]+)=(.*)$', t))
    return re.search(r': go(\S+)', t)[1], {k: v.strip('"') for k, v in st.items()}
tool, out, only = sys.argv[1], sys.argv[2], sys.argv[3:]
rows = [l.rstrip('\n').split('\t') for l in open(H + '/claims.tsv')][1:]; want = {}
for r in rows:
    if not only or r[1] in only: want.setdefault(r[1], []).append(r[3])
memo = {}
def ask(j):
    g, p, cve = j; ver, st = settings(p); k = (ver, cve, st.get('-tags', ''), st.get('CGO_ENABLED', '0'), st.get('-buildmode', ''))
    if k not in memo: memo[k] = variants(ver, cve, st)
    b, a, pk, log = memo[k]
    if not pk: return g, os.path.basename(p), cve, 'NO-REFERENCE' if 'no upstream' in log[-1] else 'NO-LINUX-CODE', '; '.join(log), ''
    if not a: return g, os.path.basename(p), cve, 'NO-REFERENCE', '; '.join(log), ''
    r = sh([tool, 'verdict', f'{L}/tc/go{ver}', p, ','.join(b), ','.join(a)], env=dict(ENV, PKGS=','.join(pk))).stdout.strip()
    return g, os.path.basename(p), cve, r.split(' ')[0] or 'CRASH', '; '.join(log), r[:1500].replace('\t', ' ').replace('\n', ' ')
jobs = {}
for g, cs in want.items():
    for p in sorted(glob.glob(f'{L}/prog/{g}/*')):
        if p.endswith(('.txt', '.json')): continue
        for c in cs: jobs.setdefault((settings(p)[0], c), []).append((g, p, c))
with open(out, 'w') as fh, cf.ThreadPoolExecutor(2) as ex:   # one CVE and Go version at a time per worker, so each reference is built once
    for res in ex.map(lambda js: [ask(j) for j in js], jobs.values()):
        for r in res: fh.write('\t'.join(r) + '\n')
        fh.flush()
