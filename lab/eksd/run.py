#!/usr/bin/env python3
"""run.py TOOL OUT.tsv [GROUP ...]: ask the tool about every CVE of claims.tsv, for every program of a group.

It reads only the CVE numbers and the group names from claims.tsv, never the truth columns. TOOL is a program that is called as
  TOOL GOROOT PROGRAM CONTEXTS.json   (see judge/main.go)
and prints one line that starts with the answer. The earlier throwaway tool (oldmatch) gets the same archives as two lists."""
import sys, os, glob, subprocess, re, json, tempfile, functools, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reference import variants, database, ENV, L, H, DEPS, sh
@functools.lru_cache(None)
def settings(p):
    t = sh(['/opt/homebrew/bin/go', 'version', '-m', p]).stdout; st = dict(re.findall(r'(?m)^\tbuild\t([^=\n]+)=(.*)$', t))
    return re.search(r': go(\S+)', t)[1], {k: v.strip('"') for k, v in st.items()}
tool, out, only = sys.argv[1], sys.argv[2], sys.argv[3:]
rows = [l.rstrip('\n').split('\t') for l in open(H + '/' + os.environ.get('CLAIMS', 'claims.tsv'))][1:]; want = {}
for r in rows:
    if not only or r[1] in only: want.setdefault(r[1], []).append(r[3])
memo = {}
def ask(j):
    g, p, cve = j; ver, st = settings(p); k = (ver, cve, st.get('-tags', ''), st.get('CGO_ENABLED', '0'), st.get('-buildmode', ''))
    if k not in memo: memo[k] = variants(ver, cve, st)
    ctx, pk, log = memo[k]; name = os.path.basename(p); log = '; '.join(log)
    if not pk: return g, name, cve, 'NO-REFERENCE' if 'no upstream' in log else 'NO-LINUX-CODE', log, ''
    if not ctx and 'oldmatch' in tool: return g, name, cve, 'NO-REFERENCE', log, ''
    if 'oldmatch' in tool: r = sh([tool, 'verdict', f'{L}/tc/go{ver}', p, *(','.join(x for c in ctx for x in c[w]) for w in ('before', 'after'))], env=dict(ENV, PKGS=','.join(pk)))
    else:
        with tempfile.NamedTemporaryFile('w', suffix='.json') as t:
            sy, ot = database(cve)
            json.dump(dict(id=cve, packages=pk, systems=sy, otherCopies=ot, contexts=ctx,
                deps={x.split('=', 1)[1]: DEPS[x.split('=', 1)[1]] for c in ctx for w in ('before', 'after') for x in c[w]}), t); t.flush(); r = sh([tool, f'{L}/tc/go{ver}', p, t.name], env=ENV)
    r = r.stdout.strip(); return g, name, cve, r.split(' ')[0] or 'CRASH', log, r[:1500].replace('\t', ' ').replace('\n', ' ')
jobs = {}
for g, cs in want.items():
    for p in sorted(glob.glob(f'{L}/prog/{g}/*')):
        if p.endswith(('.txt', '.json')): continue
        for c in cs: jobs.setdefault((settings(p)[0], c), []).append((g, p, c))
with open(out, 'w') as fh, cf.ThreadPoolExecutor(2) as ex:   # one CVE and Go version at a time per worker, so each reference is built once
    for res in ex.map(lambda js: [ask(j) for j in js], jobs.values()):
        for r in res: fh.write('\t'.join(r) + '\n')
        fh.flush()
