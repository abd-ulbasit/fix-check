#!/usr/bin/env python3
"""run.py TOOL OUT.tsv [GROUP ...]: ask the tool about every CVE of claims.tsv, for every program of a group.

It reads only the CVE numbers and the group names from claims.tsv, never the truth columns. TOOL is a program that is called as
  TOOL GOROOT CONTEXTS.json PROGRAM...   (see judge/main.go)
and prints one line per program that starts with the answer. The earlier throwaway tool (oldmatch) gets the same archives as two lists."""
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
def ask(cve, ps):
    """ps: (group, program) that record one Go version and the same settings -> rows"""
    ver, st = settings(ps[0][1]); ctx, pk, log = variants(ver, cve, st); log = '; '.join(log); name = os.path.basename
    if not pk: return [(g, name(p), cve, 'NO-REFERENCE' if 'no upstream' in log else 'NO-LINUX-CODE', log, '') for g, p in ps]
    if 'oldmatch' in tool:
        if not ctx: return [(g, name(p), cve, 'NO-REFERENCE', log, '') for g, p in ps]
        lines = [sh([tool, 'verdict', f'{L}/tc/go{ver}', p, *(','.join(x for c in ctx for x in c[w]) for w in ('before', 'after'))], env=dict(ENV, PKGS=','.join(pk))).stdout.strip().replace('\n', ' ') for g, p in ps]
    else:
        with tempfile.NamedTemporaryFile('w', suffix='.json') as t:
            sy, ot = database(cve); ot = sorted(set(ot) - set(pk)); fs = {x.split('=', 1)[1] for c in ctx for w in ('before', 'after') for x in c[w]}
            json.dump(dict(id=cve, packages=pk, systems=sy, otherCopies=ot, contexts=ctx, deps={f: DEPS[f] for f in fs}), t); t.flush()
            r = sh([tool, f'{L}/tc/go{ver}', t.name, *(p for g, p in ps)], env=ENV).stdout; lines = r.splitlines()
            if len(lines) != len(ps): lines = ['CRASH ' + r[-400:].replace('\n', ' ')] * len(ps)
    return [(g, name(p), cve, r.split(' ')[0] or 'CRASH', log, r[:3000].replace('\t', ' ')) for (g, p), r in zip(ps, lines)]
jobs = {}
for g, cs in want.items():
    for p in sorted(glob.glob(f'{L}/prog/{g}/*')):
        if p.endswith(('.txt', '.json')): continue
        ver, st = settings(p)
        for c in cs: jobs.setdefault((ver, c), {}).setdefault((st.get('-tags', ''), st.get('CGO_ENABLED', '0'), st.get('-buildmode', '')), []).append((g, p))
def one(j):
    (ver, cve), by = j; return [r for ps in by.values() for r in ask(cve, ps)]
with open(out, 'w') as fh, cf.ThreadPoolExecutor(2) as ex:   # one CVE and Go version at a time per worker, so each reference is built once
    for res in ex.map(one, jobs.items()):
        for r in res: fh.write('\t'.join(r) + '\n')
        fh.flush()
