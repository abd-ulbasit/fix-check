#!/usr/bin/env python3
"""selfcheck.py TOOL OUT.tsv VERSION [CVE ...]: the judge on programs that are built here, so the truth is known by construction.

For each CVE: a program from the official source (truth: vulnerable) and one from the official source plus the upstream fix
(truth: fixed). Both without symbol table. No vendor program is used. One Go version per call, so calls can run side by side."""
import sys, os, json, tempfile, shutil, subprocess
E = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, E)
from reference import variants, database, fix_of, tree, parts, ENV, L, DEPS, sh, branch
tool, out, ver, only = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
gr = f'{L}/tc/go{ver}'; w = tempfile.mkdtemp(prefix='selfcheck-', dir=L); st = {}
shutil.copy(E + '/selfcheck/main.go.txt', w + '/main.go'); open(w + '/go.mod', 'w').write('module selfcheck\n\ngo 1.18\n')
def program(name, overlay):
    e = dict(ENV, GOROOT=gr, GOOS='linux', GOARCH='amd64', CGO_ENABLED='0', GOAMD64='v1')
    r = sh([gr + '/bin/go', 'build', '-trimpath', '-ldflags=-s -w', '-o', f'{w}/{name}'] + (['-overlay', overlay] if overlay else []) + ['.'], env=e, cwd=w)
    if r.returncode: raise SystemExit(f'build {name}: {r.stdout[-500:]}')
    return f'{w}/{name}'
def ask(p, cve, ctx, pk):
    sy, ot = database(cve); j = f'{w}/ctx.json'
    json.dump(dict(id=cve, packages=pk, systems=sy, otherCopies=ot, contexts=ctx, deps={x.split('=', 1)[1]: DEPS[x.split('=', 1)[1]] for c in ctx for k in ('before', 'after') for x in c[k]}), open(j, 'w'))
    return sh([tool, gr, p, j], env=ENV).stdout.strip()[:1500].replace('\t', ' ').replace('\n', ' ')
cves = only or sorted({l.split('\t')[3] for l in open(E + '/claims.tsv')} - {'cve', 'CVE-2024-10220'}); base = program('base', '')
with open(out, 'w') as fh:
    for cve in cves:
        b, fix = fix_of(ver, cve); o = tree(ver, [c[0] for c in fix])[0] if fix and any(parts(c[0]) for c in fix) else None
        if not o: fh.write(f'{ver}\t{cve}\t-\tno reference: the fix does not apply to this version\n'); continue
        ctx, pk, log = variants(ver, cve, st)
        fh.write(f'{ver}\t{cve}\tvulnerable\t{ask(base, cve, ctx, pk)}\n'); p = program('fixed', o)
        fh.write(f'{ver}\t{cve}\tfixed\t{ask(p, cve, ctx, pk)}\n'); fh.flush()
shutil.rmtree(w)
