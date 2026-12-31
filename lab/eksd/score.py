#!/usr/bin/env python3
"""score.py RUN.tsv [...]: compare the tool's answers with claims.tsv by the table in docs/EKSD-PLAN.md. Part of the judge."""
import sys, os, collections
H = os.path.dirname(os.path.abspath(__file__))
MEANS = {'FIXED': 'fixed', 'VULNERABLE': 'vulnerable', 'NOT-LINKED': 'not in this program', 'NO-CODE-CHANGE': 'not in this program',
         'NO-LINUX-CODE': 'not in this program', 'NOT-IN-PROGRAM': 'not in this program'}   # every other word means "cannot tell"
claims = {}
for l in list(open(H + '/' + os.environ.get('CLAIMS', 'claims.tsv')))[1:]:
    k, g, go, c, truth, ap, why, progs, fns = (l.rstrip('\n').split('\t') + [''] * 9)[:9]
    claims[g, c] = dict(kind=k, truth=truth, ap=ap == 'yes', progs=set(filter(None, progs.split(','))), why=why)
ans = collections.defaultdict(dict); note = {}
for f in sys.argv[1:]:
    for l in open(f):
        g, p, c, a, log, detail = (l.rstrip('\n').split('\t') + [''] * 6)[:6]; ans[g, c][p] = MEANS.get(a, 'cannot tell'); note[g, c, p] = (a, log, detail)
wrong, rows = [], []
for (g, c), d in claims.items():
    if (g, c) not in ans: continue
    for p, a in ans[g, c].items():
        inside = d['ap'] and p in d['progs']
        if a == 'cannot tell': continue
        if d['truth'] == 'partly':   # some of the fix, or one of two copies: "fixed" is wrong
            if a == 'fixed': wrong.append((g, p, c, 'tool: fixed', 'truth: partly (' + d['why'] + ')', note[g, c, p][2][:300]))
            continue
        if inside: bad = a != d['truth']
        else: bad = a in ('fixed', 'vulnerable')
        if bad: wrong.append((g, p, c, 'tool: ' + a, 'truth: ' + (d['truth'] if inside else 'not in the program (' + d['why'] + ')'), note[g, c, p][2][:300]))
    if d['ap'] and d['truth'] != 'partly': rows.append((g, c, d, [ans[g, c].get(p, 'missing') for p in sorted(d['progs'])]))
def tally(sel, word): return sum(all(x == word for x in r[3]) for r in sel), len(sel)
pos = [r for r in rows if r[2]['truth'] == 'fixed']; neg = [r for r in rows if r[2]['truth'] == 'vulnerable']
print('group\tcve\ttruth\tanswers')
for r in rows: print('\t'.join([r[0], r[1], r[2]['truth'] + ' (' + r[2]['kind'] + ')', ' | '.join(sorted(set(r[3])))]), '' if len(set(r[3])) == 1 and r[3][0] == r[2]['truth'] else '   <- ' + ' // '.join((note[r[0], r[1], p][0] + ' ' + note[r[0], r[1], p][1][:160] + ' ' + note[r[0], r[1], p][2][-260:]) for p in sorted(r[2]['progs']) if (r[0], r[1], p) in note)[:700])
a, b = tally(pos, 'fixed'); print(f'\nclaims confirmed: {a} of {b}')
by = collections.defaultdict(list)
for r in pos: by[r[1]].append(all(x == 'fixed' for x in r[3]))
ok = [c for c, v in by.items() if sum(v) * 2 > len(v)]; print(f'CVEs confirmed (more than half of their groups): {len(ok)} of {len(by)}; not: {sorted(set(by) - set(ok))}')
for k in ('before', 'never', 'patch'):
    s = [r for r in neg if r[2]['kind'] == k]; print(f'controls "{k}" called vulnerable: {tally(s, "vulnerable")[0]} of {len(s)}')
print(f'wrong answers: {len(wrong)}')
for w in wrong: print('  WRONG', *w, sep='\t')
