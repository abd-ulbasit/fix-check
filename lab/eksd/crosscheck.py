#!/usr/bin/env python3
"""crosscheck.py: test every row of claims.tsv against a second source, the Go vulnerability database.

The truth table comes from patch files. This check comes from version ranges, so the two can disagree. Every row that is
"vulnerable", "fixed" or "partly" says one thing in common: the official Go of that version does NOT have the fix (otherwise
there is nothing to backport). The database must say so too. Rows that disagree are printed and have to be explained."""
import json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); L = os.path.normpath(H + '/../../.lab')
IDX = {a: v['id'] for v in json.load(open(L + '/osv/index.json')) for a in v.get('aliases', [])}
def num(v): return tuple(int(x) for x in re.match(r'v?(\d+)\.(\d+)(?:\.(\d+))?', v).groups(default='0'))
def affected(cve, go):
    d = json.load(open(f'{L}/osv/{IDX[cve]}.json')); r = None
    for a in d['affected']:
        if a['package']['name'] not in ('stdlib', 'toolchain'): continue
        r = bool(r)
        for e in a['ranges'][0]['events']:
            if 'introduced' in e and (e['introduced'] == '0' or num(go) >= num(e['introduced'])): r = True
            if 'fixed' in e and num(go) >= num(e['fixed']): r = False
    return r
n = bad = 0
for l in list(open(H + '/' + os.environ.get('CLAIMS', 'claims.tsv')))[1:]:
    k, g, go, c, truth, ap, why = l.rstrip('\n').split('\t')[:7]
    if g.startswith('kubelet'): continue   # not a flaw of Go
    n += 1; a = affected(c, go)
    if a is not True: bad += 1; print('DISAGREES', k, g, go, c, truth, 'applicable=' + ap, why, '| database says affected =', a, sep='\t')
print(f'{n} rows checked, {bad} disagree')
