#!/usr/bin/env python3
"""hard_controls.py claims.tsv|claims2.tsv RUN.tsv...: the "vulnerable" rows where the vendor changed the same files for another
reason. There a tool that only sees "this file is not the official one" would say something wrong. Written after the result. It
decides nothing: it splits numbers of score.py in two."""
import contextlib
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import reference  # noqa: E402
import score  # noqa: E402
import truth  # noqa: E402

rows = score.table(os.path.join(os.path.dirname(HERE), sys.argv[1]))
runs = score.read_runs(sys.argv[2:], errors := [])
with contextlib.redirect_stdout(io.StringIO()):
    groups = truth.second() if sys.argv[1] == 'claims2.tsv' else truth.G
level = {group: (folder, count) for group, _, folder, count in groups}
total = {True: [0, 0], False: [0, 0]}
for row in rows:
    if row.applicable != 'yes' or row.truth != 'vulnerable' or row.group not in level:
        continue
    folder, count = level[row.group]
    vendor = {f for p in truth.patches(folder, count) for f, _ in truth.parts(p)}
    fix = {f for commit in reference.fix_of(row.go, row.cve)[1] for f in reference.parts(commit[0])}
    said = {score.MEANING[runs[row.group, row.cve][p].word] for p in row.programs.split(',')}
    hard = bool(vendor & fix)
    total[hard][0] += said == {'vulnerable'}
    total[hard][1] += 1
    if hard:
        print(row.group, row.cve, ' | '.join(sorted(said)), sep='\t')
print(f'controls where the vendor changed the same files: {total[True][0]} of {total[True][1]} called vulnerable')
print(f'all other controls: {total[False][0]} of {total[False][1]}')
sys.exit(f'{len(errors)} errors in the runs' if errors else 0)
