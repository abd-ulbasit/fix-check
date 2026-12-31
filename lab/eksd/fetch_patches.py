#!/usr/bin/env python3
"""Fetch every upstream commit on Go release branches 1.19, 1.20 and 1.21 that is newer than the versions under test, as a diff.
Reads upstream/go1.NN.tsv (sha, date, title, CVEs). Writes .lab/patches/<sha>.patch. Public data only."""
import subprocess, os, sys, concurrent.futures as cf
H = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(H, '../../.lab/patches'); os.makedirs(OUT, exist_ok=True)
SINCE = {'go1.19': '2023-01-10', 'go1.20': '2023-01-10', 'go1.21': '2023-07-01'}   # from the release date of 1.18.10 on
jobs = []
for b, d in SINCE.items():
    for l in open(f'{H}/upstream/{b}.tsv'):
        sha, date, *_ = l.rstrip('\n').split('\t')
        if date >= d: jobs.append(sha)
def get(sha):
    p = f'{OUT}/{sha}.patch'
    if os.path.exists(p) and os.path.getsize(p): return True
    r = subprocess.run(['gh', 'api', '-H', 'Accept: application/vnd.github.diff', f'repos/golang/go/commits/{sha}'], stdout=subprocess.PIPE)
    if r.returncode: return False
    open(p, 'wb').write(r.stdout); return True
with cf.ThreadPoolExecutor(10) as ex: ok = list(ex.map(get, jobs))
print(len(jobs), 'commits,', ok.count(False), 'failed')
