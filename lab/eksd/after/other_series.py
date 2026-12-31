#!/usr/bin/env python3
"""other_series.py JUDGE CVE...: ask again about five Go 1.18 programs, with one more series of fixes in the reference: the
one that leaves out the fix for CVE-2023-24538, which the vendor never took into Go 1.18.

Written after both sets were counted, by looking at the vendor's list of patches. So it is no result. It only shows why the tool
said "cannot tell"."""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import reference  # noqa: E402
import run  # noqa: E402

LEFT_OUT = 'b1e3ecfa'  # html/template: disallow actions in JS template literals
PROGRAMS = ['cni-4/dhcp', 'coredns-2/coredns', 's2-coredns-13/coredns', 's2-coredns-17/coredns', 's2-coredns-22/coredns']

in_order_of_date = reference.security
reference.security = lambda version, fix: [c for c in in_order_of_date(version, fix) if not c.startswith(LEFT_OUT)]

for cve in sys.argv[2:]:
    for name in PROGRAMS:
        path = f'{reference.L}/prog/{name}'
        version, settings = run.recorded(path)
        for row in run.ask(sys.argv[1], run.Job(version, cve, settings), [(name.split('/')[0], path)]):
            print(*row[:4], row[5][:300], sep='\t', flush=True)
