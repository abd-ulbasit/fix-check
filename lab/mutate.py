#!/usr/bin/env python3
"""mutate.py PACKAGE OUT.tsv [SHARD/SHARDS or SHARD+SKIP/SHARDS [EARLIER.tsv ...]]: change one thing in the code of a package, run its tests, and see whether a test fails.

A change that no test notices is a hole in the tests, or a change that makes no difference. Those are listed as "survived" and have
to be looked at by a person or a reviewer. The files of the package are never touched: go test reads the changed file through -overlay.
Changes: swapped comparisons and logic, a condition fixed to true or false, true and false swapped, numbers off by one, and
single statements left out (continue, break, returns without a value, assignments with = and calls).
With EARLIER.tsv, results of this script, oldest first, the changes that a test caught there are not tried again. They are found
again by file, change and text of the line, because line numbers move."""
import sys, os, re, json, subprocess, tempfile, glob, time, resource
pkg, out = sys.argv[1].strip('./'), sys.argv[2]; shard, shards = (sys.argv[3] if len(sys.argv) > 3 else '1/1').split('/')
shard, _, skip = shard.partition('+'); shard, shards, skip = int(shard), int(shards), int(skip or 0)   # SKIP: how many of this shard are done already
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWAP = {'==': '!=', '!=': '==', '&&': '||', '||': '&&', '<=': '<', '>=': '>', '<': '<=', '>': '>=', 'true': 'false', 'false': 'true'}
TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`|\'(?:\\.|[^\'\\])+\'|//.*|<-|<<|>>|:=|==|!=|&&|\|\||<=|>=|<|>|\btrue\b|\bfalse\b|\b\d+\b')

def changes(line):
    """every changed form of one line, with a short description"""
    code = line.split('//')[0].rstrip()
    if not code.strip() or code.strip().startswith(('import', 'package', 'case "', 'func ', 'type ')): return
    for m in TOKEN.finditer(line):
        t = m[0]
        if t in SWAP: yield f'{t} -> {SWAP[t]} at {m.start()}', line[:m.start()] + SWAP[t] + line[m.end():]
        elif t.isdigit(): yield f'{t} -> {int(t) + 1} at {m.start()}', line[:m.start()] + str(int(t) + 1) + line[m.end():]
    m = re.match(r'(\s*(?:\} else )?if )(?:(.*?); )?(.+)( \{\s*)$', line)
    if m:
        init = m[2] + '; ' if m[2] else ''
        yield 'condition always true', f'{m[1]}{init}true || ({m[3]}){m[4]}'
        yield 'condition always false', f'{m[1]}{init}false && ({m[3]}){m[4]}'
    s = code.strip(); indent = line[:len(line) - len(line.lstrip())]
    if s in ('continue', 'break', 'return') or re.match(r'[\w.\[\]]+(\[[^=]*\])? (=|\|=|\+=|&=) .*[^{(,]$', s) or re.match(r'[\w.]+\(.*\)$', s):
        yield 'left out: ' + s[:60], indent + '{}\n'

jobs = []
for f in sorted(glob.glob(f'{R}/{pkg}/*.go')):
    if f.endswith('_test.go'): continue
    lines = open(f).read().splitlines(True); raw = False
    for i, l in enumerate(lines):
        if raw or l.count('`') % 2: raw ^= l.count('`') % 2 == 1; continue   # inside of a text over several lines
        jobs += [(f, i, what, lines[:i] + [new] + lines[i + 1:]) for what, new in changes(l)]
if len(sys.argv) > 4:
    last, words = {}, {}
    for path in sys.argv[4:]:
        for l in open(path): a, where, what, _, _, text = l.rstrip('\n').split('\t'); last[where, what] = a, text
    for (where, what), (a, text) in last.items(): words.setdefault((where.split(':')[0], what, text), set()).add(a)
    done = {k for k, w in words.items() if w <= {'caught', 'memory', 'does not compile'}}
    jobs = [j for j in jobs if (os.path.relpath(j[0], R), j[2], j[3][j[1]].strip()) not in done]
mine = jobs[shard - 1::shards][skip:]; print(f'{len(jobs)} changes, {len(mine)} in this part', flush=True)
def limit():   # a change can make a loop that asks for memory without an end: that must stop the test, not the machine
    if sys.platform == "linux": resource.setrlimit(resource.RLIMIT_AS, (10 << 30, 10 << 30))
def test(overlay):
    c = ['go', 'test', '-count=1', '-failfast', '-vet=off', '-timeout', '6m', f'./{pkg}'] + (['-overlay', overlay] if overlay else [])
    return subprocess.run(c, cwd=R, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace', preexec_fn=limit)
if test('').returncode: sys.exit('the tests fail without any change')
n = {}
with open(out, 'w') as fh, tempfile.TemporaryDirectory() as d:
    for f, i, what, text in mine:
        open(d + '/x.go', 'w').write(''.join(text)); json.dump({'Replace': {f: d + '/x.go'}}, open(d + '/o.json', 'w')); t = time.time(); r = test(d + '/o.json')
        a = 'survived' if not r.returncode else 'does not compile' if '[build failed]' in r.stdout or '[setup failed]' in r.stdout else 'time' if 'test timed out' in r.stdout else 'memory' if 'out of memory' in r.stdout or 'cannot allocate memory' in r.stdout else 'caught'
        n[a] = n.get(a, 0) + 1; k = re.search(r'--- FAIL: (\S+)', r.stdout)
        fh.write('\t'.join([a, f'{os.path.relpath(f, R)}:{i + 1}', what, k[1] if k else '', f'{time.time() - t:.0f}s', text[i].strip()]) + '\n'); fh.flush()
        if a == 'survived': print('survived', f'{os.path.relpath(f, R)}:{i + 1}', what, '|', text[i].strip(), flush=True)
print(n)
