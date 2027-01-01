#!/usr/bin/env python3
"""govulncheck.py run TOOL OUT.jsonl [GROUP ...] | score OUT.jsonl [...]: what govulncheck says about the same programs.

See docs/EKSD-PLAN.md, "A comparison with govulncheck". The two halves are apart on purpose. run reads the names of the
programs and never the truth. score reads the truth and asks nobody. The table is claims.tsv, or the file in CLAIMS.

OUT.jsonl has one line per program: group, program, the configuration that govulncheck reports (its version, the date of the
database), the modules it saw with their versions, and the other numbers of every entry it looked at. For every entry that it
reports: the module with the version it went by, the version that has the fix, how exact the report is, and how many functions
it lists."""
import collections
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from score import HERE, programs, table  # noqa: E402

PROG = os.path.join(os.path.dirname(os.path.dirname(HERE)), '.lab', 'prog')


def messages(text):
    """the JSON objects of govulncheck's output, one after another without commas"""
    decoder, at = json.JSONDecoder(), 0
    while True:
        while at < len(text) and text[at].isspace():
            at += 1
        if at == len(text):
            return
        value, at = decoder.raw_decode(text, at)
        yield value


def short(group, program, text):
    """what is kept of one run"""
    line = {'group': group, 'program': program, 'config': None, 'modules': {}, 'aliases': {}, 'findings': {}}
    for m in messages(text):
        if 'config' in m:
            line['config'] = m['config']
        elif 'SBOM' in m:
            line['modules'] = {x['path']: x.get('version', '') for x in m['SBOM'].get('modules', [])}
        elif 'osv' in m:
            line['aliases'][m['osv']['id']] = m['osv'].get('aliases', [])
        elif 'finding' in m:
            add(line['findings'], m['finding'])
    if not line['config']:
        sys.exit(f'{group} {program}: govulncheck gave no configuration: {text[:300]}')
    return line


LEVELS = ('module', 'package', 'function')  # from rough to exact


def add(findings, f):
    """govulncheck reports an entry once for the module, once for each package and once for each function"""
    where = f['trace'][0]
    level = 'function' if where.get('function') else 'package' if where.get('package') else 'module'
    known = findings.setdefault(f['osv'], {'module': where['module'], 'version': where.get('version', ''),
                                           'fixed': f.get('fixed_version', ''), 'level': level, 'functions': 0})
    known['level'] = max(known['level'], level, key=LEVELS.index)
    known['functions'] += level == 'function'


def run(tool, out, groups):
    members = programs()
    with open(out, 'w') as file:
        for group in groups:
            for name in sorted(members[group]):
                done = subprocess.run([tool, '-mode', 'binary', '-format', 'json', os.path.join(PROG, group, name)],
                                      capture_output=True, text=True)
                if done.returncode:
                    sys.exit(f'{group} {name}: govulncheck ended with {done.returncode}: {done.stderr[:500]}')
                line = short(group, name, done.stdout)
                print(json.dumps(line, sort_keys=True), file=file)
                print(group, name, len(line['findings']), 'entries reported')


def reported(line):
    """CVE -> how exactly it was found: as a function, a package or only a module"""
    found = {}
    for osv, f in line['findings'].items():
        for cve in line['aliases'][osv]:
            found[cve] = max(found.get(cve, 'module'), f['level'], key=LEVELS.index)
    return found


def read(paths):
    """(group, program) -> CVE -> level"""
    runs = {}
    for path in paths:
        with open(path) as file:
            for text in file:
                line = json.loads(text)
                key = line['group'], line['program']
                if key in runs:
                    sys.exit(f'{path}: {key} is there twice')
                runs[key] = reported(line)
    return runs


def score(rows, runs, members):
    """prints one line per row and the numbers. Returns them by kind of row: right, all"""
    count = collections.defaultdict(lambda: [0, 0])
    levels = collections.Counter()
    for row in rows:
        names = [p for p in row.programs.split(',') if p] or sorted(members[row.group])
        for name in names:
            if (row.group, name) not in runs:
                sys.exit(f'no run for {row.group} {name}')
        said = {name: runs[row.group, name].get(row.cve, '') for name in names}
        levels.update(level for level in said.values() if level)
        if row.applicable == 'yes' and row.truth in ('fixed', 'vulnerable'):
            kind = 'claim' if row.truth == 'fixed' else 'control'
            kind += ' (Kubernetes)' if row.cve == 'CVE-2024-10220' else ' (Go)'
        elif row.kind == 'own':
            kind = 'Go itself has the fix'
        else:
            kind = 'not counted'
        right = not any(said.values()) if row.truth == 'fixed' else all(said.values())
        count[kind][0] += right
        count[kind][1] += 1
        words = 'reported' if all(said.values()) else 'not reported' if not any(said.values()) else 'reported for some'
        print(row.group, row.cve, row.truth, kind, words, 'right' if right else 'wrong', sep='\t')
    print()
    for kind in sorted(count):
        if kind != 'not counted':
            print(f'{kind}: {count[kind][0]} of {count[kind][1]} right')
    print('reported as:', ', '.join(f'{k} {n}' for k, n in sorted(levels.items())))
    return count


def main(args):
    if args[:1] == ['run'] and len(args) > 2:
        return run(args[1], args[2], args[3:] or sorted({row.group for row in rows_of_table()}))
    if args[:1] == ['score'] and len(args) > 1:
        score(rows_of_table(), read(args[1:]), programs())
        return None
    sys.exit(__doc__)


def rows_of_table():
    return table(os.path.join(HERE, os.environ.get('CLAIMS', 'claims.tsv')))


if __name__ == '__main__':
    main(sys.argv[1:])
