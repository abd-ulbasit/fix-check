#!/usr/bin/env python3
"""run.py TOOL OUT.tsv [GROUP ...]: ask the tool about every CVE of the table, for every program of a group.

It reads only the group names, the Go versions and the CVE numbers from the table, never the truth. TOOL is called as
  TOOL GOROOT QUESTION.json PROGRAM...        (see judge/main.go)
and prints one line per program that starts with the answer. The table is claims.tsv, or the file in CLAIMS.

OUT.tsv: group, program, CVE, answer, how the reference was built, reason. A crash is written as CRASH, and run.py ends with
an error. Nothing is left out in silence: score.py checks that too."""
import collections
import concurrent.futures
import functools
import json
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reference import ENV, H, L, question, sh, variants  # noqa: E402

WORDS = ('FIXED', 'VULNERABLE', 'NOT-IN-PROGRAM', 'CANNOT-TELL')
Settings = collections.namedtuple('Settings', 'tags cgo buildmode')
Job = collections.namedtuple('Job', 'version cve settings')


@functools.lru_cache(None)
def recorded(path):
    """the Go version and the build settings that a program records"""
    text = sh(['go', 'version', '-m', path]).stdout
    version = re.search(r': go(\S+)', text)
    if not version:
        sys.exit(f'{path}: no Go version: {text[:200]}')
    values = {k: v.strip('"') for k, v in re.findall(r'(?m)^\tbuild\t([^=\n]+)=(.*)$', text)}
    return version[1], Settings(values.get('-tags', ''), values.get('CGO_ENABLED', '0'), values.get('-buildmode', ''))


def ask(tool, job, programs):
    """programs: (group, path) that record one Go version and the same settings. Returns rows."""
    settings = {'-tags': job.settings.tags, 'CGO_ENABLED': job.settings.cgo, '-buildmode': job.settings.buildmode}
    contexts, packages, log = variants(job.version, job.cve, settings)
    log = '; '.join(log).replace('\t', ' ').replace('\n', ' ')
    if not packages:
        word = 'NO-REFERENCE' if 'no upstream' in log else 'NO-LINUX-CODE'
        return [(g, os.path.basename(p), job.cve, word, log, '') for g, p in programs]
    with tempfile.NamedTemporaryFile('w', suffix='.json') as file:
        json.dump(question(job.cve, contexts, packages), file)
        file.flush()
        done = sh([tool, f'{L}/tc/go{job.version}', file.name, *(p for _, p in programs)], env=ENV)
    lines = done.stdout.splitlines()
    if done.returncode or len(lines) != len(programs) or any(x.split(' ')[0] not in WORDS for x in lines):
        lines = ['CRASH ' + done.stdout[-1000:]] * len(programs)
    rows = []
    for (group, path), line in zip(programs, lines):
        word, _, reason = line.partition(' ')
        rows.append((group, os.path.basename(path), job.cve, word, log, reason[:3000].replace('\t', ' ').replace('\n', ' ')))
    return rows


def read_jobs(only):
    cves, jobs = collections.defaultdict(list), collections.defaultdict(list)
    for line in open(os.path.join(H, os.environ.get('CLAIMS', 'claims.tsv'))).read().splitlines()[1:]:
        _, group, version, cve = line.split('\t')[:4]
        if not only or group in only:
            cves[group].append((version, cve))
    for group in only:
        if group not in cves:
            sys.exit(f'{group} is not in the table')
    files = [line.split('\t')[:2] for line in open(H + '/programs.tsv').read().splitlines()[1:]]
    for group, list_of in cves.items():
        names = [name for g, name in files if g == group]
        if not names:
            sys.exit(f'{group} has no program in programs.tsv')
        for name in names:
            path = f'{L}/prog/{group}/{name}'
            version, settings = recorded(path)
            for wanted, cve in list_of:
                if wanted != version:
                    sys.exit(f'{path} was built with Go {version}, the table says {wanted}')
                jobs[Job(version, cve, settings)].append((group, path))
    for job in jobs:
        if not os.path.exists(f'{L}/tc/go{job.version}/bin/go'):
            sys.exit(f'Go {job.version} is not in .lab/tc: run lab/toolchains.sh')
    return jobs


def main(tool, out, only):
    jobs, crashed = read_jobs(only), 0
    # One fix and Go version at a time per worker, so each reference is built once.
    with open(out + '.part', 'w') as file, concurrent.futures.ThreadPoolExecutor(2) as pool:
        def one(item):
            start = time.time()
            rows = ask(tool, *item)
            print(f'{item[0].cve} Go {item[0].version}: {len(rows)} programs, {time.time() - start:.0f} s', file=sys.stderr, flush=True)
            return rows
        for rows in pool.map(one, jobs.items()):
            for row in rows:
                crashed += row[3] == 'CRASH'
                file.write('\t'.join(row) + '\n')
            file.flush()
    os.replace(out + '.part', out)  # a run that stops half way leaves no OUT.tsv
    if crashed:
        sys.exit(f'{crashed} answers are crashes')


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
