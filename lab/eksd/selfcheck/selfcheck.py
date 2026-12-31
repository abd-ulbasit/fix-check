#!/usr/bin/env python3
"""selfcheck.py TOOL OUT.tsv VERSION [CVE ...]: the judge on programs that are built here, so the truth is known by construction.

For each CVE: a program from the official source (truth: vulnerable) and one from the official source plus the upstream fix
(truth: fixed). Both without symbol table. For a flaw of another system the truth is "not in this program" for both. No vendor
program is used. One Go version per call, so calls can run side by side. Ends with an error if an answer is wrong or missing.

OUT.tsv: Go version, CVE, truth, answer with its reason."""
import collections
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from reference import ENV, L, database, fix_of, parts, question, sh, tree, variants  # noqa: E402

RIGHT = {'fixed': 'FIXED', 'vulnerable': 'VULNERABLE', 'not in this program': 'NOT-IN-PROGRAM'}


class Workshop:
    """a folder in which one small program is built again and again"""

    def __init__(self, version):
        self.goroot = f'{L}/tc/go{version}'
        self.folder = tempfile.mkdtemp(prefix='selfcheck-', dir=L)
        shutil.copy(HERE + '/main.go.txt', self.folder + '/main.go')
        with open(self.folder + '/go.mod', 'w') as file:
            file.write('module selfcheck\n\ngo 1.18\n')

    def program(self, name, overlay=''):
        """path of the program, or '' if it does not compile"""
        env = dict(ENV, GOROOT=self.goroot, GOOS='linux', GOARCH='amd64', CGO_ENABLED='0', GOAMD64='v1')
        path = f'{self.folder}/{name}'
        args = [self.goroot + '/bin/go', 'build', '-trimpath', '-ldflags=-s -w', '-o', path]
        done = sh(args + (['-overlay', overlay] if overlay else []) + ['.'], env=env, cwd=self.folder)
        return '' if done.returncode else path

    def ask(self, tool, path, cve, contexts, packages):
        name = f'{self.folder}/question.json'
        with open(name, 'w') as file:
            json.dump(question(cve, contexts, packages), file)
        return ' '.join(sh([tool, self.goroot, name, path], env=ENV).stdout.split())[:3000]


def cves_of_the_table():
    with open(os.path.dirname(HERE) + '/claims.tsv') as file:
        return sorted({line.split('\t')[3] for line in file} - {'cve', 'CVE-2024-10220'})


def main(tool, out, version, only):
    shop, count, wrong = Workshop(version), collections.Counter(), []
    plain = shop.program('plain')
    if not plain:
        sys.exit('the program does not compile')
    with open(out, 'w') as file:
        for cve in only or cves_of_the_table():
            _, fix = fix_of(version, cve)
            overlay = tree(version, [c[0] for c in fix])[0] if fix and any(parts(c[0]) for c in fix) else None
            fixed = shop.program('fixed', overlay) if overlay else ''
            if not fixed:
                file.write(f'{version}\t{cve}\t-\tno reference: the fix does not apply to this version, or does not compile\n')
                count['no reference'] += 1
                continue
            systems = database(cve)[0]
            contexts, packages, log = variants(version, cve, {})
            for path, truth in ((plain, 'vulnerable'), (fixed, 'fixed')):
                if systems and 'linux' not in systems:
                    truth = 'not in this program'
                answer = shop.ask(tool, path, cve, contexts, packages)
                word = answer.split(' ')[0]
                kind = 'right' if word == RIGHT[truth] else 'cannot tell' if word == 'CANNOT-TELL' else 'wrong'
                count[kind] += 1
                if kind == 'wrong':
                    wrong.append(f'{cve} is {truth}: {answer[:300]}')
                file.write(f'{version}\t{cve}\t{truth}\t{answer}\t{log[-1] if log else ""}\n')
            file.flush()
    shutil.rmtree(shop.folder)
    print(version, dict(count))
    if wrong:
        sys.exit('\n'.join(['wrong answers:'] + wrong))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:])
