#!/usr/bin/env python3
"""score.py RUN.tsv [...]: hold the tool's answers against the truth table, by the rules in docs/EKSD-PLAN.md. Part of the judge.

The table is claims.tsv, or the file in the environment variable CLAIMS. The runs must have one answer for every program in
programs.tsv and every CVE of its group. A missing, doubled or unknown answer is an error: the score would look better than it
is. With --partial, groups without any answer are left out, and the first line says that this is no result."""
import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MEANING = {
    'FIXED': 'fixed', 'VULNERABLE': 'vulnerable', 'CANNOT-TELL': 'cannot tell', 'NO-REFERENCE': 'cannot tell',
    'NOT-IN-PROGRAM': 'not in this program', 'NO-LINUX-CODE': 'not in this program',
}
Row = collections.namedtuple('Row', 'kind group go cve truth applicable why programs functions')
Answer = collections.namedtuple('Answer', 'word text')


def lines_of(path):
    with open(path) as file:
        return file.read().splitlines()


def table(path):
    return [Row(*(line.split('\t') + [''] * 9)[:9]) for line in lines_of(path)[1:]]


def programs():
    """group -> names of its programs"""
    found = collections.defaultdict(set)
    for line in lines_of(HERE + '/programs.tsv')[1:]:
        group, name = line.split('\t')[:2]
        found[group].add(name)
    return found


def read_runs(paths, errors):
    """(group, cve) -> program -> Answer"""
    found = collections.defaultdict(dict)
    for path in paths:
        for number, line in enumerate(lines_of(path), 1):
            cells = line.split('\t')
            if len(cells) != 6:
                errors.append(f'{path}:{number}: {len(cells)} cells instead of 6')
                continue
            group, program, cve, word, log, text = cells
            if word not in MEANING:
                errors.append(f'{path}:{number}: {group} {program} {cve}: no answer but {word} {text[:200]}')
            if program in found[group, cve]:
                errors.append(f'{path}:{number}: a second answer for {group} {program} {cve}')
            found[group, cve][program] = Answer(word, f'{log} {text}')
    return found


def check_complete(rows, runs, members, partial, errors):
    asked = {group for group, _ in runs}
    known = {(row.group, row.cve) for row in rows}
    for group, cve in runs:
        if (group, cve) not in known:
            errors.append(f'{group} {cve} is not in the truth table')
    for row in rows:
        if partial and row.group not in asked:
            continue
        if not members[row.group]:
            errors.append(f'{row.group} has no program in programs.tsv')
        have = set(runs.get((row.group, row.cve), {}))
        for name in sorted(members[row.group] - have):
            errors.append(f'no answer for {row.group} {name} {row.cve}')
        for name in sorted(have - members[row.group]):
            errors.append(f'{row.group} {name} is not in programs.tsv')


def wrong(row, program, said):
    """why an answer contradicts the truth, or ''"""
    inside = program in row.programs.split(',')
    if said == 'cannot tell':
        return ''
    if row.kind == 'own':  # Go itself has the fix
        return 'Go itself has this fix' if said == 'vulnerable' or said == 'not in this program' and inside else ''
    if row.truth == 'partly' and 'only on' not in row.why:  # a part of the fix, or one of two copies
        return 'only a part is fixed: ' + row.why if said == 'fixed' or said == 'not in this program' and inside else ''
    if row.applicable == 'yes' and inside:
        return '' if said == row.truth else 'the truth is ' + row.truth
    return 'the flawed code is not in the program: ' + row.why if said in ('fixed', 'vulnerable') else ''


def score(rows, runs):
    """prints the numbers, returns the wrong answers"""
    bad, counted = [], []
    for row in rows:
        answers = runs.get((row.group, row.cve))
        if answers is None:
            continue
        for program, answer in sorted(answers.items()):
            why = wrong(row, program, MEANING.get(answer.word, 'cannot tell'))
            if why:
                bad.append((row.group, program, row.cve, answer.word, why, answer.text[:300]))
        if row.applicable == 'yes' and row.truth in ('fixed', 'vulnerable'):
            counted.append((row, {MEANING.get(answers[p].word, 'cannot tell') for p in row.programs.split(',') if p in answers}))
    confirmed = collections.defaultdict(list)
    for row, said in counted:
        if row.truth == 'fixed':
            confirmed[row.cve].append(said == {'fixed'})
    claims = [ok for group in confirmed.values() for ok in group]
    most = sorted(cve for cve, oks in confirmed.items() if sum(oks) * 2 > len(oks))
    print(f'claims confirmed: {sum(claims)} of {len(claims)}')
    print(f'CVEs confirmed (more than half of their groups): {len(most)} of {len(confirmed)}; not: {" ".join(sorted(set(confirmed) - set(most)))}')
    for kind in ('before', 'never', 'patch'):
        of = [said == {'vulnerable'} for row, said in counted if row.truth == 'vulnerable' and row.kind == kind]
        print(f'controls "{kind}" called vulnerable: {sum(of)} of {len(of)}')
    print(f'wrong answers: {len(bad)}')
    for row in bad:
        print('  WRONG', *row, sep='\t')
    return bad


def details(rows, runs):
    print('group\tcve\ttruth\tapplicable\tanswers\treason')
    for row in rows:
        answers = runs.get((row.group, row.cve))
        if answers is None:
            continue
        said = sorted({MEANING.get(a.word, a.word) for a in answers.values()})
        print(row.group, row.cve, f'{row.truth} ({row.kind})', row.applicable, ' | '.join(said), sorted(answers.items())[0][1].text[:300], sep='\t')


def with_first_mistake(rows):
    """The first truth table called CVE-2023-45288 already fixed in four Go versions. It was corrected after the first results
    (docs/EKSD-PLAN.md), so the score with the mistake left in stays visible."""
    why = 'the fix, or most of it, is already in the official source'
    return [r._replace(applicable='no', why=why) if r.kind == 'never' and r.cve == 'CVE-2023-45288' else r for r in rows]


def main(args):
    partial = '--partial' in args
    paths = [a for a in args if a != '--partial']
    rows, errors = table(os.path.join(HERE, os.environ.get('CLAIMS', 'claims.tsv'))), []
    runs = read_runs(paths, errors)
    check_complete(rows, runs, programs(), partial, errors)
    if not runs:
        errors.append('there are no answers at all')
    if partial:
        print('NOT A RESULT: only some groups were asked')
    details(rows, runs)
    print()
    score(rows, runs)
    print('\nwith the first mistake of the truth table left in (CVE-2023-45288):')
    score(with_first_mistake(rows), runs)
    print(f'\nerrors: {len(errors)}')
    for e in errors:
        print('  ERROR', e, sep='\t')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
