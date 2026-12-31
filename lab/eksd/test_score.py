#!/usr/bin/env python3
"""Tests of score.py: every kind of mistake that it must find is planted here. Run: python3 -I lab/eksd/test_score.py"""
import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score  # noqa: E402

GROUPS = {'g1': {'a', 'b'}, 'g2': {'c'}}


def row(truth, applicable='yes', kind='patch', group='g1', cve='CVE-1', programs='a,b', why=''):
    return score.Row(kind, group, '1.20.14', cve, truth, applicable, why, programs, 'f')


def answers(group='g1', cve='CVE-1', **words):
    return {(group, cve): {p: score.Answer(w.replace('_', '-'), '') for p, w in words.items()}}


def bad(rows, runs):
    with contextlib.redirect_stdout(io.StringIO()):
        return [(x[1], x[3]) for x in score.score(rows, runs)]


class Wrong(unittest.TestCase):
    def test_vulnerable_called_fixed(self):
        self.assertEqual(bad([row('vulnerable')], answers(a='FIXED', b='VULNERABLE')), [('a', 'FIXED')])

    def test_fixed_called_vulnerable(self):
        self.assertEqual(bad([row('fixed')], answers(a='FIXED', b='VULNERABLE')), [('b', 'VULNERABLE')])

    def test_not_in_program_where_the_code_is(self):
        self.assertEqual(bad([row('fixed', programs='a')], answers(a='NOT_IN_PROGRAM', b='NOT_IN_PROGRAM')), [('a', 'NOT-IN-PROGRAM')])

    def test_definite_answer_where_the_code_is_not(self):
        self.assertEqual(bad([row('fixed', programs='a')], answers(a='FIXED', b='FIXED')), [('b', 'FIXED')])
        self.assertEqual(bad([row('fixed', 'no', programs='')], answers(a='CANNOT_TELL', b='VULNERABLE')), [('b', 'VULNERABLE')])

    def test_partly(self):
        half = row('partly', 'no', why='Go is patched, but a second copy is not')
        self.assertEqual(bad([half], answers(a='FIXED', b='VULNERABLE')), [('a', 'FIXED')])
        self.assertEqual(bad([half], answers(a='NOT_IN_PROGRAM', b='CANNOT_TELL')), [('a', 'NOT-IN-PROGRAM')])
        windows = row('partly', 'no', why='counts only on windows')
        self.assertEqual(bad([windows], answers(a='FIXED', b='NOT_IN_PROGRAM')), [('a', 'FIXED')])

    def test_go_itself_has_the_fix(self):
        self.assertEqual(bad([row('fixed', 'no', kind='own')], answers(a='FIXED', b='VULNERABLE')), [('b', 'VULNERABLE')])

    def test_cannot_tell_is_never_wrong(self):
        for truth in ('fixed', 'vulnerable', 'partly'):
            self.assertEqual(bad([row(truth)], answers(a='CANNOT_TELL', b='NO_REFERENCE')), [])


class Counted(unittest.TestCase):
    def numbers(self, rows, runs):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            score.score(rows, runs)
        return out.getvalue().splitlines()

    def test_all_programs_of_a_group_must_be_confirmed(self):
        self.assertEqual(self.numbers([row('fixed')], answers(a='FIXED', b='CANNOT_TELL'))[0], 'claims confirmed: 0 of 1')
        self.assertEqual(self.numbers([row('fixed')], answers(a='FIXED', b='FIXED'))[0], 'claims confirmed: 1 of 1')

    def test_half_of_the_groups_is_not_more_than_half(self):
        rows = [row('fixed'), row('fixed', group='g2', programs='c')]
        runs = answers(a='FIXED', b='FIXED') | answers('g2', c='CANNOT_TELL')
        self.assertTrue(self.numbers(rows, runs)[1].startswith('CVEs confirmed (more than half of their groups): 0 of 1'))

    def test_rows_that_do_not_apply_are_not_counted(self):
        self.assertEqual(self.numbers([row('fixed', 'no')], answers(a='CANNOT_TELL', b='CANNOT_TELL'))[0], 'claims confirmed: 0 of 0')


class Complete(unittest.TestCase):
    def errors(self, text, rows, partial=False):
        found = []
        with tempfile.NamedTemporaryFile('w', suffix='.tsv') as file:
            file.write(text)
            file.flush()
            runs = score.read_runs([file.name], found)
        score.check_complete(rows, runs, GROUPS, partial, found)
        return found

    def test_each_planted_mistake(self):
        rows = [row('fixed'), row('fixed', group='g2', programs='c')]
        a, b, c = ('\t'.join([g, p, 'CVE-1', 'FIXED', 'log', 'why']) + '\n' for g, p in (('g1', 'a'), ('g1', 'b'), ('g2', 'c')))
        self.assertEqual(self.errors(a + b + c, rows), [])
        self.assertEqual(self.errors(a + b, rows, partial=True), [])
        for name, text, want in (
                ('missing program', a + c, 'no answer for g1 b CVE-1'),
                ('missing group', a + b, 'no answer for g2 c CVE-1'),
                ('double', a + a + b + c, 'a second answer for g1 a CVE-1'),
                ('crash', a.replace('FIXED', 'CRASH') + b + c, 'no answer but CRASH'),
                ('new word', a.replace('FIXED', 'fixed') + b + c, 'no answer but fixed'),
                ('unknown CVE', a + b + c + c.replace('CVE-1', 'CVE-2'), 'g2 CVE-2 is not in the truth table'),
                ('unknown program', a + b + c + c.replace('\tc\t', '\td\t'), 'g2 d is not in programs.tsv'),
                ('cut line', a + b + c[:10], 'cells instead of 6')):
            with self.subTest(name):
                self.assertTrue(any(want in e for e in self.errors(text, rows)), self.errors(text, rows))


if __name__ == '__main__':
    unittest.main()
