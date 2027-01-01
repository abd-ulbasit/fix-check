"""Tests for govulncheck.py: python3 lab/eksd/test_govulncheck.py"""
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import govulncheck as g  # noqa: E402
from score import Row  # noqa: E402

OUTPUT = '''{"config": {"scanner_version": "v1"}}
{"SBOM": {"go_version": "go1.19.13", "modules": [{"path": "stdlib", "version": "v1.19.13"}, {"path": "example.com/main"}]}}
{
  "osv": {"id": "GO-1", "aliases": ["CVE-1", "GHSA-1"]}
}
{"osv": {"id": "GO-2", "aliases": ["CVE-2"]}}
{"finding": {"osv": "GO-1", "fixed_version": "v1.20.0", "trace": [{"module": "stdlib", "version": "v1.19.13"}]}}
{"finding": {"osv": "GO-1", "fixed_version": "v1.20.0", "trace": [{"module": "stdlib", "package": "net/http", "function": "Get"}]}}
'''


def row(cve, truth, programs='a', kind='patch', applicable='yes', group='g'):
    return Row(kind, group, '1.19.13', cve, truth, applicable, '', programs, '')


def score(rows, runs):
    with contextlib.redirect_stdout(io.StringIO()):
        return {k: tuple(v) for k, v in g.score(rows, runs, {'g': {'a', 'b'}}).items()}


class Test(unittest.TestCase):
    def test_reads_the_output(self):
        line = g.short('g', 'a', OUTPUT)
        self.assertEqual(line['config'], {'scanner_version': 'v1'})
        self.assertEqual(line['modules'], {'stdlib': 'v1.19.13', 'example.com/main': ''})
        self.assertEqual(line['findings'], {'GO-1': {'module': 'stdlib', 'version': 'v1.19.13', 'fixed': 'v1.20.0', 'level': 'function', 'functions': 1}})
        self.assertEqual(g.reported(line), {'CVE-1': 'function', 'GHSA-1': 'function'})  # CVE-2 was looked at, not found
        json.dumps(line)

    def test_no_configuration_is_an_error(self):
        with self.assertRaises(SystemExit):
            g.short('g', 'a', '{"osv": {"id": "GO-1"}}')

    def test_claims_and_controls(self):
        runs = {('g', 'a'): {'CVE-1': 'module'}, ('g', 'b'): {}}
        self.assertEqual(score([row('CVE-1', 'fixed')], runs), {'claim (Go)': (0, 1)})
        self.assertEqual(score([row('CVE-2', 'fixed')], runs), {'claim (Go)': (1, 1)})
        self.assertEqual(score([row('CVE-1', 'vulnerable')], runs), {'control (Go)': (1, 1)})
        self.assertEqual(score([row('CVE-2', 'vulnerable')], runs), {'control (Go)': (0, 1)})

    def test_every_program_of_a_group_has_to_be_right(self):
        runs = {('g', 'a'): {'CVE-1': 'module'}, ('g', 'b'): {}}
        self.assertEqual(score([row('CVE-1', 'fixed', 'a,b')], runs), {'claim (Go)': (0, 1)})
        self.assertEqual(score([row('CVE-1', 'vulnerable', 'a,b')], runs), {'control (Go)': (0, 1)})
        self.assertEqual(score([row('CVE-1', 'fixed', 'b')], runs), {'claim (Go)': (1, 1)})

    def test_other_rows_are_apart(self):
        runs = {('g', 'a'): {}, ('g', 'b'): {}}
        rows = [row('CVE-1', 'fixed', '', 'own', 'no'), row('CVE-1', 'fixed', 'a', 'patch', 'no'), row('CVE-2024-10220', 'fixed')]
        self.assertEqual(score(rows, runs), {'Go itself has the fix': (1, 1), 'not counted': (1, 1), 'claim (Kubernetes)': (1, 1)})

    def test_a_missing_run_is_an_error(self):
        with self.assertRaises(SystemExit):
            score([row('CVE-1', 'fixed', 'b')], {('g', 'a'): {}})


if __name__ == '__main__':
    unittest.main()
