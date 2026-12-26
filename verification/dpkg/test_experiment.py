"""Scoring safeguards for collector edits and verifier reports."""
import json
from subprocess import CompletedProcess
import unittest

import baseline
import experiment as ex


class ExperimentTest(unittest.TestCase):
    def test_edits(self):
        source = ex.COLLECTOR.read_text()
        edits = {ex.edit(source, seed) for seed in ex.SEEDS.values()}
        self.assertEqual(len(edits), len(ex.SEEDS))
        for seed in ex.SEEDS.values():
            self.assertIn(seed.trigger, set(ex.inputs()) | {'mixed'})
        seed = next(iter(ex.SEEDS.values()))
        for drift in ('', source+source):
            with self.assertRaises(ValueError):
                ex.edit(drift, seed)

    def test_wrong_trigger_required(self):
        doc = dict(case='mixed', tableRejected=True, reference=True, verifier=True)
        row = dict(label='plus-truncated', trigger='mixed', documents=[doc])
        self.assertEqual(ex.evaluate(row), [])
        self.assertTrue(ex.evaluate(dict(row, trigger='other')))
        for key in ['tableRejected', 'reference', 'verifier']:
            self.assertTrue(ex.evaluate(dict(row, documents=[dict(doc, **{key: False})])))

    def test_scan_error_does_not_count_through_parent(self):
        failed = ['TestSchema', 'TestSchema/dpkg']
        events = [dict(Test=failed[1], Output='scan failed: exit status 1')]
        self.assertEqual(ex.split_failures(events, failed), ([], [failed[1]]))
        failed.append('TestSchema/other')
        self.assertEqual(ex.split_failures(events, failed), ([failed[2]], [failed[1]]))

    def test_correct_control_required(self):
        doc = dict(case='mixed', tableRejected=False, reference=False, verifier=False)
        row = dict(label=ex.CONTROL, go=[], goScanErrors=[], fixed=[], documents=[doc])
        self.assertEqual(ex.evaluate(row), [])
        self.assertTrue(ex.evaluate(dict(row, documents=[dict(doc, verifier=True)])))
        self.assertTrue(ex.evaluate(dict(row, go=['TestDpkg'])))
        self.assertTrue(ex.evaluate(dict(row, goScanErrors=['TestDpkg'])))

    def test_report_must_bind_both_files(self):
        report = dict(input=dict(sha256=baseline.digest(b'input')), subject=dict(sha256=baseline.digest(b'doc')),
                      stage='formal', schemaVersion='2', profile=ex.PROFILE, diagnostics=[dict(code='installed_membership')],
                      status='mismatch', claims=[])

        def read(code=3, **change):
            proc = CompletedProcess([], code, json.dumps(dict(report, **change)))
            return ex.verdict(proc, b'input', b'doc', {'verified', 'mismatch'})

        self.assertEqual(read()['status'], 'mismatch')
        for change in [dict(input=report['subject']), dict(subject=report['input']),
                       dict(status='inconclusive'), dict(status='invalid_input'), dict(code=1),
                       dict(diagnostics=[]), dict(claims=[dict(dimension='purl', status='verified')])]:
            with self.assertRaises(ValueError):
                read(**change)
