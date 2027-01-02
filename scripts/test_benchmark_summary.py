"""Check that summaries distinguish passing scans from missed test edits."""
import json
from pathlib import Path
import tempfile
import unittest

import benchmark_effectiveness as analysis
import benchmark_faults
import benchmark_summary as report
import check_graph_seeds


class SummaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def measurements(self, expanded):
        for test, label in report.MODES.items():
            size = 4 if expanded and label != 'Go' else 3
            (self.root/(test+'.json')).write_text(json.dumps({'graphs': 12, 'packages': size}))
        (self.root/'TestExportOracle.json').write_text(json.dumps({'assignments': 64, 'orders': 2}))
        if expanded:
            edits = [name for name, *_ in check_graph_seeds.model_edits()]
            (self.root/'edits.json').write_text(json.dumps(edits))

    def test_regular_counts_come_from_completed_tests_and_tables(self):
        self.measurements(False)
        for name in ('reach3', 'reach4', 'export2'):
            (self.root/(name+'.hex')).write_text('01 02\n'+'0'*64+'\n')
        graphs = report.load_graphs(self.root, expanded=False)
        text = '\n'.join(report.regular_report(graphs, self.root))
        self.assertIn(f"All {12*len(report.MODES):,} inputs passed", text)
        self.assertIn('128 reachability checks', text)
        self.assertNotIn('regeneration succeeded', text)
        self.assertIn('for 256 outputs', text)
        self.assertNotIn('Generated fault checks', text)
        (self.root/'TestGoSelection.json').unlink()
        with self.assertRaises(ValueError):
            report.load_graphs(self.root, expanded=False)

    def test_incomplete_or_wrong_run_rejected(self):
        self.measurements(True)
        with self.assertRaises(ValueError):
            report.load_graphs(self.root, expanded=False)
        path = self.root/'edits.json'
        edits = json.loads(path.read_text())
        edits[-1] = edits[0]
        path.write_text(json.dumps(edits))
        with self.assertRaises(ValueError):
            report.load_graphs(self.root, expanded=True)

    def test_missed_edit_has_a_name_and_evidence(self):
        self.assertEqual(set(report.EDIT_LABELS), set(benchmark_faults.FAULTS))
        self.measurements(True)
        graphs = report.load_graphs(self.root, expanded=True)
        source = {'state': 'completed', 'baseline': [{'id': 'a'}], 'faults': []}
        for name, ordinary, diagnostics in [
            ('pnpm-dev-scope', ['a'], []), ('npm-direct-only', [], ['a']), ('bun-silent-orphans', [], [])
        ]:
            source['faults'].append({'id': name, 'mode': 'test', 'state': 'detected' if ordinary else 'survived',
                                     'cases': [{'failed_metrics': []}], 'killed_by': ordinary,
                                     'diagnostic_checks': 1, 'diagnostic_mismatches': diagnostics,
                                     'inventory_mismatches': [], 'inventory_differences': {}})
        summary = analysis.mutation_summary(source)
        text = '\n'.join(report.mutation_overview(summary, graphs) + analysis.mutation_report(summary))
        self.assertIn('1 / 3 faults detected', text)
        self.assertIn('2 / 3 faults detected', text)
        self.assertIn('bun-silent-orphans', text)
        self.assertIn('The generated tests detected this fault', text)
        self.assertIn('0 / 1 | 0 / 1 | 0 / 1 | **Missed**', text)
        self.assertNotIn('The generated tests detected this fault', '\n'.join(report.mutation_overview(summary)))
        summary['faults'][-1]['id'] = 'classic-dev-scope'
        self.assertNotIn('The generated tests detected this fault', '\n'.join(report.mutation_overview(summary, graphs)))

    def test_inventory_witness_does_not_count_as_a_native_or_diagnostic_detection(self):
        fault = {'id': 'nuget-unlinked-project', 'mode': 'test', 'state': 'survived',
                 'cases': [{'failed_metrics': []}], 'killed_by': [], 'diagnostic_checks': 0,
                 'diagnostic_mismatches': [], 'inventory_mismatches': ['x'],
                 'inventory_differences': {'x': [{'extra': [['child', None]]}]}}
        summary = analysis.mutation_summary({'state': 'completed', 'baseline': [{}], 'faults': [fault]})
        self.assertEqual((summary['detected'], summary['with_diagnostics'], summary['combined_detected']), (0, 0, 1))
        self.assertEqual(summary['minimum_combined_witnesses'], ['x'])
        text = '\n'.join(report.mutation_overview(summary) + analysis.mutation_report(summary))
        self.assertIn('0 / 1 | 1 / 1 | Not checked | Detected by whole-input checks', text)
        self.assertNotIn('**Missed**', text)
        fault['killed_by'] = ['x']
        self.assertEqual(analysis.mutation_summary({'state': 'completed', 'faults': [fault]})['combined_detected'], 1)

    def test_comparison_only_does_not_claim_zero_detections(self):
        self.assertEqual(analysis.mutation_exit_code({'state': 'not_run'}), 0)
        self.assertEqual(analysis.mutation_exit_code({'state': 'invalid_experiment'}), 2)
        text = '\n'.join(report.mutation_overview({'state': 'not_run'}))
        self.assertIn('did not test detection of injected faults', text)
        self.assertNotIn('0 / 0', text)
        self.assertNotIn('passed', text)

    def test_required_detection_cannot_be_replaced_by_an_experimental_one(self):
        self.assertTrue(analysis.REQUIRED_DETECTIONS <= benchmark_faults.FAULTS.keys())
        self.measurements(True)
        graphs = report.load_graphs(self.root, expanded=True)
        rows = [dict(id=name, mode='test', state='survived', cases=[{'failed_metrics': []}],
                     killed_by=[], diagnostic_checks=1, diagnostic_mismatches=['x'],
                     inventory_mismatches=[], inventory_differences={})
                for name in sorted(analysis.REQUIRED_DETECTIONS)]
        source = {'state': 'completed', 'faults': rows}
        summary = analysis.mutation_summary(source)
        self.assertEqual(analysis.mutation_exit_code(summary), 0)
        self.assertEqual(summary['faults'][0]['detected_by'], ['diagnostic'])
        self.assertIn('45 distinct fault IDs in total', '\n'.join(report.mutation_overview(summary, graphs)))
        rows.append(dict(rows[0], id='experiment', diagnostic_mismatches=[]))
        self.assertEqual(analysis.mutation_exit_code(analysis.mutation_summary(source)), 0)
        rows[0]['diagnostic_mismatches'] = []
        rows[-1]['inventory_mismatches'] = ['x']
        changed = analysis.mutation_summary(source)
        self.assertEqual(summary['combined_detected'], changed['combined_detected'])
        self.assertEqual(changed['missing_required_detections'], [rows[0]['id']])
        self.assertEqual(analysis.mutation_exit_code(changed), 1)
        self.assertIn('Regression check failed', '\n'.join(report.mutation_overview(changed, graphs)))
        rows.pop(0)
        self.assertEqual(analysis.mutation_exit_code(analysis.mutation_summary(source)), 1)
