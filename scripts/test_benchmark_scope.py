"""Keep the benchmark audit bound to the current product declaration."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BenchmarkScopeTests(unittest.TestCase):
    def test_every_supported_input_row_has_a_current_audit_entry(self):
        data = json.loads((ROOT/'docs/benchmark-scope.json').read_text())
        source = ROOT/data['source_document']
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), data['source_sha256'],
                         'Supported inputs changed: reassess docs/benchmark-scope.json')
        declared = []
        section = 'formats'
        for line in source.read_text().splitlines():
            if line == '### Installed systems and images':
                section = 'installed'
            if not line.startswith('| '):
                continue
            cells = [c.strip() for c in line.strip('|').split('|')]
            if cells[0] not in {'Ecosystem','Input','---'}:
                declared.append((section, cells[0], cells[1]))
        recorded = [(r['section'],r['label'],r['declared_input']) for r in data['rows']]
        self.assertEqual(recorded, declared)
        self.assertEqual(len({(r['section'],r['label']) for r in data['rows']}), len(recorded))
        self.assertRegex(data['corpus_commit'], r'^[0-9a-f]{40}$')
        for row in data['rows']:
            self.assertTrue(row['shared_scope'])
            self.assertTrue(row['missing_or_unasserted'])
            for cid in row['case_ids']:
                self.assertRegex(cid, r'^[a-z0-9]+(?:[.-][a-z0-9]+)*$')


if __name__ == '__main__':
    unittest.main()
