"""Regression checks for the independent whole-inventory gate."""
import json
from pathlib import Path
import tempfile
import unittest

import benchmark_corpus as corpus
import benchmark_inventory as inventory
from test_benchmark_corpus import case_for, package


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.case = case_for([{'id': 'p', 'name': 'Leaf', 'version': '1.1.0'}],
                             family='nuget', lifecycle='resolved-declaration')
        self.case.update(home=self.home, descriptor_sha256='a'*64, descriptor={
            'category': 'authored-contract', 'id': 'case',
            'target': {'kind': 'files', 'directory': 'input', 'files': []}})
        self.resolved = package('p', 'Leaf', '1.1.0', 'nuget', 'nuget-lock', '/input/packages.lock.json')
        self.child = package('q', 'Leaf', '', 'nuget', 'nuget-project', '/input/lib/Child.csproj')
        self.doc = {'schemaVersion': '0.1', 'components': [self.resolved, self.child], 'edges': []}

    def test_unlinked_declaration_passes_native_restore_but_fails_whole_inventory(self):
        self.assertEqual(corpus.score_document(self.doc, self.case)[0]['status'], 'passed')
        diff = inventory.inventory_difference(self.doc, self.case)
        self.assertEqual(diff, [{'ecosystem': 'nuget', 'role': 'package',
                                 'missing': [], 'extra': [('leaf', None)]}])
        self.resolved['evidence'].extend(self.child['evidence'])
        self.doc['components'].pop()
        self.assertEqual(inventory.inventory_difference(self.doc, self.case), [])

    def test_union_keeps_a_distinct_legitimate_declaration(self):
        pop = self.case['expected']['populations'][0]
        self.case['expected']['populations'].append(
            dict(pop, id='declared', lifecycle='declared', packages=[dict(pop['packages'][0], version=None)]))
        self.assertEqual(inventory.inventory_difference(self.doc, self.case), [])
        self.doc['components'].pop()
        self.assertEqual(inventory.inventory_difference(self.doc, self.case)[0]['missing'], [('leaf', None)])

    def test_unclassified_is_an_error(self):
        self.child.update(evidence=[], purl='')
        with self.assertRaises(corpus.CorpusError):
            inventory.inventory_difference(self.doc, self.case)

    def test_only_selected_authored_package_cases_are_checked(self):
        results = {'metadata': {'corpus_commit': corpus.CORPUS_COMMIT},
                   'cases': [{'id': cid, 'status': 'passed'} for cid in ['case', 'image', 'runtime']]}
        (self.home/'case').mkdir()
        (self.home/'case'/'ravel.json').write_text(json.dumps(self.doc))
        results['cases'][0].update(descriptor_sha256='a'*64,
                                   scan={'stdout_sha256': corpus.digest(self.home/'case'/'ravel.json')})
        (self.home/'results.json').write_text(json.dumps(results))
        cases = [self.case, {'descriptor': {'id': 'image', 'category': 'observed-image'}},
                 {'descriptor': {'id': 'runtime', 'category': 'authored-contract'}, 'expected': {'populations': []}}]
        rows = inventory.check_results(cases, self.home)
        self.assertEqual([r['id'] for r in rows], ['case'])
        self.assertTrue(rows[0]['differences'])
        with self.assertRaises(corpus.CorpusError):
            inventory.check_results(cases[1:], self.home)
        updated_commit = 'b'*40
        results['metadata']['corpus_commit'] = updated_commit
        (self.home/'results.json').write_text(json.dumps(results))
        self.assertEqual(inventory.check_results(cases, self.home, updated_commit), rows)
        with self.assertRaisesRegex(corpus.CorpusError, 'incorrect corpus revision'):
            inventory.check_results(cases, self.home)
        (self.home/'case'/'ravel.json').write_text('{}')
        with self.assertRaisesRegex(corpus.CorpusError, 'changed fixture or saved output'):
            inventory.check_results(cases, self.home, updated_commit)
