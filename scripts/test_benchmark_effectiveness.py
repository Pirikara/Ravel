"""Negative checks for empirical claims, artifact integrity and subset constraints."""
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import benchmark_corpus as corpus
import benchmark_effectiveness as analysis
import benchmark_faults as faults
import check_graph_seeds


class EffectivenessTests(unittest.TestCase):
    def test_comparison_selects_the_corpus_from_the_measured_run(self):
        source, measured = 'a'*40, 'b'*40
        with tempfile.TemporaryDirectory() as td:
            artifact = Path(td)/'comparison.zip'
            data = {'metadata': {'ravel_commit': source, 'corpus_commit': measured}}
            with zipfile.ZipFile(artifact, 'w') as output:
                output.writestr('comparison-results/results.json', json.dumps(data))
            self.assertEqual(analysis.comparison_corpus_commit(artifact, source), measured)
            with self.assertRaisesRegex(corpus.CorpusError, 'artifact source mismatch'):
                analysis.comparison_corpus_commit(artifact, 'c'*40)
            data['metadata']['corpus_commit'] = 'main'
            with zipfile.ZipFile(artifact, 'w') as output:
                output.writestr('comparison-results/results.json', json.dumps(data))
            with self.assertRaisesRegex(corpus.CorpusError, 'full corpus commit SHA'):
                analysis.comparison_corpus_commit(artifact, source)

    def test_package_strata_follow_the_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for path, contents, expected in [
                ('gradle/dependency-locks/compileClasspath.lockfile', '', 'gradle-legacy-lock'),
                ('job.py.lock', '', 'uv-script'),
                ('job.pyw.lock', '', 'uv-script'),
                ('shard.lock', 'version: 1.0', 'shards-v1'),
                ('shard.lock', 'version: 2.0', 'shards-v2'),
                ('pixi.lock', 'version: 7', 'pixi-v7'),
                ('sample-1.tar.gz', '', 'sdist-artifact'), ('sample-1.tar.bz2', '', 'sdist-artifact'),
                ('submission.tgz', '', 'tgz-artifact'), ('submission.gem', '', 'gem-artifact'),
                ('.github/workflows/build.yaml', '', 'github-actions'),
                ('wp-content/plugins/sample.php', '', 'wordpress-plugin'),
                ('build.sbt.lock', '', 'sbt-lock'), ('dependency-tree.json', '', 'maven-tree'),
                ('conda-lock.yml', '', 'conda-lock'), ('Chart.lock', '', 'helm-lock'),
            ]:
                file = root/path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(contents)
                ref = {'path': path, 'sha256': corpus.digest(file)}
                case = {'home': root, 'descriptor': {'target': {'files': [ref]}}}
                self.assertEqual(analysis.format_stratum(case), expected)


    def test_runtime_only_contracts_and_observed_images_have_separate_counts(self):
        def fixture(case_id, category, populations, **expectations):
            return {'descriptor': {'id': case_id, 'category': category},
                    'expected': {'populations': populations, **expectations}}

        population = [{'id': 'packages'}]
        cases, excluded = analysis.package_comparison_cases([
            fixture('package', 'authored-contract', population),
            fixture('mixed', 'authored-contract', population, runtime_requirements=[]),
            fixture('runtime', 'authored-contract', [], runtime_requirements=[]),
            fixture('image', 'observed-image', population),
        ])
        self.assertEqual(set(cases), {'package', 'mixed'})
        self.assertEqual(excluded, {'observed_image': 1, 'runtime_only': 1})

    def test_configuration_memberships_keep_input_kind_and_names(self):
        case = {'expected':{'populations':[{'ecosystem':'maven','lifecycle':'resolved-declaration',
            'metrics':['configuration_memberships'],'packages':[],
            'configuration_memberships':[{'input':'input/buildscript-gradle.lockfile','configurations':['classpath']}]}]}}
        self.assertIn(('configuration','maven','buildscript-gradle.lockfile','classpath'),
                      analysis.feature_tokens(case))

    def test_subset_keeps_exceptions_pairs_and_fault_witnesses(self):
        coverage = {'exception': {'format'}, 'cheap': {'pair-a', 'fault'},
                    'b': {'pair-b'}, 'costly': {'pair-a', 'fault'}, 'c': {'pair-a'}}
        selected, required = analysis.greedy_subset(coverage, {'exception'},
            {'exception': 100, 'cheap': 1, 'b': 2, 'costly': 10, 'c': 1})
        self.assertIn('exception', selected)
        self.assertEqual(set().union(*(coverage[c] for c in selected)), required)
        self.assertTrue(any('fault' in coverage[c] for c in selected))
        self.assertNotIn('costly', selected)
        self.assertLess(len(selected), len(coverage))

    def test_selection_is_order_independent(self):
        coverage = {'z': {'a'}, 'a': {'a'}, 'b': {'b'}}
        first = analysis.greedy_subset(coverage, set(), {c: 1 for c in coverage})
        second = analysis.greedy_subset(dict(reversed(list(coverage.items()))), set(), {c: 1 for c in coverage})
        self.assertEqual(first, second)

    def test_same_inventory_does_not_hide_relation_or_adapter_differences(self):
        def pop(state):
            return [{'ecosystem': 'npm', 'lifecycle': 'resolved-declaration',
                     'coordinates': {'coordinate_state': 'exact', 'missing': [], 'extra': []},
                     'relations': {'dependency_edges': {'state': state, 'missing': [], 'extra': []}}}]
        self.assertNotEqual(analysis.outcome(pop('exact')), analysis.outcome(pop('mismatch')))
        self.assertNotEqual(analysis.outcome(pop('unsupported')), analysis.outcome(pop('exact')))

    def test_extra_and_missing_are_distinct_symptoms(self):
        p = {'ecosystem': 'npm', 'lifecycle': 'declared', 'coordinates': {'coordinate_state': 'mismatch', 'missing': [['a','1']], 'extra': []}}
        before = analysis.outcome([p]);p['coordinates'].update(missing=[], extra=[['b','1']])
        self.assertNotEqual(before, analysis.outcome([p]))

    def test_empty_and_positive_assertions_are_preserved(self):
        case = {'expected': {'populations': [{'ecosystem': 'npm', 'lifecycle': 'resolved-declaration',
                'metrics': ['dependency_edges', 'declared_origins'], 'dependencies': [],
                'packages': [{'id':'a','name':'a','version':'1','declared_origins': []},
                             {'id':'b','name':'b','version':'1','declared_origins': [{'kind':'download_url','url':'https://example.invalid/b'}]}]}]}}
        tokens = analysis.feature_tokens(case)
        self.assertIn(('polarity', 'npm', 'dependency_edges', 'empty'), tokens)
        self.assertIn(('polarity', 'npm', 'declared_origins', 'empty'), tokens)
        self.assertIn(('polarity', 'npm', 'declared_origins', 'nonempty'), tokens)

    def test_artifact_reader_does_not_extract_and_rejects_duplicate_names(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/'result.zip'
            with zipfile.ZipFile(path, 'w') as z:
                z.writestr('comparison-results/results.json', '{"schema_version":1}')
                z.writestr('../../outside', 'never extract')
            reader = analysis.Results(path)
            try:self.assertEqual(reader.json('results.json'), {'schema_version': 1})
            finally:reader.close()
            self.assertFalse((Path(td).parent/'outside').exists())
            with zipfile.ZipFile(path, 'a') as z:
                z.writestr('results.json', '{}')
            with self.assertRaises(corpus.CorpusError):analysis.Results(path)

    def test_duplicate_json_fields_are_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td);(p/'results.json').write_text('{"a":1,"a":2}')
            reader = analysis.Results(p)
            with self.assertRaises(corpus.CorpusError):reader.json('results.json')

    def test_invalid_or_other_corpus_fault_runs_are_not_scores(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td);(p/'results.json').write_text(json.dumps({'state': 'invalid_experiment'}))
            with self.assertRaises(corpus.CorpusError):analysis.source_fault_evidence(p, {}, '0'*64)


class SourceFaultTests(unittest.TestCase):
    def test_current_collector_seeds_still_apply(self):
        repo = Path(__file__).resolve().parents[1]
        seeds = dict(faults.FAULTS)
        seeds.update((name, seed) for name, seed, *_ in check_graph_seeds.model_edits())
        for name, seed in seeds.items():
            with self.subTest(seed=name):
                original = (repo/seed['file']).read_text()
                self.assertNotEqual(faults.apply_fault(original, seed), original)

    def test_diagnostics_preserve_orphan_multiplicity_and_direction(self):
        issue = {'code': 'unreachable_graph', 'name': 'lib'}
        doc = {'coverage': {'manager': 'npm', 'issues': [issue, issue]},
               'components': [{'id': x, 'name': 'lib'} for x in 'abcd'],
               'edges': [{'from': u, 'to': v} for u, v in
                         [('root', 'a'), ('a', 'b'), ('b', 'a'), ('c', 'b'), ('c', 'd'), ('d', 'c')]]}
        self.assertFalse(analysis.orphan_mismatch(doc))
        doc['coverage']['issues'].pop()
        self.assertTrue(analysis.orphan_mismatch(doc))
        doc['edges'].append({'from': 'b', 'to': 'c'})
        self.assertTrue(analysis.orphan_mismatch(doc))
        doc['coverage'] = {'manager': 'bun', 'issues': [dict(issue, name='workspace dependencies')]}
        self.assertFalse(analysis.orphan_mismatch(doc))
        doc['coverage']['manager'] = 'multi'
        self.assertIsNone(analysis.orphan_mismatch(doc))

    def test_bun_members_are_independent_roots(self):
        doc = {'coverage': {'manager': 'bun', 'issues': []},
               'components': [{'id': 'member', 'kind': 'application', 'name': 'member'},
                              {'id': 'leaf', 'kind': 'package', 'name': 'leaf'}],
               'edges': [{'from': 'member', 'to': 'leaf'}]}
        self.assertFalse(analysis.orphan_mismatch(doc))
        doc['edges'].clear()
        self.assertTrue(analysis.orphan_mismatch(doc))

    def test_invalid_graph_is_not_a_detection(self):
        for ids in [['a', 'a'], ['root'], ['a']]:
            doc = {'coverage': {'manager': 'bun', 'issues': []},
                   'components': [{'id': x, 'name': 'lib'} for x in ids],
                   'edges': [{'from': 'root', 'to': 'missing'}]}
            with self.assertRaises(corpus.CorpusError):
                analysis.orphan_mismatch(doc)

    def test_minimum_witnesses_beats_largest_first_and_excludes_survivors(self):
        # a detects four, but taking a first requires both b and c afterwards.
        seeds = [{'killed_by': list(ids), 'diagnostic_mismatches': [], 'inventory_mismatches': []}
                 for ids in ['ab', 'ab', 'ac', 'ac', 'b', '']]
        seeds.append({'killed_by': [], 'diagnostic_mismatches': ['c', 'd'], 'inventory_mismatches': []})
        self.assertEqual(analysis.minimum_witnesses(seeds), ['b', 'c'])
        self.assertEqual(analysis.minimum_witnesses([]), [])
        self.assertEqual(analysis.minimum_witnesses([seeds[-1]]), ['c'])

        seeds.append({'killed_by': [], 'diagnostic_mismatches': [], 'inventory_mismatches': ['e']})
        self.assertEqual(analysis.minimum_witnesses(seeds), ['b', 'c', 'e'])

    def test_nuget_regression_applies_to_both_restore_formats(self):
        seed = faults.FAULTS['nuget-unlinked-project']
        for name in ['packages.lock.json', 'obj/project.assets.json', 'Child.csproj']:
            case = {'descriptor': {'category': 'authored-contract', 'target': {'files': [{'path': name}]}},
                    'expected': {'populations': [{}]}}
            self.assertEqual(faults.eligible(case, seed), name != 'Child.csproj')

    def test_source_edits_must_match_once(self):
        seed = {'before': 'normal', 'after': 'wrong'}
        self.assertEqual(faults.apply_fault('use normal value', seed), 'use wrong value')
        for text in ['different', 'normal normal']:
            with self.assertRaises(corpus.CorpusError):faults.apply_fault(text, seed)

    def test_timeouts_and_adapter_errors_do_not_kill_mutants(self):
        for status, code in [('timeout', 124), ('adapter_error', 0), ('scan_error', 1), ('unsupported', 0)]:
            with self.assertRaises(corpus.CorpusError):
                faults.checked_row({'id':'test','status':status,'scan':{'exit':code}})
        with self.assertRaises(corpus.CorpusError):
            faults.checked_row({'id':'test','status':'mismatch','scan':{'exit':0}}, baseline=True)

    def test_source_faults_are_selected_by_input_not_expected_names(self):
        case = {'descriptor': {'category': 'authored-contract', 'target': {'files': [{'path':'input/pnpm-lock.yaml'}]}},
                'expected': {'populations': [{'packages': []}]}}
        self.assertTrue(faults.eligible(case, faults.FAULTS['pnpm-dev-scope']))
        self.assertFalse(faults.eligible(case, faults.FAULTS['classic-dev-scope']))
        case['expected']['populations'][0]['packages'] = [{'name':'anything'}]
        self.assertTrue(faults.eligible(case, faults.FAULTS['pnpm-dev-scope']))
        case['expected'] = {'populations': [], 'runtime_requirements': []}
        self.assertFalse(faults.eligible(case, faults.FAULTS['pnpm-dev-scope']))


if __name__ == '__main__':
    unittest.main()
