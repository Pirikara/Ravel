"""Check identical claims and missing evidence across producer adapters."""
import json
from pathlib import Path
import tempfile
import unittest

import compare_benchmark as compare
from test_benchmark_corpus import case_for, package
from test_compare_benchmark import syft, trivy


class CommonProjectionTests(unittest.TestCase):
    def fixture(self, filename, text, family, name, version):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        path = home / 'input' / filename
        path.parent.mkdir()
        path.write_text(text)
        case = case_for([{'id': 'p', 'name': name, 'version': version}],
                        family=family, lifecycle='resolved-declaration')
        case['home'] = home
        case['descriptor'] = {'target': {'layout': 'project', 'directory': 'input',
                                         'files': [{'path': 'input/'+filename,
                                                    'sha256': compare.corpus.digest(path)}]}}
        return case

    def test_same_platform_proof_and_wrong_release_for_each_producer(self):
        text = 'GEM\n  specs:\n    sample (2.0.0-x86_64-linux)\n\nPLATFORMS\n  x86_64-linux\n'
        case = self.fixture('Gemfile.lock', text, 'gem', 'sample', '2.0.0')
        for version, state in [('2.0.0-x86_64-linux', 'exact'), ('3.0.0-x86_64-linux', 'mismatch'),
                               ('2.0.0-other', 'mismatch')]:
            item = package('p', 'sample', version, 'gem', 'bundler-lock')
            docs = {'ravel': {'schemaVersion': '0.1', 'components': [item], 'edges': []},
                    'syft': syft(dict(item, type='gem')),
                    'trivy': trivy({**item, 'bom-ref': 'p', 'type': 'library'})}
            for tool, doc in docs.items():
                with self.subTest(tool=tool, version=version):
                    result, _ = compare.adapt_output(tool, doc, case)
                    self.assertEqual(result['coordinate_state'], state)
                    if state == 'exact':
                        self.assertEqual(result['records'][0]['evidence']['reported_version'], version)
                    self.assertEqual(item['version'], version)

    def test_no_gem_version_repair_without_matching_lock_proof(self):
        spec = 'GEM\n  specs:\n    sample (2.0.0-x86_64-linux)\n'
        case = self.fixture('Gemfile.lock', spec+'PLATFORMS\n  ruby\n', 'gem', 'sample', '2.0.0')
        self.assertEqual(compare.bundler_releases(case), {})
        (case['home']/'input/Gemfile.lock').write_text(spec+'PLATFORMS\n  x86_64-linux\n')
        with self.assertRaises(compare.corpus.CorpusError):
            compare.bundler_releases(case)

    def test_npm_root_requires_exact_path_and_no_colliding_dependency(self):
        root = {'name': 'app', 'version': '1.0.0'}
        for packages, path, state in [
                ({'': root}, '/package-lock.json', 'exact'),
                ({'': root}, '/other/package-lock.json', 'mismatch'),
                ({'': root, 'node_modules/app': {'version': '1.0.0'}}, '/package-lock.json', 'mismatch'),
                ({'': root, 'node_modules/alias': root}, '/package-lock.json', 'mismatch')]:
            case = self.fixture('package-lock.json', json.dumps({'packages': packages}), 'npm', 'leaf', '1')
            item = dict(root, id='app', type='npm', locations=[{'path': path}])
            result, _ = compare.adapt_output('syft', syft(item, dict(id='leaf', type='npm', name='leaf', version='1')), case)
            self.assertEqual(result['coordinate_state'], state)

    def test_missing_packages_cannot_prove_an_empty_graph_or_absent_origins(self):
        case = case_for([{'id': 'p', 'name': 'leaf', 'version': '1', 'declared_origins': []}],
                        metrics=['dependency_edges', 'root_dependencies', 'declared_origins'],
                        family='npm', lifecycle='resolved-declaration')
        case['expected']['populations'][0].update(dependencies=[], root_dependencies=[])
        docs = {'ravel': {'schemaVersion': '0.1', 'components': [], 'edges': []},
                'syft': dict(syft(), artifactRelationships=[]), 'trivy': dict(trivy(), dependencies=[])}
        for tool, doc in docs.items():
            coords, pops = compare.adapt_output(tool, doc, case)
            self.assertEqual(coords['coordinate_state'], 'mismatch')
            self.assertEqual({v['state'] for v in pops[0]['relations'].values()}, {'scope_unresolved'})
            self.assertEqual(pops[0]['origins']['declared_origins']['state'],
                             'unsupported' if tool == 'trivy' else 'scope_unresolved')
        docs['ravel']['components'].append(package('p', 'leaf', '1', 'npm', 'npm-lock'))
        _, pops = compare.adapt_output('ravel', docs['ravel'], case)
        self.assertEqual({v['state'] for v in pops[0]['relations'].values()}, {'exact'})
        self.assertEqual(pops[0]['origins']['declared_origins']['state'], 'exact')

    def test_unknown_sentinel_requires_native_and_unique_input_evidence(self):
        for family, filename, reader, typ in [
                ('swift', 'Package.resolved', 'swift-package-manager-cataloger', 'swift-package-manager-lock-entry'),
                ('pypi', 'Pipfile.lock', 'python-package-cataloger', 'python-pipfile-lock-entry')]:
            for scenario in ['omitted', 'literal', 'ambiguous', 'wrong-file', 'versioned-purl', 'wrong-reader']:
                with self.subTest(family=family, scenario=scenario):
                    version = {'version': 'UNKNOWN'} if scenario == 'literal' else {}
                    if family == 'swift':
                        pin = {'package': 'Sample', 'state': {'revision': 'abc', **version}}
                        lock = {'object': {'pins': [pin] * (2 if scenario == 'ambiguous' else 1)}}
                    else:
                        lock = {'default': {'Sample_Pkg': {'git': 'https://example.invalid/sample', **version}}}
                        if scenario == 'ambiguous':
                            lock['develop'] = {'sample.pkg': {'version': '==1.0'}}
                    name = 'Sample' if family == 'swift' else 'sample-pkg'
                    case = self.fixture(filename, json.dumps(lock), family, name, None)
                    doc = syft({'id': 'p', 'name': name, 'version': 'UNKNOWN',
                                'foundBy': 'other' if scenario == 'wrong-reader' else reader,
                                'purl': 'pkg:'+family+'/'+name+('@1' if scenario == 'versioned-purl' else ''),
                                'locations': [{'path': '/other' if scenario == 'wrong-file' else '/'+filename}],
                                'metadataType': typ, 'metadata': {'revision': 'abc'}})
                    c, _ = compare.adapt_output('syft', doc, case)
                    self.assertEqual(c['coordinate_state'], 'exact' if scenario == 'omitted' else 'mismatch')
                    if scenario == 'omitted':
                        self.assertEqual(c['records'][0]['evidence']['reported_version'], 'UNKNOWN')

    def test_controls_reject_constant_or_order_dependent_scoring(self):
        from unittest.mock import patch
        case = self.fixture('Gemfile.lock', '', 'gem', 'sample', '1')
        doc = syft({'id': 'a', 'name': 'sample', 'version': '1', 'type': 'gem'})
        c, ps = compare.adapt_output('syft', doc, case)
        self.assertEqual(compare.audit_projection('syft', doc, case, c, ps), ['wrong_version'])
        self.assertEqual(case['expected']['populations'][0]['packages'][0]['version'], '1')
        with patch.object(compare, 'adapt_output', return_value=(c, ps)):
            with self.assertRaisesRegex(compare.corpus.CorpusError, 'incorrect reference version'):
                compare.audit_projection('syft', doc, case, c, ps)
        doc['artifacts'].append(dict(doc['artifacts'][0], id='b'))
        with patch.object(compare, 'adapt_output', return_value=(c, [])):
            with self.assertRaisesRegex(compare.corpus.CorpusError, 'order-dependent'):
                compare.audit_projection('syft', doc, case, c, ps)
        self.assertEqual([a['id'] for a in doc['artifacts']], ['a', 'b'])

    def test_java_platform_and_unlisted_suffix(self):
        text = 'GEM\n  specs:\n    sample (1.0-java)\n\nPLATFORMS\n  '
        doc = syft({'id': 'p', 'type': 'gem', 'name': 'sample', 'version': '1.0-java'})
        for listed, want in [('java', 'exact'), ('ruby', 'mismatch')]:
            case = self.fixture('Gemfile.lock', text+listed+'\n', 'gem', 'sample', '1.0')
            coordinates, _ = compare.adapt_output('syft', doc, case)
            self.assertEqual(coordinates['coordinate_state'], want)
