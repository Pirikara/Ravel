"""Keep producer adaptation, execution failures and coordinate differences separate."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import compare_benchmark as compare
from test_benchmark_corpus import case_for, package


def population(family='hex', version='1.0'):
    return case_for([{'id': 'a', 'name': 'example', 'version': version}], family=family)['expected']['populations'][0]


def syft(*items):
    return {'schema': {'version': '16.1.13'}, 'artifacts': list(items)}


def trivy(*items):
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'components': list(items)}


class AdapterTests(unittest.TestCase):
    def test_empty_valid_output_is_missing_and_invalid_schema_is_error(self):
        for adapter, empty in [(compare.adapt_syft, syft()), (compare.adapt_trivy, trivy())]:
            with self.subTest(adapter=adapter.__name__):
                self.assertEqual(adapter(empty, population())['coordinate_state'], 'mismatch')
                for invalid in [{}, {**empty, 'schema': {'version': 'next'}, 'specVersion': 'next'}]:
                    with self.assertRaises(compare.corpus.CorpusError):
                        adapter(invalid, population())

    def test_purl_package_identity_and_unexpected_coordinates_are_retained(self):
        record = {'name': 'app_alias', 'version': '1.0', 'type': 'hex', 'purl': 'pkg:hex/example@1.0'}
        self.assertEqual(compare.adapt_syft(syft(record), population())['coordinate_state'], 'exact')
        extra = {**record, 'name': 'other', 'purl': 'pkg:hex/other@1.0'}
        result = compare.adapt_syft(syft(record, extra), population())
        self.assertEqual(result['extra'], [('other', '1.0')])
        self.assertEqual(compare.identity('maven', 'leaf', '1.0', 'pkg:maven/org.example/leaf@1.0'),
                         ('org.example:leaf', '1.0'))
        self.assertEqual(compare.purl('pkg:npm/%40scope/leaf@1.0')[1], '@scope/leaf')

    def test_epoch_release_are_preserved_exactly_once(self):
        for version, release, epoch in [('1.0', '2', 3), ('1.0-2', '2', '3'), ('3:1.0-2', '2', 3)]:
            self.assertEqual(compare.identity('rpm', 'example', version, epoch=epoch, release=release),
                             ('example', '3:1.0-2'))
        self.assertEqual(compare.identity('rpm', 'example', '1.0-2', 'pkg:rpm/example@1.0-2?epoch=3'),
                         ('example', '3:1.0-2'))

    def test_unknown_rebar_sentinel_is_not_a_git_revision(self):
        record = {'name': 'example', 'version': 'UNKNOWN', 'type': 'hex',
                  'foundBy': 'erlang-rebar-lock-cataloger', 'metadata': {'version': ''}}
        result = compare.adapt_syft(syft(record), population(version=None))
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertTrue(result['normalization_notes'])
        for item in [{**record, 'version': 'a'*40}, {**record, 'foundBy': 'other-reader'}]:
            self.assertEqual(compare.adapt_syft(syft(item), population(version=None))['coordinate_state'], 'mismatch')

    def test_unclassified_output_cannot_pass(self):
        for adapter, doc in [(compare.adapt_syft, syft({'name': 'mystery', 'type': 'new-kind'})),
                             (compare.adapt_trivy, trivy({'name': 'mystery', 'type': 'library'}))]:
            self.assertEqual(adapter(doc, population())['coordinate_state'], 'scope_unresolved')

    def test_os_parent_does_not_hide_nested_packages(self):
        doc = trivy({'type': 'operating-system', 'name': 'scope', 'components': [
            {'type': 'library', 'name': 'example', 'version': '1.0', 'purl': 'pkg:hex/example@1.0'}]})
        self.assertEqual(compare.adapt_trivy(doc, population())['coordinate_state'], 'exact')
        with self.assertRaises(compare.corpus.CorpusError):
            compare.adapt_trivy(trivy({'type': 'file', 'components': {}}), population())

    def test_trivy_result_scope_is_not_a_package_but_unknown_application_is(self):
        scope = {'type': 'application', 'name': 'fixture.lock', 'properties': [
            {'name': 'aquasecurity:trivy:Class', 'value': 'lang-pkgs'},
            {'name': 'aquasecurity:trivy:Type', 'value': 'hex'}]}
        lib = {'type': 'library', 'name': 'example', 'version': '1.0', 'purl': 'pkg:hex/example@1.0'}
        result = compare.adapt_trivy(trivy(scope, lib), population())
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertTrue(result['normalization_notes'])
        self.assertEqual(compare.adapt_trivy(trivy({'type': 'application', 'name': 'mystery'}, lib),
                                           population())['coordinate_state'], 'scope_unresolved')

    def test_missing_rpm_purl_uses_recorded_digest_source_not_gold_ecosystem(self):
        item = {'type': 'library', 'name': 'example', 'version': '1.0', 'properties': [
            {'name': 'aquasecurity:trivy:SourcedDigest', 'value': 'rpm-sigmd5:md5:'+'a'*32}]}
        self.assertEqual(compare.adapt_trivy(trivy(item), population('rpm'))['coordinate_state'], 'exact')
        self.assertEqual(compare.adapt_trivy(trivy(item), population('hex'))['emitted'], 0)
        item['properties'][0]['value'] = 'unknown:md5:'+'a'*32
        self.assertEqual(compare.adapt_trivy(trivy(item), population('rpm'))['coordinate_state'], 'scope_unresolved')

    def test_ravel_coordinate_comparison_does_not_score_other_metrics(self):
        case = case_for([{'id': 'a', 'name': 'example', 'version': '1.0'}],
                        ['coordinate_recall', 'coordinate_precision', 'declared_origins'],
                        family='pypi', lifecycle='artifact')
        result = compare.adapt_ravel({'schemaVersion': '0.1', 'components': [
            package('p', 'example', collector='python-wheel')], 'edges': []}, case)
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertIn('declared_origins', result['unscored'])


class ExecutionTests(unittest.TestCase):
    def make_case(self, root):
        source = root/'input'
        source.mkdir()
        (source/'fixture.lock').write_text('first-party placeholder')
        case = case_for([{'id': 'a', 'name': 'example', 'version': '1.0'}], family='hex', lifecycle='resolved-declaration')
        case.update(home=root, descriptor_sha256='b'*64,
                    descriptor={'id': 'test-contract', 'category': 'authored-contract',
                                'target': {'kind': 'files', 'directory': 'input', 'files': [
                                    {'path': 'input/fixture.lock', 'sha256': compare.corpus.digest(source/'fixture.lock')}]}})
        return case

    def test_profiles_and_command_options_come_from_input_not_expected_names(self):
        with tempfile.TemporaryDirectory() as td:
            case = self.make_case(Path(td))
            case['descriptor']['target']['files'][0]['path'] = 'input/example.whl'
            case['expected']['populations'][0]['lifecycle'] = 'artifact'
            options = compare.profile(case)
            self.assertTrue(options['syft_nested'])
            self.assertIn('SYFT_PACKAGE_NESTED_ARCHIVE_MAX_MEMORY_BYTES=33554432',
                          compare.scan_arguments('syft', 'image', '/input', options))
            args = compare.scan_arguments('trivy', 'image', '/input', options)
            self.assertIn('rootfs', args)
            self.assertIn('cyclonedx', args)
            self.assertIn('--skip-java-db-update', args)
            self.assertNotIn('license', args)
            case['descriptor']['target']['files'][0]['path'] = 'input/example.rpm'
            args = compare.scan_arguments('trivy', 'image', '/input', compare.profile(case))
            self.assertIn('TRIVY_EXPERIMENTAL_RPM_ARCHIVE=true', args)
            self.assertIn('fs', args)
            case['expected']['populations'][0]['closed_world'] = False
            with self.assertRaises(compare.corpus.CorpusError):
                compare.profile(case)

    def test_cache_requires_exact_database_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            with self.assertRaises(compare.corpus.CorpusError):
                compare.verify_java_cache(cache)
            db = cache/'java-db'
            db.mkdir()
            (db/'trivy-java.db').write_bytes(b'test snapshot')
            digest = hashlib.sha256(b'test snapshot').hexdigest()
            (db/'metadata.json').write_text('{"Version":1}')
            self.assertEqual(compare.verify_java_cache(cache, digest)['database_sha256'], digest)
            with self.assertRaises(compare.corpus.CorpusError):
                compare.verify_java_cache(cache, '0'*64)
            (db/'metadata.json').write_text('{"Version":2}')
            with self.assertRaises(compare.corpus.CorpusError):
                compare.verify_java_cache(cache, digest)

    def test_same_materialization_bounded_offline_and_failed_scan_retained(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            case = self.make_case(root)
            commands, checkpoints = [], []
            row = {}

            def command(args, output, log, timeout, **kw):
                commands.append(args)
                log.write_text('test stderr')
                if 'syft-image' in args:
                    output.write_text('invalid')
                    return {'exit': 124}
                if 'trivy-image' in args:
                    output.write_text(json.dumps(trivy({'type': 'library', 'name': 'example',
                                                       'version': '1.0', 'purl': 'pkg:hex/example@1.0'})))
                else:
                    output.write_text(json.dumps({'schemaVersion': '0.1', 'components': [
                        package('p', 'example', family='hex', collector='mix-lock')], 'edges': []}))
                return {'exit': 0}

            with mock.patch.object(compare.corpus, 'command', side_effect=command):
                compare.run_case(case, {t: t+'-image' for t in ['ravel', 'syft', 'trivy']}, root/'cache',
                                 root/'output', 10, row=row,
                                 checkpoint=lambda: checkpoints.append(copy.deepcopy(row)))
            self.assertEqual(row['tools']['syft']['execution_state'], 'timeout')
            self.assertEqual(row['tools']['trivy']['coordinates']['coordinate_state'], 'exact')
            self.assertEqual(compare.exit_code([row]), 2)
            self.assertEqual(checkpoints[0]['tools']['ravel']['execution_state'], 'running')
            self.assertEqual(checkpoints[0]['tools']['trivy']['execution_state'], 'not_run')
            mounts = []
            for args in commands:
                self.assertEqual(args[args.index('--network')+1], 'none')
                self.assertEqual(args[args.index('--memory')+1], '1g')
                self.assertEqual(args[args.index('--memory-swap')+1], '1g')
                self.assertIn('--read-only', args)
                mounts.append(next(a for a in args if a.endswith(':/input:ro')))
            self.assertEqual(len(set(mounts)), 1)
            self.assertNotIn(str(case['home'])+':/input:ro', mounts)

    def test_exit_code_distinguishes_execution_and_ravel_regressions(self):
        row = {'state': 'completed', 'tools': {t: {'execution_state': 'completed',
               'coordinates': {'coordinate_state': 'exact' if t == 'ravel' else 'mismatch'}}
               for t in ['ravel', 'syft', 'trivy']}}
        self.assertEqual(compare.exit_code([row]), 0)
        row['tools']['ravel']['coordinates']['coordinate_state'] = 'mismatch'
        self.assertEqual(compare.exit_code([row]), 1)
        row['tools']['trivy']['execution_state'] = 'adapter_error'
        self.assertEqual(compare.exit_code([row]), 2)
        self.assertEqual(compare.exit_code([], 'setup error'), 2)


if __name__ == '__main__':
    unittest.main()
