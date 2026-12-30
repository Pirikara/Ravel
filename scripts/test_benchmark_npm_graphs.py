"""Offline controls for the paired Arborist comparison."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import benchmark_npm_graphs as bench


class GraphComparison(unittest.TestCase):
    def setUp(self):
        self.raw = b'{"lockfileVersion":3}'
        self.manifest = b'{"overrides":{"@s/dep":{"leaf":"2"}}}'
        self.digest = 'sha256:' + bench.sha(self.raw)
        self.obs = dict(rows=[['node_modules/x', 'x', '1'], ['a/node_modules/x', 'x', '1']],
                        edges=[['', 'prod', 'node_modules/x'],
                               ['node_modules/x', 'peerOptional', 'a/node_modules/x']],
                        unmatched=[['', 'optional', 'unavailable', None]])

        def lock(location):
            return dict(collector='npm-lock', inputPath=bench.LOCK, inputDigest=self.digest,
                        pointer=bench.pointer(location))

        self.doc = dict(inputSnapshots=[dict(kind='npm-lock-file', path=bench.LOCK, digest=self.digest)],
                        components=[dict(id='one', name='x', version='1', evidence=[lock('node_modules/x')]),
                                    dict(id='two', name='x', version='1', evidence=[lock('a/node_modules/x')])],
                        edges=[{'from': 'root', 'to': 'one', 'kind': 'direct', 'evidence': lock('')},
                               {'from': 'one', 'to': 'two', 'kind': 'peer_requirement',
                                'condition': 'peer_requirement', 'evidence': lock('node_modules/x')}],
                        coverage=dict(issues=[]))

    def compare(self, manifest=None):
        return bench.compare_graph(self.obs, json.dumps(self.doc).encode(), self.raw, manifest)

    def test_distinct_occurrences(self):
        diff = self.compare()
        self.assertEqual(diff['matched'], 2)
        self.assertEqual(len(diff['unmatched']), 1)
        self.doc['edges'][0]['to'] = 'two'
        diff = self.compare()
        self.assertEqual(diff['reported'], diff['expected'])
        self.assertEqual(diff['matched'], 1)
        self.assertEqual(diff['extra'][0][1], '/packages/a~1node_modules~1x')
        self.assertEqual(diff['missing'][0][1], '/packages/node_modules~1x')

    def test_role_and_condition(self):
        for key, value in [('condition', ''), ('kind', 'depends_on')]:
            with self.subTest(key=key), patch.dict(self.doc['edges'][1], {key: value}):
                self.assertEqual(self.compare()['matched'], 1)

    def test_duplicate_request_and_duplicate_fact(self):
        self.obs['edges'].append(self.obs['edges'][0])
        self.assertEqual(self.compare()['expected'], 2)
        self.doc['edges'].append(self.doc['edges'][0])
        self.assertEqual(len(self.compare()['extra']), 1)

    def test_ambiguous_ids_or_pointers(self):
        first, second = self.doc['components']
        for key in ('id', 'evidence'):
            with self.subTest(key=key), patch.dict(second, {key: first[key]}), self.assertRaises(ValueError):
                self.compare()

    def test_evidence_is_bound_to_input_and_requester(self):
        edge = self.doc['edges'][1]
        with patch.dict(edge['evidence'], pointer='/packages/'), self.assertRaises(ValueError):
            self.compare()
        edge['evidence'] = dict(collector='npm-manifest', inputPath=bench.MANIFEST,
                                inputDigest='sha256:' + bench.sha(self.manifest), pointer='/overrides/@s~1dep/leaf')
        self.assertEqual(self.compare(self.manifest)['matched'], 2)
        for manifest in (None, self.manifest + b' '):
            with self.assertRaises(ValueError):
                self.compare(manifest)
        edge['evidence']['pointer'] = '/overrides/@s~1dep'
        with self.assertRaises(ValueError):
            self.compare(self.manifest)

    def test_each_reader_sees_only_the_selected_files(self):
        def read(cmd, cwd, **kwargs):
            self.assertEqual({f.name for f in cwd.iterdir()}, files)
            (cwd/'reader-output').touch()
            if cmd[0] == 'node':
                return json.dumps(dict(self.obs, npm='12', arborist='10', node='24')).encode()
            return json.dumps(self.doc).encode()

        with patch.object(bench.subprocess, 'check_output', side_effect=read):
            for manifest in (None, self.manifest):
                files = {bench.LOCK} if manifest is None else {bench.LOCK, bench.MANIFEST}
                with tempfile.TemporaryDirectory() as tmp:
                    result = bench.compare('ravel', 'npm', Path(tmp), self.raw, manifest)
                    self.assertEqual(result['status'], 'match')


class GraphSamples(unittest.TestCase):
    def test_frozen_groups(self):
        data = (bench.PILOT/'npm-graphs.json').read_bytes()
        groups = bench.samples(data)
        self.assertEqual({g: len(cases) for g, cases in groups.items()},
                         dict(pilot=11, additional=8, validation=5, holdout=5))
        for key, value in [('manifestSha256', 'invalid'), ('repository', groups['pilot'][0]['repository'])]:
            changed = json.loads(data)
            changed['validation'][0][key] = value
            with self.assertRaises(ValueError):
                bench.samples(json.dumps(changed))

    def test_bad_manifest_preserves_lock_result_and_denominator(self):
        raw = b'{"lockfileVersion":2}'
        case = dict(id='test', sha256=bench.sha(raw), manifestSha256=bench.sha(b'{}'))
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)/'test'
            project.mkdir()
            (project/bench.LOCK).write_bytes(raw)
            (project/bench.MANIFEST).write_bytes(b'changed')
            output = Path(tmp)/'results'
            argv = ['benchmark', __file__, '--npm-root', tmp, '--inputs', tmp, '--output', str(output)]
            with patch.object(sys, 'argv', argv), patch.object(bench, 'samples', return_value={'pilot': [case]}), \
                    patch.object(bench, 'compare', return_value=dict(status='match')) as compare, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(bench.main(), 1)
            compare.assert_called_once()
            self.assertIsNone(compare.call_args.args[-1])
            report = json.loads((output/'summary.json').read_bytes())
            self.assertFalse(report['complete'])
            self.assertEqual([r['status'] for r in report['rows']], ['match', 'failed'])
            self.assertIn('digest', report['rows'][1]['reason'])
            self.assertEqual(report['groups']['pilot/paired']['selected'], 1)
