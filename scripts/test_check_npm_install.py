"""Offline controls for the installed npm comparison. No registry or npm required."""
from copy import deepcopy
import unittest
from unittest.mock import patch

import check_npm_install as installs


class InstalledGraph(unittest.TestCase):
    def setUp(self):
        left = 'node_modules/left'
        first = left+'/node_modules/shared'
        second = 'node_modules/right/node_modules/shared'
        self.rows = [(left, 'left', '1.0.0'), (first, 'shared', '1.1.0'), (second, 'shared', '1.1.0')]
        self.actual = dict(rows=self.rows, edges=[(left, 'prod', first)])
        self.files = {}
        self.doc = dict(components=[], edges=[], coverage=dict(issues=[]))
        self.digest = 'sha256:'+'1'*64
        for ref, (path, name, version) in zip(('left', 'a', 'b'), self.rows, strict=True):
            self.files[path] = installs.encode(dict(name=name, version=version))
            evidence = dict(collector='node-package-json', method='installed-metadata',
                            inputPath=f'oci:{self.digest}!/app/{path}/package.json',
                            inputDigest='sha256:'+installs.sha(self.files[path]))
            self.doc['components'].append(dict(id=ref, name=name, version=version, evidence=[evidence]))
            self.doc['edges'].append({'from': 'root', 'to': ref, 'kind': 'installed', 'evidence': evidence})
        self.edge = {'from': 'left', 'to': 'a', 'kind': 'depends_on',
                     'evidence': dict(self.doc['components'][0]['evidence'][0], pointer='/dependencies/shared')}
        self.doc['edges'].append(self.edge)

    def check(self, omitted=()):
        installs.check_image(self.doc, self.actual, self.files, self.digest, omitted)

    def test_order_is_irrelevant_but_occurrences_are_not_interchangeable(self):
        self.doc['components'].reverse()
        self.doc['edges'].reverse()
        self.check()
        for change in [dict(to='b'), dict(condition='constraint=(^1.0.0)'),
                       dict(evidence=dict(self.edge['evidence'], pointer='/other'))]:
            with self.subTest(change=change), patch.dict(self.edge, change), self.assertRaisesRegex(
                    ValueError, 'installed edges'):
                self.check()

    def test_same_total_with_duplicate_membership(self):
        self.doc['edges'][2] = deepcopy(self.doc['edges'][1])
        with self.assertRaisesRegex(ValueError, 'installed edges'):
            self.check()

    def test_evidence_must_bind_the_requester_and_its_bytes(self):
        wrong = self.doc['components'][1]['evidence'][0]
        with patch.dict(self.edge['evidence'], wrong), self.assertRaisesRegex(ValueError, 'edge evidence'):
            self.check()
        with patch.dict(self.edge['evidence'], inputDigest='sha256:'+'0'*64), self.assertRaisesRegex(
                ValueError, 'installed evidence'):
            self.check()

    def test_missing_peer_must_stay_visible(self):
        with self.assertRaisesRegex(ValueError, 'omitted diagnostics'):
            self.check(('peer',))
        self.doc['coverage']['issues'] = [dict(code='conditional_dependency_unresolved', name='host', scope='plugin')]
        self.check(('peer',))
        with self.assertRaisesRegex(ValueError, 'omitted diagnostics'):
            self.check(('optional',))

    def test_omission_keeps_shared_production_dependencies(self):
        paths = installs.expected_install(('dev', 'peer', 'optional'))
        self.assertEqual(set(installs.PLACEMENTS)-set(paths),
                         {'node_modules/tool', 'node_modules/host', 'node_modules/extra'})
        self.assertIn('node_modules/common', paths)
        self.assertEqual(len(paths), 7)
        with self.assertRaisesRegex(ValueError, 'unexpected installed paths'):
            installs.check_actual({}, {}, installs.PLACEMENTS, ('dev',))
