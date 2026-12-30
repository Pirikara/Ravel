"""Offline checks for the npm export measurement, including reader normalization."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import npm_exports as exports
from verification.npm import readers


class ExportChecks(unittest.TestCase):
    def setUp(self):
        self.nodes = [('root', 'app', ''), ('a', 'lib', '1'), ('b', 'lib', '1')]
        self.edges = [('root', 'a', 'direct', ''), ('a', 'b', 'optional', 'optional')]
        self.fmt = 'cyclonedx-json'
        self.graph = readers.project(self.fmt, self.nodes, self.edges)
        self.native = dict(manager='npm', packages=2, edges=2, graphState='partial',
                           originState='complete_for_scope', issues=[{'code': 'unresolved_dependency'}])
        self.report = dict(self.native, outputFormat=self.fmt, outputLosses=[
            dict(code=code, count=1) for code in
            ('conditional_edges_annotated', 'edge_kinds_omitted', 'coverage_issues_omitted')])

    def test_wrong_copy_or_promoted_edge_keeps_totals(self):
        ordinary, conditional = ('root', 'a', '', ''), self.edges[1]
        for wrong in [[('root', 'b', '', ''), conditional], [ordinary, ('a', 'b', '', '')],
                      [ordinary, ('a', 'b', 'optional', 'peer_requirement')]]:
            with self.subTest(wrong=wrong):
                self.assertEqual(exports.score(self.graph, (self.nodes, wrong))['status'], 'mismatch')

    def test_roles_collapse_only_in_the_projection(self):
        edges = [*self.edges, ('root', 'a', 'direct_dev', '')]
        self.assertEqual(readers.project(self.fmt, self.nodes, edges), self.graph)
        self.native['edges'] = self.report['edges'] = 3
        self.assertEqual(exports.coverage(self.fmt, self.report, self.native, self.nodes, edges)['status'], 'mismatch')
        self.report['outputLosses'][1]['count'] = 2
        self.assertEqual(exports.coverage(self.fmt, self.report, self.native, self.nodes, edges)['status'], 'match')

    def test_shared_count_error_still_disagrees_with_reference(self):
        self.native['packages'] = self.report['packages'] = 1
        outcome = exports.coverage(self.fmt, self.report, self.native, self.nodes, self.edges)
        self.assertEqual(outcome['status'], 'mismatch')
        self.assertEqual(outcome['changed'], ['packages'])

    def test_coverage_and_loss_omissions_are_separate_from_reader_success(self):
        losses = self.report['outputLosses']
        for report in [dict(self.report, graphState='complete_for_scope'), dict(self.report, issues=[]),
                       dict(self.report, outputLosses=losses[1:]), dict(self.report, outputLosses=losses*2),
                       dict(self.report, outputFormat='spdx-json')]:
            self.assertEqual(exports.coverage(self.fmt, report, self.native, self.nodes, self.edges)['status'], 'mismatch')

    def test_omitted_relationships_mean_no_edges(self):
        for fmt, data in [('cyclonedx-json', {'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'components': [],
                                             'metadata': {'component': {'bom-ref': 'root', 'name': 'app'}}}),
                          ('spdx-json', dict(spdxVersion='SPDX-2.3', documentDescribes=['SPDXRef-Root'],
                                             packages=[dict(SPDXID='SPDXRef-Root', name='app')]))]:
            empty = readers.emitted(fmt, data)
            self.assertEqual(exports.score(readers.project(fmt, self.nodes[:1], []), empty)['status'], 'match')
            self.assertEqual(exports.score(readers.project(fmt, self.nodes[:1], [('root', 'root', 'direct', '')]),
                                           empty)['status'], 'mismatch')

    def test_reader_normalization_cannot_hide_duplicate_on_wire(self):
        root, a, b = [{'bom-ref': ref, 'name': name, 'version': version} for ref, name, version in self.nodes]
        a['properties'] = [dict(name=readers.MARKER, value=json.dumps(
            dict(to='b', kind='optional', condition='optional')))]
        doc = dict(bomFormat='CycloneDX', specVersion='1.7', metadata=dict(component=root),
                   components=[a, b], dependencies=[dict(ref='root', dependsOn=['a', 'a'])])
        with tempfile.TemporaryDirectory() as tmp:
            path, report = Path(tmp)/'export.json', Path(tmp)/'report.json'
            path.write_text(json.dumps(doc))
            report.write_text(json.dumps(self.report))

            def evaluate():
                return exports.evaluate(self.fmt, path, report, self.nodes, self.edges, self.native)

            with patch.dict(exports.FORMATS, {self.fmt: lambda path: self.graph}):
                result = evaluate()
                self.assertEqual(result['status'], 'mismatch')
                self.assertEqual(result['emitted']['ordinary']['firstExtra'], ('root', 'a', '', ''))
                self.assertEqual(result['imported']['status'], 'match')
            with patch.dict(exports.FORMATS, {self.fmt: Mock(side_effect=ValueError('parser error'))}):
                result = evaluate()
                self.assertEqual(result['status'], 'failed')
                self.assertEqual(result['imported']['status'], 'failed')
                self.assertEqual(result['coverage']['status'], 'match')
