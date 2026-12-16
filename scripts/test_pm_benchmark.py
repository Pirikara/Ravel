"""Root projection tests distinguish observed scopes from absent information."""
import copy
import unittest

import compare_benchmark as comparison
from test_benchmark_corpus import case_for, package, score


class PMRootProjection(unittest.TestCase):
    def fixture(self, family, collector, scope, name):
        case = case_for([{'id':'core','name':'benchmark-core','version':'1.0'}],
                        ['coordinate_recall','coordinate_precision','root_dependencies'],
                        family=family,lifecycle='resolved-declaration')
        case['expected']['populations'][0]['root_dependencies']=[{'to':'core','scope':scope,'name':name}]
        component = package('core','benchmark-core',family=family,collector=collector,path='/input/lock')
        return case, component

    def test_bun_optional_root_is_not_a_transitive_optional_reference(self):
        case, component = self.fixture('npm','bun-lock','node','optional')
        edge = {'from':'root','to':'core','kind':'optional','condition':'optional;platform=linux/x64'}
        self.assertEqual(score([component],case,edges=[edge])['status'],'passed')
        edge['from']='core'
        self.assertEqual(score([component],case,edges=[edge])['status'],'mismatch')

    def test_deno_runtime_roots_require_actual_source_evidence(self):
        for family in ['npm','jsr']:
            case, component = self.fixture(family,'deno-lock','deno','runtime')
            edge={'from':'root','to':'core','kind':'depends_on','evidence':{'collector':'deno-source'}}
            self.assertEqual(score([component],case,edges=[edge])['status'],'passed')
            edge['evidence']['collector']='deno-lock'
            result=score([component],case,edges=[edge])
            self.assertEqual(result['status'],'mismatch')
            self.assertTrue(result['metrics']['root_dependencies']['unclassified_scopes'])

    def test_composer_keeps_declared_group_with_unverified_constraint(self):
        case, component = self.fixture('composer','composer-lock','composer','dev')
        edge={'from':'root','to':'core','kind':'direct','condition':'group=dev && composer_constraint=unverified'}
        self.assertEqual(score([component],case,edges=[edge])['status'],'passed')
        edge['condition']='composer_constraint=unverified'
        self.assertEqual(score([component],case,edges=[edge])['status'],'mismatch')
        edge['condition']='group=dev || group=prod'
        result=score([component],case,edges=[edge])
        self.assertTrue(result['metrics']['root_dependencies']['unclassified_scopes'])

    def test_bundler_root_does_not_invent_gemfile_groups(self):
        case, component = self.fixture('gem','bundler-lock','bundler','declared')
        edge={'from':'root','to':'core','kind':'direct','condition':'platform=unspecified'}
        self.assertEqual(score([component],case,edges=[edge])['status'],'passed')
        case['expected']['populations'][0]['root_dependencies'][0]['name']='dev'
        self.assertEqual(score([component],case,edges=[edge])['status'],'mismatch')

    def test_optional_package_edges_are_scored_separately_from_optional_roots(self):
        pop=case_for([{'id':'a','name':'core','version':'1.0'},{'id':'b','name':'leaf','version':'1.0'}],
                     ['dependency_edges','root_dependencies'],family='npm',lifecycle='resolved-declaration')['expected']['populations'][0]
        pop.update(dependencies=[],root_dependencies=[{'to':'a','scope':'node','name':'optional'}])
        records=[comparison.record('a','npm','core','1.0'),comparison.record('b','npm','leaf','1.0')]
        document={'edges':[{'from':'root','to':'a','kind':'optional'}, {'from':'a','to':'b','kind':'optional'}]}
        result=comparison.compare_relations('ravel',document,records,pop)
        self.assertEqual(result['root_targets']['state'],'exact')
        # The closed package graph is empty. A locked optional target is
        # still a potential dependency, so its extra edge must be reported.
        self.assertEqual(result['dependency_edges']['state'],'mismatch')
        self.assertEqual(len(result['dependency_edges']['extra']), 1)
        pop['dependencies'] = [{'from':'a','to':'b','relationship':'depends_on'}]
        self.assertEqual(comparison.compare_relations('ravel',document,records,pop)['dependency_edges']['state'],'exact')
        document['edges'][0]['from']='b'
        self.assertEqual(comparison.compare_relations('ravel',document,records,pop)['root_targets']['state'],'mismatch')
