"""Relation projection is separate from coordinate and named-scope scoring."""
import copy,hashlib,tempfile,unittest
from pathlib import Path
import compare_benchmark as c
from test_benchmark_corpus import case_for,package,score
class Relations(unittest.TestCase):
    def test_syft_maven_unknown_requires_hashed_source_proof(self):
        from test_compare_benchmark import syft
        with tempfile.TemporaryDirectory() as td:
            home=Path(td);p=home/'input/pom.xml';p.parent.mkdir()
            case=case_for([{'id':'a','name':'test:core','version':None}],family='maven',lifecycle='declared')
            case.update(home=home,descriptor={'target':{'layout':'project','directory':'input','files':[]}})
            doc=syft({'id':'a','name':'core','version':'UNKNOWN','purl':'pkg:maven/test/core@UNKNOWN',
                      'foundBy':'java-pom-cataloger','metadata':{'pomProperties':{'version':''}},'locations':[{'path':'/pom.xml'}]})
            for declared,want in [('', 'exact'),('<version>UNKNOWN</version>','mismatch'),('<version>${external}</version>','mismatch')]:
                p.write_text('<project><dependencies><dependency><groupId>test</groupId><artifactId>core</artifactId>'+declared+'</dependency></dependencies></project>')
                case['descriptor']['target']['files']=[{'path':'input/pom.xml','sha256':hashlib.sha256(p.read_bytes()).hexdigest()}]
                result,_=c.adapt_output('syft',doc,case)
                self.assertEqual(result['coordinate_state'],want)
            self.assertEqual(c.adapt_syft(doc,case['expected']['populations'][0])['extra'],[('test:core','UNKNOWN')])

    def test_relation_differences_remain_available_in_comparison_details(self):
        row={'state':'completed','tools':{t:{'execution_state':'completed','coordinates':{'coordinate_state':'exact'}} for t in ['ravel','syft','trivy']}}
        row['tools']['syft']['populations']=[{'relations':{'dependency_edges':{'state':'unsupported'}}}]
        row['tools']['ravel']['populations']=[{'relations':{'dependency_edges':{'state':'mismatch'}}}]
        self.assertEqual(c.aggregate_relations([row], 'syft')['dependency_edges']['unsupported'], 1)
        self.assertEqual(c.aggregate_relations([row], 'ravel')['dependency_edges']['mismatch'], 1)
        self.assertEqual(c.exit_code([row]), 0)

    def setUp(self):
        self.pop=case_for([{'id':'a','name':'core','version':'1.0'},{'id':'b','name':'leaf','version':'2.0'}],['dependency_edges','root_dependencies'])['expected']['populations'][0]
        self.pop.update(dependencies=[{'from':'a','to':'b','relationship':'depends_on'}],root_dependencies=[{'to':'a','scope':'base','name':''}])
        self.records=[c.record('r','pypi','app','1.0','project'),c.record('a','pypi','core','1.0'),c.record('b','pypi','leaf','2.0')]
    def test_native_directions_and_root_targets_are_equivalent(self):
        docs={'ravel':{'edges':[{'from':'r','to':'a','kind':'direct','condition':'group=dev'},{'from':'a','to':'b','kind':'requires'}]},
              'syft':{'artifactRelationships':[{'parent':'a','child':'r','type':'dependency-of'},{'parent':'b','child':'a','type':'dependency-of'},{'parent':'a','child':'r','type':'contains'}]},
              'trivy':{'dependencies':[{'ref':'r','dependsOn':['a']},{'ref':'a','dependsOn':['b']}]}}
        for tool,doc in docs.items():
            result=c.compare_relations(tool,doc,self.records,self.pop)
            self.assertEqual({k:v['state'] for k,v in result.items()},{'dependency_edges':'exact','root_targets':'exact'})
            self.assertIn('named_root_scopes',result['root_targets']['unscored'])
    def test_node_locked_optional_target_counts_but_peer_constraint_does_not(self):
        case = case_for([{'id': key, 'name': key, 'version': '1.0'} for key in ('core', 'leaf')],
                        ['dependency_edges'], family='npm', lifecycle='resolved-declaration')
        pop = case['expected']['populations'][0]
        pop['dependencies'] = [{'from': 'core', 'to': 'leaf', 'relationship': 'depends_on'}]
        items = [package(key, key, family='npm', collector='bun-lock', path='/input/bun.lock')
                 for key in ('core', 'leaf')]
        records = [c.record(key, 'npm', key, '1.0') for key in ('core', 'leaf')]
        for kind, expected in [('optional', True), ('peer_requirement', False)]:
            edges = [{'from': 'core', 'to': 'leaf', 'kind': kind, 'condition': kind}]
            single = score(items, case, edges=edges)
            comparison = c.compare_relations('ravel', {'edges': edges}, records, pop)
            self.assertEqual(single['status'] == 'passed', expected)
            self.assertEqual(comparison['dependency_edges']['state'] == 'exact', expected)

    def test_wrong_target_fails_despite_identical_inventory(self):
        records=self.records+[c.record('other','pypi','leaf','3.0')]
        result=c.compare_relations('ravel',{'edges':[{'from':'r','to':'a','kind':'direct'},{'from':'a','to':'other','kind':'depends_on'}]},records,self.pop)
        self.assertEqual(result['dependency_edges']['state'],'mismatch')
        self.assertEqual(result['dependency_edges']['matched'],0)
        self.assertEqual(result['root_targets']['state'],'exact')
    def test_missing_graph_and_dangling_endpoints_do_not_pass_as_empty(self):
        empty=copy.deepcopy(self.pop);empty['dependencies']=[]
        for tool in ['ravel','syft','trivy']:
            self.assertEqual(c.compare_relations(tool,{},self.records,empty)['dependency_edges']['state'],'unsupported')
        result=c.compare_relations('trivy',{'dependencies':[{'ref':'a','dependsOn':['absent']}]},self.records,empty)
        self.assertEqual(result['dependency_edges']['state'],'scope_unresolved')
        self.assertTrue(result['dependency_edges']['unresolved_edges'])
    def test_maven_named_scope_loss_is_a_native_contract_failure(self):
        case=case_for([{'id':'p','name':'test:core','version':'1.0'}],['root_dependencies'],family='maven',lifecycle='declared')
        case['expected']['populations'][0]['root_dependencies']=[{'to':'p','scope':'maven','name':'runtime'}]
        p=package('p','test:core',family='maven',collector='maven-pom')
        result=score([p],case,edges=[{'from':'root','to':'p','kind':'direct','condition':'scope=runtime'}])
        self.assertEqual(result['status'],'passed')
        self.assertEqual(score([p],case,edges=[{'from':'root','to':'p','kind':'direct'}])['status'],'mismatch')
