"""Origin status and supported carriers must survive source projection."""
import unittest
import benchmark_origins as o
import compare_benchmark as c
from test_benchmark_corpus import case_for,package
class Origins(unittest.TestCase):
    def pop(self,metric='declared_origins',family='npm'):
        return case_for([{'id':'p','name':'core','version':'1.0',metric:[{'kind':'download_url','url':'https://packages.example.invalid/core.tgz'}]}],[metric],family=family,lifecycle='resolved-declaration' if metric=='declared_origins' else 'installed-metadata')['expected']['populations'][0]
    def test_registry_vcs_and_clean_download_locators(self):
        self.assertEqual(o.locator('sparse+https://mirror.example.invalid/index/','cargo'),{'kind':'declared_registry','url':'https://mirror.example.invalid/index/'})
        self.assertEqual(o.locator('git+https://user:secret@code.example.invalid/repo?branch=main#abc123','cargo'),{'kind':'vcs','url':'https://code.example.invalid/repo','revision':'abc123'})
        self.assertEqual(o.locator('https://user:secret@packages.example.invalid/core.tgz?token=hidden','npm'),{'kind':'download_url','url':'https://packages.example.invalid/core.tgz'})
        self.assertIsNone(o.locator('apps/a','npm'))
        with self.assertRaises(ValueError):o.locator('github:team/core','npm')
        with self.assertRaises(ValueError):o.locator(42,'npm')
    def test_syft_declared_sources_are_not_filled_from_purls_or_homepages(self):
        record=c.record('p','npm','core','1.0')
        doc={'artifacts':[{'id':'p','metadataType':'javascript-npm-package-lock-entry','metadata':{'resolved':'https://packages.example.invalid/core.tgz'}}]}
        self.assertEqual(o.compare_origins('syft',doc,[record],self.pop())['declared_origins']['state'],'exact')
        doc['artifacts'][0]['metadata']={'resolved':'','homepage':'https://packages.example.invalid/core.tgz'}
        self.assertEqual(o.compare_origins('syft',doc,[record],self.pop())['declared_origins']['state'],'mismatch')
        self.assertEqual(o.compare_origins('trivy',{'components':[]},[record],self.pop())['declared_origins']['state'],'unsupported')
        self.assertEqual(o.compare_origins('syft',doc,[record],self.pop('recorded_origins'))['recorded_origins']['state'],'unsupported')
    def test_native_declared_and_recorded_status_are_not_interchangeable(self):
        record=c.record('p','npm','core','1.0');origin={'occurrence':'p','kind':'download_url','safeUrl':'https://packages.example.invalid/core.tgz','status':'recorded_in_install_metadata'}
        doc={'origins':[origin]}
        self.assertEqual(o.compare_origins('ravel',doc,[record],self.pop())['declared_origins']['state'],'mismatch')
        self.assertEqual(o.compare_origins('ravel',doc,[record],self.pop('recorded_origins'))['recorded_origins']['state'],'exact')
    def test_git_locator_in_native_version_does_not_repair_coordinate(self):
        record=c.record('p','npm','core','git+https://code.example.invalid/repo#abc123')
        pop=self.pop();pop['packages'][0]['declared_origins']=[{'kind':'vcs','url':'https://code.example.invalid/repo','revision':'abc123'}]
        doc={'artifacts':[{'id':'p','metadataType':'javascript-npm-package-lock-entry','version':record['version'],'metadata':{'resolved':''}}]}
        result=o.compare_origins('syft',doc,[record],pop)['declared_origins']
        self.assertEqual(result['state'],'mismatch');self.assertEqual(len(result['extra']),1)
    def test_root_scope_records_nuget_target_not_current_host(self):
        import benchmark_corpus as b
        pop=case_for([{'id':'p','name':'core','version':'1.0'}],['root_dependencies'],family='nuget',lifecycle='resolved-declaration')
        pop['expected']['populations'][0]['root_dependencies']=[{'to':'p','scope':'nuget','name':'net8.0/linux-x64'}]
        p=package('p','core',family='nuget',collector='nuget-assets');p['platform']='net8.0/linux-x64'
        project={'id':'r','kind':'application','name':'bridge','platform':'net8.0/linux-x64','evidence':[{'collector':'nuget-assets'}]}
        doc={'schemaVersion':'0.1','components':[p,project],'edges':[{'from':'r','to':'p','kind':'depends_on','condition':'tfm=net8.0/linux-x64'}]}
        self.assertEqual(b.score_document(doc,pop)[0]['status'],'passed')
        project['platform']='net9.0'
        self.assertEqual(b.score_document(doc,pop)[0]['status'],'mismatch')
    def test_syft_nuget_project_roles_and_direct_targets_use_native_types(self):
        from test_compare_benchmark import syft
        case=case_for([{'id':'c','name':'core','version':'1.0'},{'id':'t','name':'tools','version':'5.0'}],['coordinate_recall','coordinate_precision','dependency_edges','root_dependencies'],family='nuget',lifecycle='resolved-declaration')
        pop=case['expected']['populations'][0];pop['dependencies']=[];pop['root_dependencies']=[{'to':i,'scope':'nuget','name':'net8.0'} for i in ['c','t']]
        doc=syft(*[{'id':i,'name':n,'version':v,'purl':'pkg:nuget/'+n,'metadataType':'dotnet-packages-lock-entry','metadata':{'type':typ}} for i,n,v,typ in [('c','core','1.0','Direct'),('p','bridge','UNKNOWN','Project'),('t','tools','5.0','Transitive')]])
        doc['artifactRelationships']=[{'parent':'t','child':'p','type':'dependency-of'}]
        coord,pops=c.adapt_output('syft',doc,case)
        self.assertEqual(coord['coordinate_state'],'exact');self.assertTrue(any(r['id']=='p' and r['role']=='project' for r in coord['records']))
        self.assertEqual(pops[0]['relations']['dependency_edges']['state'],'exact')
        self.assertEqual(pops[0]['relations']['root_targets']['state'],'exact')
    def test_trivy_scope_is_not_proof_of_project_dependency(self):
        from test_compare_benchmark import trivy
        case=case_for([{'id':'c','name':'core','version':'1.0'}],['root_dependencies'],family='nuget',lifecycle='resolved-declaration')
        case['expected']['populations'][0]['root_dependencies']=[{'to':'c','scope':'nuget','name':'net8.0'}]
        scope={'bom-ref':'s','type':'application','name':'packages.lock.json','properties':[{'name':'aquasecurity:trivy:Class','value':'lang-pkgs'},{'name':'aquasecurity:trivy:Type','value':'nuget'}]}
        doc=trivy(scope,{'bom-ref':'c','type':'library','name':'core','version':'1.0','purl':'pkg:nuget/core'})
        doc['dependencies']=[{'ref':'s','dependsOn':['c']}]
        for name in ['packages.lock.json', 'packages.config']:
            scope['name'] = name
            result = c.adapt_output('trivy', doc, case)[1][0]['relations']['root_targets']
            self.assertEqual(result['state'], 'scope_unresolved')
            self.assertEqual(result['scope_links'], [('core', '1.0')])
            self.assertEqual(result['matched'], 0)
