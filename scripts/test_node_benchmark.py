"""Logical record graph assertions must catch errors hidden by coordinate unions."""
import copy
import unittest
from test_benchmark_corpus import case_for,package
import benchmark_corpus as b

class NodeRecordTests(unittest.TestCase):
    def fixture(self):
        c=case_for([{'id':'core','name':'core','version':'1.0'}, {'id':'peer1','name':'peer','version':'1.0'}, {'id':'peer2','name':'peer','version':'2.0'}],
                   ['coordinate_recall','coordinate_precision','dependency_edges','source_records','record_dependencies'],family='npm',lifecycle='resolved-declaration')
        c['descriptor']={'target':{'directory':'input'}};p=c['expected']['populations'][0]
        keys=['core@1.0(peer@1.0)','core@1.0(peer@2.0)','peer@1.0','peer@2.0'];ids=['core','core','peer1','peer2']
        p['source_records']=[{'package':pid,'input':'input/pnpm-lock.yaml','pointer':'/0/snapshots/'+key,'declared_origins':[]} for pid,key in zip(ids,keys)]
        p['dependencies']=[{'from':'core','to':t,'relationship':'depends_on'} for t in ['peer1','peer2']]
        loc=lambda i:{k:p['source_records'][i][k] for k in ['input','pointer']}
        p['record_dependencies']=[{'from':loc(i),'to':loc(i+2),'relationship':'depends_on'} for i in range(2)]
        components=[]
        for i,(key,pid) in enumerate(zip(keys,ids)):
            gold=next(x for x in p['packages'] if x['id']==pid)
            x=package(str(i),gold['name'],gold['version'],family='npm',collector='pnpm-lock',path='/input/pnpm-lock.yaml')
            x['evidence'][0]['pointer']='/documents/0/snapshots/'+key;components.append(x)
        doc={'schemaVersion':'0.1','components':components,'edges':[{'from':str(i),'to':str(i+2),'kind':'depends_on'} for i in range(2)]}
        return c,doc

    def test_swapped_peer_links_fail_with_equal_coordinate_union(self):
        c,doc=self.fixture();self.assertEqual(b.score_document(doc,c)[0]['status'],'passed')
        doc['edges'][0]['to'],doc['edges'][1]['to']=doc['edges'][1]['to'],doc['edges'][0]['to']
        r=b.score_document(doc,c)[0]
        self.assertEqual(r['metrics']['dependency_edges']['missing'],[])
        self.assertEqual(r['metrics']['dependency_edges']['extra'],[])
        self.assertEqual(r['status'],'mismatch');self.assertEqual(len(r['metrics']['record_dependencies']['missing']),2)

    def test_collapsed_records_are_not_cartesian_expanded(self):
        c,doc=self.fixture();first=doc['components'][0]
        first['evidence']+=doc['components'][1]['evidence'];doc['components'].pop(1)
        doc['edges'][1]['from']='0'
        r=b.score_document(doc,c)[0]
        self.assertEqual(r['metrics']['source_records']['missing'],[])
        self.assertEqual(r['status'],'mismatch');self.assertEqual(r['metrics']['record_dependencies']['unclassified_records'],['0'])

    def test_snapshot_origin_points_to_its_base_metadata_only(self):
        ev={'collector':'pnpm-lock','pointer':'/documents/0/snapshots/@scope~1core@1.0(peer@2.0)'}
        self.assertTrue(b.record_origin_pointer(ev,{'pointer':'/documents/0/packages/@scope~1core@1.0/resolution/tarball'}))
        for pointer in ['/documents/1/packages/@scope~1core@1.0/resolution/tarball','/documents/0/packages/other@1.0/resolution/tarball']:
            self.assertFalse(b.record_origin_pointer(ev,{'pointer':pointer}))

    def test_yaml_mapping_keys_preserve_rfc6901_tokens_and_document_index(self):
        c,_=self.fixture()
        for ev,expected in [({'collector':'pnpm-lock','inputPath':'/input/pnpm-lock.yaml','pointer':'/documents/1/packages/~1@scope~1core@1.0'},('input/pnpm-lock.yaml','/1/packages/~1@scope~1core@1.0')),
                            ({'collector':'yarn-berry','inputPath':'/input/yarn.lock','pointer':'/@scope~1core@npm:1.0'},('input/yarn.lock','/0/@scope~1core@npm:1.0'))]:
            self.assertEqual(b.source_selector(ev,c),expected)
        self.assertIsNone(b.source_selector({'collector':'yarn-berry','pointer':'/entries/synthetic/hash'},c))

    def test_node_scopes_count_workspace_projects_without_transitive_links(self):
        c,doc=self.fixture();p=c['expected']['populations'][0];p['metrics']=['root_dependencies']
        p['root_dependencies']=[{'to':'core','scope':'node','name':'dev'}]
        doc['components'].append({'id':'app','kind':'application','name':'app','evidence':[{'collector':'yarn-workspace-manifest'}]})
        doc['edges'].append({'from':'app','to':'0','kind':'depends_on','condition':'group=dev'})
        self.assertEqual(b.score_document(doc,c)[0]['status'],'passed')
        for condition in ['manifest_dependency_unmatched','group=unknown']:
            doc['edges'][-1]['condition']=condition
            r=b.score_document(doc,c)[0]
            self.assertEqual(r['status'],'mismatch');self.assertTrue(r['metrics']['root_dependencies']['unclassified_scopes'])
        doc['edges'][-1]['condition']=''
        self.assertEqual(b.score_document(doc,c)[0]['status'],'mismatch')

class NodeProjectionTests(unittest.TestCase):
    def test_native_yarn_workspace_locator_identifies_project_without_filling_version(self):
        import compare_benchmark as c
        pop=case_for([{'id':'core','name':'core','version':'1.0'}],family='npm',lifecycle='resolved-declaration')['expected']['populations'][0]
        doc={'schema':{'version':'16.1.13'},'artifacts':[
            {'id':'app','name':'app','version':'0.0.0-use.local','type':'npm','metadataType':'javascript-yarn-lock-entry','metadata':{'resolved':'app@workspace:.'}},
            {'id':'core','name':'core','version':'1.0','type':'npm'}]}
        result=c.adapt_syft(doc,pop)
        self.assertEqual(result['coordinate_state'],'exact')
        self.assertEqual(result['records'][0]['role'],'project')
        self.assertEqual(result['records'][0]['version'],'0.0.0-use.local')
        doc['artifacts'][0]['metadata']['resolved']='app@npm:0.0.0-use.local'
        self.assertEqual(c.adapt_syft(doc,pop)['coordinate_state'],'mismatch')

    def test_trivy_project_requires_scope_edge_and_matching_input_proof(self):
        import compare_benchmark as c
        pop=case_for([{'id':'core','name':'core','version':'1.0'}],family='npm',lifecycle='resolved-declaration')['expected']['populations'][0]
        doc={'bomFormat':'CycloneDX','specVersion':'1.7','components':[
            {'bom-ref':'scope','type':'application','name':'yarn.lock','properties':[{'name':'aquasecurity:trivy:Class','value':'lang-pkgs'},{'name':'aquasecurity:trivy:Type','value':'yarn'}]},
            {'bom-ref':'app','type':'library','name':'app','version':'1.0','purl':'pkg:npm/app@1.0'},
            {'bom-ref':'core','type':'library','name':'core','version':'1.0','purl':'pkg:npm/core@1.0'}],
            'dependencies':[{'ref':'scope','dependsOn':['app']},{'ref':'app','dependsOn':['core']}]}
        proof={('yarn.lock','app','1.0')}
        self.assertEqual(c.adapt_trivy(doc,pop,node_roots=proof)['coordinate_state'],'exact')
        self.assertEqual(c.adapt_trivy(doc,pop)['coordinate_state'],'mismatch')
        doc['dependencies'][0]['dependsOn']=[]
        self.assertEqual(c.adapt_trivy(doc,pop,node_roots=proof)['coordinate_state'],'mismatch')

    def test_trivy_follows_only_proven_local_workspace_project_nodes(self):
        import compare_benchmark as c
        pop=case_for([{'id':'core','name':'core','version':'1.0'}],family='npm',lifecycle='resolved-declaration')['expected']['populations'][0]
        scope={'bom-ref':'scope','type':'application','name':'yarn.lock','properties':[{'name':'aquasecurity:trivy:Class','value':'lang-pkgs'},{'name':'aquasecurity:trivy:Type','value':'yarn'}]}
        doc={'bomFormat':'CycloneDX','specVersion':'1.7','components':[scope]+[{'bom-ref':n,'type':'library','name':n,'version':'1.0','purl':'pkg:npm/'+n+'@1.0'} for n in ['app','member','core']],
             'dependencies':[{'ref':'scope','dependsOn':['app']},{'ref':'app','dependsOn':['member']},{'ref':'member','dependsOn':['core']}]}
        proof={('yarn.lock',n,'1.0') for n in ['app','member']}
        self.assertEqual(c.adapt_trivy(doc,pop,node_roots=proof)['coordinate_state'],'exact')
        doc['dependencies'][0]['dependsOn']=['core'];doc['dependencies'].append({'ref':'core','dependsOn':['app']})
        self.assertEqual(c.adapt_trivy(doc,pop,node_roots=proof)['coordinate_state'],'mismatch')

    def test_input_proof_excludes_unlisted_nested_projects(self):
        import tempfile,json,hashlib
        from pathlib import Path
        import compare_benchmark as c
        with tempfile.TemporaryDirectory() as td:
            home=Path(td);files=[]
            for path,value in [('input/yarn.lock','lock'),('input/package.json',{'name':'app','version':'1.0','workspaces':['packages/*']}),
                               ('input/packages/member/package.json',{'name':'member','version':'1.0'}),('input/unlisted/package.json',{'name':'external','version':'1.0'})]:
                p=home/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(value if isinstance(value,str) else json.dumps(value));files.append({'path':path,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
            case={'home':home,'descriptor':{'target':{'layout':'project','directory':'input','files':files}}}
            self.assertEqual(c.node_project_roots(case),{('yarn.lock','app','1.0'),('yarn.lock','member','1.0')})

    def test_yarn_versionless_root_needs_both_manifest_and_direct_scope_proof(self):
        import hashlib, json, tempfile
        from pathlib import Path
        import compare_benchmark as c
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            files = []
            for path, data in [('input/yarn.lock', 'lock'),
                               ('input/package.json', {'name':'app', 'workspaces':['packages/*']}),
                               ('input/packages/member/package.json', {'name':'unversioned-member'})]:
                p = home / path
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(data if isinstance(data, str) else json.dumps(data))
                files.append({'path':path, 'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
            case = {'home':home, 'descriptor':{'target':{'layout':'project','directory':'input','files':files}}}
            proof = c.node_project_roots(case)
            self.assertEqual(proof, {('yarn.lock', 'app', None)})
            (home / 'input/package.json').write_text('{}')
            with self.assertRaises(c.corpus.CorpusError):
                c.node_project_roots(case)
        pop = case_for([{'id':'core','name':'core','version':'1.0'}],
                       family='npm',lifecycle='resolved-declaration')['expected']['populations'][0]
        scope = {'bom-ref':'scope','type':'application','name':'yarn.lock','properties':[
            {'name':'aquasecurity:trivy:Class','value':'lang-pkgs'},
            {'name':'aquasecurity:trivy:Type','value':'yarn'}]}
        app = {'bom-ref':'app','type':'library','name':'app','purl':'pkg:npm/app','properties':[
            {'name':'aquasecurity:trivy:PkgType','value':'yarn'},
            {'name':'aquasecurity:trivy:PkgID','value':'package.json'}]}
        core = {'bom-ref':'core','type':'library','name':'core','version':'1.0','purl':'pkg:npm/core@1.0'}
        doc = {'bomFormat':'CycloneDX','specVersion':'1.7','components':[scope,app,core],
               'dependencies':[{'ref':'scope','dependsOn':['app']},{'ref':'app','dependsOn':['core']}]}
        def state():
            return c.adapt_trivy(doc, pop, node_roots=proof)['coordinate_state']
        self.assertEqual(state(), 'exact')
        app['properties'][1]['value'] = 'other/package.json'
        self.assertEqual(state(), 'mismatch')
        app['properties'][1]['value'] = 'package.json'
        doc['dependencies'][0]['dependsOn'].append('core')
        self.assertEqual(state(), 'mismatch')
