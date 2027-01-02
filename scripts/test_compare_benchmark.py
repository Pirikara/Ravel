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
    def test_nuget_common_projection_retains_the_child_declaration(self):
        case = case_for([{'id': 'p', 'name': 'example', 'version': '1.0'}],
                        family='nuget', lifecycle='resolved-declaration')
        doc = {'schemaVersion': '0.1', 'edges': [], 'components': [
            package('r', 'example', family='nuget', collector='nuget-lock'),
            package('d', 'example', None, family='nuget', collector='nuget-project'),
        ]}
        result = compare.adapt_ravel(doc, case)
        self.assertEqual(result['coordinate_state'], 'mismatch')
        self.assertEqual(result['native_lifecycle_audit']['status'], 'passed')
        self.assertTrue(result['native_lifecycle_audit']['differs'])

    def test_nuget_declared_pin_normalization_is_narrow(self):
        pop = population('nuget')
        pop['lifecycle'] = 'declared'
        for version, expected in [('[1.0]', 'exact'), ('[1.0,2.0)', 'mismatch'),
                                  ('[$(Version)]', 'mismatch'), ('1.*', 'mismatch')]:
            item = {'id': 'x', 'type': 'dotnet', 'name': 'Example', 'version': version}
            result = compare.adapt_syft(syft(item), pop)
            self.assertEqual(result['coordinate_state'], expected)
            if expected == 'exact':
                self.assertEqual(result['records'][0]['evidence']['reported_version'], version)
        pop['lifecycle'] = 'resolved-declaration'
        item['version'] = '[1.0]'
        self.assertEqual(compare.adapt_syft(syft(item), pop)['coordinate_state'], 'mismatch')

    def test_syft_action_and_plugin_catalogers(self):
        for typ, family in [('github-action', 'github-actions'), ('github-action-workflow', 'github-actions'),
                            ('wordpress-plugin', 'wordpress')]:
            item = {'id': 'x', 'type': typ, 'name': 'example', 'version': '1.0'}
            if family == 'github-actions':
                item['purl'] = 'pkg:github/example/actions@1.0#build'
            self.assertEqual(compare.adapt_syft(syft(item), population(family))['coordinate_state'], 'exact')
            item['type'] = 'unrelated'
            self.assertEqual(compare.adapt_syft(syft(item), population(family))['coordinate_state'], 'scope_unresolved')

    def test_ravel_npm_local_dependency_is_not_just_a_scope(self):
        pop = population('npm')
        pop['lifecycle'] = 'resolved-declaration'
        app = dict(package('local', 'example', family='', collector='npm-lock'), kind='application')
        doc = {'schemaVersion': '0.1', 'components': [app], 'edges': [{'from': 'root', 'to': 'local', 'kind': 'direct'}]}
        case = {'evidence': {}, 'expected': {'populations': [pop]}}
        self.assertEqual(compare.adapt_ravel(doc, case)['coordinate_state'], 'exact')
        doc['edges'][0]['kind'] = 'optional'
        app['evidence'].append({'method': 'source-analysis', 'collector': 'npm-local-manifest'})
        self.assertEqual(compare.adapt_ravel(doc, case)['coordinate_state'], 'exact')
        doc['edges'] = []
        self.assertEqual(compare.adapt_ravel(doc, case)['coordinate_state'], 'mismatch')

    def test_npm_declared_project_keeps_referenced_projects(self):
        pop = population('npm')
        pop['lifecycle'] = 'declared-project'
        pop['packages'].append({'id': 'root', 'name': 'root', 'version': '2.0'})
        app = dict(package('local', 'example', family='', collector='npm-lock'), kind='application')
        app['evidence'].append({'method': 'source-analysis', 'collector': 'npm-local-manifest'})
        doc = {'schemaVersion': '0.1', 'components': [app],
               'root': {'name': 'root', 'version': '2.0',
                        'evidence': {'collector': 'npm-lock', 'method': 'manifest-declaration'}},
               'edges': [{'from': 'root', 'to': 'local', 'kind': 'direct'}]}
        case = {'evidence': {}, 'expected': {'populations': [pop]}}
        result = compare.adapt_ravel(doc, case)
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertFalse(result['native_lifecycle_audit']['differs'])

    def test_anonymous_cargo_workspace_scope_requires_input_and_complete_graph_proof(self):
        roots={('Cargo.lock','member-a','0.1.0'),('Cargo.lock','member-b','0.1.0')};pop=population('cargo')
        scope={'bom-ref':'scope','type':'application','name':'Cargo.lock','properties':[
            {'name':'aquasecurity:trivy:Class','value':'lang-pkgs'}, {'name':'aquasecurity:trivy:Type','value':'cargo'}]}
        anonymous={'bom-ref':'virtual','type':'library','name':'','properties':[
            {'name':'aquasecurity:trivy:PkgType','value':'cargo'}, {'name':'aquasecurity:trivy:PkgID','value':'123abc'}]}
        doc=trivy(scope,anonymous,{'bom-ref':'a','type':'library','name':'member-a','version':'0.1.0','purl':'pkg:cargo/member-a'},
                  {'bom-ref':'b','type':'library','name':'member-b','version':'0.1.0','purl':'pkg:cargo/member-b'},
                  {'bom-ref':'dep','type':'library','name':'example','version':'1.0','purl':'pkg:cargo/example'})
        doc['dependencies']=[{'ref':'scope','dependsOn':['virtual']},{'ref':'virtual','dependsOn':['a','b']},
                             {'ref':'a','dependsOn':['dep']},{'ref':'b','dependsOn':['dep']}]
        result=compare.adapt_trivy(doc,pop,roots,{'Cargo.lock'})
        self.assertEqual(result['coordinate_state'],'exact')
        self.assertTrue(any(r['id']=='virtual' and r['role']=='scope' for r in result['records']))
        self.assertEqual(compare.adapt_trivy(doc,pop,roots)['coordinate_state'],'scope_unresolved')
        self.assertEqual(compare.adapt_trivy(doc,pop,roots,{'other/Cargo.lock'})['coordinate_state'],'scope_unresolved')
        doc['dependencies'][1]['dependsOn']=['a']
        self.assertEqual(compare.adapt_trivy(doc,pop,roots,{'Cargo.lock'})['coordinate_state'],'scope_unresolved')
        doc['dependencies'][1]['dependsOn']=['a','b','dep']
        self.assertEqual(compare.adapt_trivy(doc,pop,roots,{'Cargo.lock'})['coordinate_state'],'scope_unresolved')

    def test_cargo_project_proof_requires_hashed_manifest_and_source_less_lock_record(self):
        with tempfile.TemporaryDirectory() as td:
            home=Path(td);(home/'input/member').mkdir(parents=True)
            contents={'Cargo.toml':'[workspace]\nmembers=["member"]\n',
                      'member/Cargo.toml':'[package]\nname="local-project"\nversion="0.1.0"\n',
                      'Cargo.lock':'version=4\n[[package]]\nname="local-project"\nversion="0.1.0"\n'}
            files=[]
            for name,text in contents.items():
                path=home/'input'/name;path.write_text(text)
                files.append({'path':'input/'+name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
            case={'home':home,'descriptor':{'target':{'layout':'project','directory':'input','files':files}}}
            self.assertEqual(compare.cargo_project_roots(case),{('Cargo.lock','local-project','0.1.0')})
            # Expected answers are not read to choose project records.
            case['expected']={'packages':[{'name':'unrelated'}]}
            self.assertEqual(compare.cargo_project_roots(case),{('Cargo.lock','local-project','0.1.0')})
            manifest=home/'input/Cargo.toml';original=manifest.read_text();manifest.write_text(original+'exclude=["member"]\n')
            files[0]['sha256']=hashlib.sha256(manifest.read_bytes()).hexdigest()
            self.assertEqual(compare.cargo_project_roots(case),set())
            manifest.write_text(original);files[0]['sha256']=hashlib.sha256(manifest.read_bytes()).hexdigest()
            lock=home/'input/Cargo.lock';lock.write_text(lock.read_text()+'source="registry+https://index.example.invalid"\n')
            files[-1]['sha256']=hashlib.sha256(lock.read_bytes()).hexdigest()
            self.assertEqual(compare.cargo_project_roots(case),set())
            (home/'input/member/Cargo.toml').write_text('changed')
            with self.assertRaises(compare.corpus.CorpusError):compare.cargo_project_roots(case)

    def test_cargo_project_projection_uses_the_same_rule_for_three_tools(self):
        roots={('Cargo.lock','local-project','0.1.0')};pop=population('cargo')
        sdoc=syft({'id':'project','name':'local-project','version':'0.1.0','type':'rust-crate','locations':[{'path':'/Cargo.lock'}]},
                  {'id':'dep','name':'example','version':'1.0','type':'rust-crate','locations':[{'path':'/Cargo.lock'}]})
        scope={'bom-ref':'scope','type':'application','name':'Cargo.lock','properties':[
            {'name':'aquasecurity:trivy:Class','value':'lang-pkgs'}, {'name':'aquasecurity:trivy:Type','value':'cargo'}]}
        tdoc=trivy(scope,{'bom-ref':'project','type':'library','name':'local-project','version':'0.1.0','purl':'pkg:cargo/local-project'},
                   {'bom-ref':'dep','type':'library','name':'example','version':'1.0','purl':'pkg:cargo/example'})
        tdoc['dependencies']=[{'ref':'scope','dependsOn':['project']},{'ref':'project','dependsOn':['dep']}]
        native={'schemaVersion':'0.1','components':[package('project','local-project',version='0.1.0',family='cargo',collector='cargo-lock'),
                package('dep','example',family='cargo',collector='cargo-lock')],'edges':[]}
        for p in native['components']:p['evidence'][0]['inputPath']='/input/Cargo.lock'
        case=case_for(pop['packages'],family='cargo',lifecycle='resolved-declaration')
        for result in [compare.adapt_syft(sdoc,pop,roots),compare.adapt_trivy(tdoc,pop,roots),compare.adapt_ravel(native,case,roots)]:
            self.assertEqual(result['coordinate_state'],'exact')
        sdoc['artifacts'][0]['locations'].append({'path':'/other/Cargo.lock'})
        self.assertEqual(compare.adapt_syft(sdoc,pop,roots)['extra'],[('local-project','0.1.0')])

    def test_uv_root_classification_uses_hashed_input_not_gold(self):
        with tempfile.TemporaryDirectory() as td:
            home=Path(td); path=home/'input/uv.lock'; path.parent.mkdir()
            path.write_text('[[package]]\nname="different-root"\nversion="9.0"\nsource={virtual="."}\n'
                            '[[package]]\nname="example"\nversion="1.0"\nsource={registry="https://example.invalid"}\n')
            case=case_for([{'id':'a','name':'example','version':'1.0'}])
            case.update(home=home,descriptor={'target':{'layout':'project','directory':'input','files':[
                {'path':'input/uv.lock','sha256':hashlib.sha256(path.read_bytes()).hexdigest()}]}})
            roots=compare.uv_project_roots(case)
            self.assertEqual(roots,{('uv.lock','different-root','9.0')})
            case['expected']['populations'][0]['packages'][0]['name']='changed-gold'
            self.assertEqual(compare.uv_project_roots(case),roots)
            path.write_text(path.read_text()+'\n# altered\n')
            with self.assertRaises(compare.corpus.CorpusError):compare.uv_project_roots(case)

    def test_uv_project_projection_is_common_and_retains_same_coordinate_elsewhere(self):
        roots={('uv.lock','different-root','9.0')}; pop=population('pypi')
        sdoc=syft({'name':'different-root','version':'9.0','purl':'pkg:pypi/different-root',
                   'locations':[{'path':'/uv.lock'}]},
                  {'name':'example','version':'1.0','purl':'pkg:pypi/example','locations':[{'path':'/uv.lock'}]})
        scope={'bom-ref':'scope','type':'application','name':'uv.lock','properties':[
            {'name':'aquasecurity:trivy:Class','value':'lang-pkgs'},
            {'name':'aquasecurity:trivy:Type','value':'uv'}]}
        tdoc=trivy(scope,{'bom-ref':'root','type':'library','name':'different-root','version':'9.0','purl':'pkg:pypi/different-root'},
                   {'bom-ref':'dep','type':'library','name':'example','version':'1.0','purl':'pkg:pypi/example'})
        tdoc['dependencies']=[{'ref':'scope','dependsOn':['root']},{'ref':'root','dependsOn':['dep']}]
        native={'schemaVersion':'0.1','components':[package('root','different-root',version='9.0'),package('dep','example')],'edges':[]}
        for p in native['components']:p['evidence'][0]['inputPath']='/input/uv.lock'
        case=case_for(pop['packages'])
        results=[compare.adapt_syft(sdoc,pop,roots),compare.adapt_trivy(tdoc,pop,roots),compare.adapt_ravel(native,case,roots)]
        for result in results:
            self.assertEqual(result['coordinate_state'],'exact')
            self.assertTrue(any(r['role']=='project' for r in result['records']))
        # A lone child is insufficient without explicit local-root evidence.
        self.assertEqual(compare.adapt_trivy(tdoc,pop)['extra'],[('different-root','9.0')])
        sdoc['artifacts'][0]['locations'].append({'path':'/nested/uv.lock'})
        result=compare.adapt_syft(sdoc,pop,roots)
        self.assertEqual(result['extra'],[('different-root','9.0')])
        self.assertTrue(any(r['role']=='project' for r in result['records']))
        sdoc['artifacts'][0]['locations']=[{'path':'/input/uv.lock'}]
        self.assertEqual(compare.adapt_syft(sdoc,pop,roots)['extra'],[('different-root','9.0')])

    def test_multiple_ecosystems_are_scored_as_distinct_populations(self):
        c = case_for([{'id':'p','name':'example','version':'1.0'}], family='npm', lifecycle='resolved-declaration')
        second = case_for([{'id':'p','name':'example','version':'1.0'}], family='pypi', lifecycle='resolved-declaration')['expected']['populations'][0]
        second['id'] = 'python'
        c['expected']['populations'].append(second)
        doc = syft({'name':'example','version':'1.0','purl':'pkg:npm/example'},
                   {'name':'example','version':'1.0','purl':'pkg:pypi/example'})
        result, populations = compare.adapt_output('syft', doc, c)
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertEqual((result['expected'], result['matched']), (2,2))
        self.assertEqual(len(populations), 2)
        for p in populations:
            coords = p['coordinates']
            (excluded,) = (coords['records'][i] for i in coords['out_of_scope'])
            self.assertNotEqual(excluded['ecosystem'], p['ecosystem'])
        doc['artifacts'].pop()
        result, _ = compare.adapt_output('syft', doc, c)
        self.assertEqual(result['coordinate_state'], 'mismatch')
        self.assertEqual(result['missing'][0]['ecosystem'], 'pypi')

    def test_out_of_scope_packages_remain_visible_without_changing_exact(self):
        case = case_for([{'id': 'gem', 'name': 'example', 'version': '1.0'}],
                        family='gem', lifecycle='artifact')
        doc = {'schemaVersion': '0.1', 'edges': [], 'components': [
            package('gem', 'example', family='gem', collector='ruby-gem'),
            package('jar', 'example:embedded', family='maven', collector='java-archive'),
        ]}
        result, populations = compare.adapt_output('ravel', doc, case)
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertEqual((result['matched'], result['expected'], result['extra']), (1, 1, []))
        self.assertEqual([result['records'][i]['id'] for i in result['out_of_scope']], ['jar'])
        totals = compare.aggregate([{'tools': {'ravel': {
            'execution_state': 'completed', 'coordinates': result, 'populations': populations,
        }}}], 'ravel')
        self.assertEqual((totals['out_of_scope_records'], totals['unclassified_records']), (1, 0))

    def test_empty_native_population_is_audited_without_division_by_zero(self):
        c = case_for([], ['empty_inventory'])
        result, _ = compare.adapt_output('ravel', {'schemaVersion':'0.1','components':[],'edges':[]}, c)
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertFalse(result['native_lifecycle_audit']['differs'])

    def test_equivalent_package_outputs_share_scoring_across_ecosystems(self):
        for family in sorted(compare.corpus.FAMILIES):
            with self.subTest(family=family):
                pop = population(family)
                pop['lifecycle'] = 'resolved-declaration'
                purl = 'pkg:'+family+'/example@1.0'
                outputs = [compare.adapt_syft(syft({'id': 's', 'name': 'example', 'version': '1.0', 'purl': purl}), pop),
                           compare.adapt_trivy(trivy({'bom-ref': 't', 'type': 'library', 'name': 'example',
                                                     'version': '1.0', 'purl': purl}), pop),
                           compare.adapt_ravel({'schemaVersion': '0.1', 'components': [
                               package('r', 'example', family=family, collector='source-record')], 'edges': []},
                               case_for(pop['packages'], family=family, lifecycle='resolved-declaration'))]
                for field in ['coordinate_state', 'matched', 'expected', 'emitted', 'missing', 'extra']:
                    self.assertEqual([r[field] for r in outputs], [outputs[0][field]]*3)
                self.assertEqual(outputs[0]['coordinate_state'], 'exact')

    def test_extras_and_unknown_records_are_symmetric(self):
        pop = population('pypi')
        case = case_for(pop['packages'])
        ravel = {'schemaVersion': '0.1', 'components': [package('r1', 'example'), package('r2', 'extra')], 'edges': []}
        sdoc = syft(*[{'name': n, 'version': '1.0', 'purl': 'pkg:pypi/'+n} for n in ['example', 'extra']])
        tdoc = trivy(*[{'type': 'library', 'name': n, 'version': '1.0', 'purl': 'pkg:pypi/'+n} for n in ['example', 'extra']])
        for unknown in [False, True]:
            if unknown:
                ravel['components'].append(package('r3', 'mystery', family='', collector='new-reader'))
                sdoc['artifacts'].append({'name': 'mystery', 'type': 'new-kind'})
                tdoc['components'].append({'type': 'library', 'name': 'mystery'})
            results = [compare.adapt_ravel(ravel, case), compare.adapt_syft(sdoc, pop), compare.adapt_trivy(tdoc, pop)]
            for result in results:
                self.assertEqual(result['extra'], [('extra', '1.0')])
                self.assertEqual(result['coordinate_state'], 'scope_unresolved' if unknown else 'mismatch')
                self.assertEqual(result['difference_status'], 'provisional' if unknown else 'final')

    def test_versionless_project_gemspec_is_not_literal_unknown(self):
        case = case_for([{'id': 'root', 'name': 'example', 'version': None}], family='gem', lifecycle='declared-project')
        record = {'name': 'example', 'version': 'UNKNOWN', 'type': 'gem', 'foundBy': 'ruby-gemspec-cataloger',
                  'metadata': {'version': ''}, 'locations': [{'path': '/example.gemspec'}]}
        self.assertEqual(compare.adapt_syft(syft(record), case['expected']['populations'][0])['coordinate_state'], 'exact')
        native = {'schemaVersion': '0.1', 'components': [package('root', 'example', version='',
                   family='gem', collector='ruby-gemspec')], 'edges': []}
        self.assertEqual(compare.adapt_ravel(native, case)['coordinate_state'], 'exact')
        record['metadata']['version'] = 'UNKNOWN'
        self.assertEqual(compare.adapt_syft(syft(record), case['expected']['populations'][0])['coordinate_state'], 'mismatch')

    def test_ravel_lifecycle_filter_cannot_improve_primary_comparison(self):
        case = case_for([{'id': 'a', 'name': 'example', 'version': '1.0'}])
        native = {'schemaVersion': '0.1', 'components': [package('a', 'example'),
                   package('b', 'declared-only', collector='uv-lock')], 'edges': []}
        ravel = compare.adapt_ravel(native, case)
        syft_result = compare.adapt_syft(syft(*[{'name': n, 'version': '1.0', 'purl': 'pkg:pypi/'+n}
                                              for n in ['example', 'declared-only']]), case['expected']['populations'][0])
        self.assertEqual(ravel['coordinate_state'], 'mismatch')
        self.assertEqual(ravel['extra'], syft_result['extra'])
        self.assertTrue(ravel['native_lifecycle_audit']['differs'])
        self.assertEqual(ravel['native_lifecycle_audit']['status'], 'passed')

    def test_project_roots_are_selected_from_output_evidence_not_gold_names(self):
        pom = {'name': 'different-root', 'version': '9.0', 'purl': 'pkg:maven/group/different-root@9.0',
               'foundBy': 'java-pom-cataloger', 'metadata': {'pomProject': {'artifactId': 'different-root'}}}
        dep = {'name': 'example', 'version': '1.0', 'purl': 'pkg:maven/group/example@1.0'}
        pop = population('maven')
        pop['packages'][0]['name'] = 'group:example'
        result = compare.adapt_syft(syft(pom, dep), pop)
        self.assertEqual(result['coordinate_state'], 'exact')
        self.assertEqual(result['records'][0]['role'], 'project')
        # The same POM-like metadata inside a physical archive must remain package inventory.
        result = compare.adapt_syft(syft({**pom, 'foundBy': 'java-archive-cataloger'}, dep), pop)
        self.assertEqual(result['extra'], [('group:different-root', '9.0')])

    def test_trivy_project_graph_and_stdlib_are_not_dependencies(self):
        scope = {'bom-ref': 'scope', 'type': 'application', 'name': 'go.mod', 'properties': [
            {'name': 'aquasecurity:trivy:Class', 'value': 'lang-pkgs'},
            {'name': 'aquasecurity:trivy:Type', 'value': 'gomod'}]}
        doc = trivy(scope, {'bom-ref': 'root', 'type': 'library', 'name': 'my-project', 'purl': 'pkg:golang/my-project'},
                    {'bom-ref': 'dep', 'type': 'library', 'name': 'example', 'version': '1.0', 'purl': 'pkg:golang/example'},
                    {'bom-ref': 'runtime', 'type': 'library', 'name': 'stdlib', 'version': '1.23', 'purl': 'pkg:golang/stdlib'})
        doc['dependencies'] = [{'ref': 'scope', 'dependsOn': ['root']}, {'ref': 'root', 'dependsOn': ['dep', 'runtime']}]
        self.assertEqual(compare.adapt_trivy(doc, population('golang'))['coordinate_state'], 'exact')
        del doc['dependencies']
        self.assertEqual(compare.adapt_trivy(doc, population('golang'))['coordinate_state'], 'mismatch')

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
    def test_aggregate_requires_all_results_and_does_not_drop_unknowns(self):
        def row(state='exact', matched=1, missing=(), extra=()):
            return {'tools': {'syft': {'execution_state': 'completed', 'coordinates': {
                'coordinate_state': state, 'matched': matched, 'missing': list(missing), 'extra': list(extra)}}}}
        total = compare.aggregate([row(), row('mismatch', 1, ['a'], ['b'])], 'syft')
        self.assertEqual(total['micro_state'], 'available')
        self.assertEqual((total['matched'], total['missing'], total['extra']), (2, 1, 1))
        self.assertAlmostEqual(total['f1'], 2/3)
        for rows in [[row(), row('scope_unresolved')], [row(), {'tools': {}}], []]:
            total = compare.aggregate(rows, 'syft')
            self.assertEqual(total['micro_state'], 'incomplete')
            self.assertNotIn('precision', total)

    def test_selection_includes_all_authored_cases_and_excludes_observed_images(self):
        with tempfile.TemporaryDirectory() as td:
            c = self.make_case(Path(td))
            image = copy.deepcopy(c)
            image['descriptor']['category'] = 'observed-image'
            cases = {'test-contract': c, 'image': image}
            self.assertEqual(compare.select_cases(cases, 'all-contracts'), ['test-contract'])
            with self.assertRaises(compare.corpus.CorpusError):
                compare.select_cases(cases, 'all-contracts', 'image')
            with self.assertRaises(compare.corpus.CorpusError):
                compare.select_cases(cases, 'all-contracts', 'typo')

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
            for suffix in ['.whl', '.nupkg', '.tgz', '.gem', '.tar.gz', '.tar.bz2']:
                case['descriptor']['target']['files'][0]['path'] = 'input/example'+suffix
                self.assertTrue(compare.profile(case)['syft_nested'])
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

    def test_exit_code_depends_on_completion_for_all_tools(self):
        row = {'state': 'completed', 'tools': {t: {'execution_state': 'completed',
               'coordinates': {'coordinate_state': 'exact' if t == 'ravel' else 'mismatch'}}
               for t in ['ravel', 'syft', 'trivy']}}
        self.assertEqual(compare.exit_code([row]), 0)
        row['tools']['ravel']['coordinates']['coordinate_state'] = 'mismatch'
        row['tools']['ravel']['populations'] = [{'relations': {'dependency_edges': {'state': 'mismatch'}}}]
        self.assertEqual(compare.exit_code([row]), 0)
        row['tools']['trivy']['execution_state'] = 'adapter_error'
        self.assertEqual(compare.exit_code([row]), 2)
        self.assertEqual(compare.exit_code([], 'setup error'), 2)

    def test_recovered_summary_retains_unfinished_cases_and_prior_differences(self):
        cases = [{'id': cid, 'state': 'not_run', 'tools': {}} for cid in ('done', 'waiting')]
        coordinates = {'coordinate_state': 'mismatch', 'unclassified': [], 'expected': 1,
                       'matched': 0, 'missing': [['example', '1.0']], 'extra': []}
        row = {'id': 'done', 'state': 'completed', 'tools': {t: {
            'execution_state': 'completed', 'coordinates': coordinates, 'scan': {'seconds': 0.5}}
            for t in compare.TOOLS}}
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            compare.corpus.dump(out/'run-plan.json', {'metadata': {'suite': 'all-contracts'}, 'cases': cases})
            compare.corpus.dump(out/'done/case-results.json', row)
            compare.recover_reports(out)
            summary = (out/'summary.md').read_text()
            saved = json.loads((out/'results.json').read_text())
        self.assertEqual([r['state'] for r in saved['cases']], ['completed', 'not_run'])
        self.assertEqual(saved['totals']['ravel']['micro_state'], 'incomplete')
        self.assertEqual(saved['common_accuracy']['case_ids'], ['done'])
        self.assertIn('1 of 2 cases scored for all three tools', summary)
        self.assertIn('| Found / Expected | Matches / Reported |', summary)
        self.assertIn('0 / 1 (0.0%)', summary)
        self.assertIn('| Ravel | 1 / 2 | 0 |', summary)
        self.assertIn('Comparison incomplete', summary)

    def test_accuracy_and_timing_summarize_comparable_cases(self):
        exact = {'coordinate_state': 'exact', 'matched': 1, 'missing': [], 'extra': []}
        both = [{'id': cid, 'tools': {t: {'execution_state': 'completed',
                  'coordinates': dict(exact), 'scan': {'seconds': seconds}}
                  for t in compare.TOOLS}}
                for cid, seconds in [('ordinary', 1.0), ('unclassified', 3.0)]]
        both[1]['tools']['trivy']['coordinates']['coordinate_state'] = 'scope_unresolved'
        accuracy = compare.common_accuracy(both)
        self.assertEqual(accuracy['case_ids'], ['ordinary'])
        self.assertTrue(all(t['matched'] == 1 for t in accuracy['totals'].values()))
        timing = compare.common_timing(both)
        self.assertEqual(timing['case_ids'], ['ordinary', 'unclassified'])
        self.assertEqual(timing['totals']['trivy'], {'median_seconds': 2.0, 'sum_seconds': 4.0})


class ObservationAndFormatTests(unittest.TestCase):
    def test_open_world_observation_keeps_additions_unadjudicated(self):
        from compare_observed_images import observed_recall, observation_scope
        pop = case_for([{'id': 'p', 'name': 'example', 'version': '1.0'}],
                       family='pypi', lifecycle='installed')['expected']['populations'][0]
        pop.update(closed_world=False, evidence=['evidence/python-venv.json'])
        result = observed_recall(pop, [('example', '1.0'), ('other', '2.0')])
        self.assertEqual(observation_scope(pop), 'virtual environment interpreter visibility')
        self.assertEqual(result['observation_recall'], 1)
        self.assertEqual(result['additional_unadjudicated'], [('other', '2.0')])
        self.assertNotIn('precision', result)

    def test_format_comparison_detects_loss_with_identical_coordinates(self):
        from collections import Counter
        from compare_benchmark_formats import changes
        coordinate = ('pkg', '1.0')
        native = Counter({coordinate: 2})
        cdx = Counter({coordinate: 1})
        self.assertEqual(native.keys(), cdx.keys())
        self.assertEqual(changes(native, cdx), [
            {'coordinate': coordinate, 'native_records': 2, 'cyclonedx_records': 1}
        ])


if __name__ == '__main__':
    unittest.main()
