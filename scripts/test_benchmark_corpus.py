"""Regression checks for benchmark scoring and input identity, without Docker."""
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

import benchmark_corpus as benchmark


def package(cid, name, version='1.0', family='pypi', collector='python-dist-info',
            path='/usr/lib/python3/site-packages/example/METADATA'):
    return {'id': cid, 'kind': 'package', 'name': name, 'version': version,
            'purl': 'pkg:'+family+'/'+name if family else '',
            'evidence': [{'collector': collector, 'inputPath': path}]}


def case_for(packages, metrics=None, closed=True, family='pypi', lifecycle='installed'):
    return {'expected': {'populations': [{
        'id': 'records', 'ecosystem': family, 'lifecycle': lifecycle,
        'identity_fields': ['name', 'version'], 'comparison': 'distinct-coordinates',
        'closed_world': closed, 'metrics': metrics or ['coordinate_recall', 'coordinate_precision'],
        'coverage': 'test population', 'evidence': ['evidence.json'], 'packages': packages,
    }]}, 'evidence': {'evidence.json': {'method': 'authored test'}}}


def score(components, case, **fields):
    return benchmark.score_document({'schemaVersion': '0.1', 'components': components, 'edges': [], **fields}, case)[0]


class ScoringTests(unittest.TestCase):
    def test_nuget_project_scope_from_a_single_framework_equality(self):
        c = case_for([{'id': 'p', 'name': 'Example.Core', 'version': '1.0'}],
                     ['root_dependencies'], family='nuget', lifecycle='declared')
        c['expected']['populations'][0]['root_dependencies'] = [{'to': 'p', 'scope': 'nuget', 'name': 'net8.0'}]
        p = package('pkg', 'Example.Core', family='nuget', collector='nuget-project')
        condition = "msbuild='$(TargetFramework)' == 'net8.0'"
        edge = {'from': 'root', 'to': 'pkg', 'kind': 'direct', 'condition': condition,
                'evidence': {'collector': 'nuget-project'}}
        doc = {'schemaVersion': '0.1', 'components': [p], 'edges': [edge]}
        self.assertEqual(benchmark.score_document(doc, c)[0]['status'], 'passed')
        for value in (condition + " Or '$(TargetFramework)' == 'net9.0'", "msbuild='$(Configuration)' == 'net8.0'"):
            with self.subTest(value=value):
                edge['condition'] = value
                result = benchmark.score_document(doc, c)[0]
                self.assertEqual(result['status'], 'mismatch')
                self.assertEqual(len(result['metrics']['root_dependencies']['unclassified_scopes']), 1)
        edge['condition'] = condition.replace('net8.0', 'net9.0')
        result = benchmark.score_document(doc, c)[0]
        self.assertEqual(result['metrics']['root_dependencies']['extra'][0][2], 'net9.0')

    def test_maven_tree_ordinary_edge_uses_recorded_scope(self):
        case = case_for([{'id': 'p', 'name': 'org.example:leaf', 'version': '1.0'}],
                        ['root_dependencies'], family='maven', lifecycle='resolved-declaration')
        case['expected']['populations'][0]['root_dependencies'] = [{'to': 'p', 'scope': 'maven', 'name': 'runtime'}]
        leaf = package('leaf', 'org.example:leaf', family='maven', collector='maven-tree')
        leaf['context'] = 'scopes=runtime'
        edge = {'from': 'root', 'to': 'leaf', 'kind': 'direct', 'evidence': {'collector': 'maven-tree'}}
        doc = {'schemaVersion': '0.1', 'components': [leaf], 'edges': [edge]}
        self.assertEqual(benchmark.score_document(doc, case)[0]['status'], 'passed')
        for value in ('', 'scopes=compile,runtime', 'scopes=provided'):
            with self.subTest(value=value):
                leaf['context'] = value
                result = benchmark.score_document(doc, case)[0]
                self.assertEqual(result['status'], 'mismatch')
                self.assertEqual(len(result['metrics']['root_dependencies']['unclassified_scopes']), 1)
        leaf['context'] = 'scopes=compile'
        result = benchmark.score_document(doc, case)[0]
        self.assertEqual(result['metrics']['root_dependencies']['extra'][0][2], 'compile')

    def test_dpkg_control_records_do_not_establish_installation(self):
        gold = [{'id': 'one', 'name': 'sample', 'version': '1.0'}]
        metadata = case_for(gold, family='deb', lifecycle='installed-metadata')
        installed = case_for(gold, family='deb', lifecycle='installed')
        for source in ('dpkg-status-fragment', 'dpkg-control-record'):
            record = package('one', 'sample', family='deb', collector=source)
            record['context'] = 'metadata='+source+';image=linux/arm64'
            self.assertEqual(score([record], metadata)['status'], 'passed')
            self.assertEqual(score([record], installed)['status'], 'mismatch')
            if source == 'dpkg-status-fragment':
                record['context'] = 'status=installed;image=linux/arm64'
                self.assertEqual(score([record], installed)['status'], 'passed')

    def test_archive_parent_and_reference_owner_are_not_interchangeable(self):
        gold = [{'id': key, 'name': key, 'version':'1.0'} for key in ['host','leaf']]
        case = case_for(gold, metrics=['containment_edges', 'archive_references'], lifecycle='artifact')
        link = {'from':'host','to':'leaf'}
        ref = {'path':'Cargo.lock','ecosystem':'cargo','name':'leaf','version':'1.0','kind':'locked'}
        case['expected']['populations'][0].update(containment_edges=[link], archive_references=[dict(ref, owner='host')])
        host, leaf = [package(k,k,collector='python-sdist') for k in ['host','leaf']]
        edge = dict(link, kind='contains')
        host['archiveReferences'] = [ref]
        self.assertEqual(score([host,leaf],case,edges=[edge])['status'], 'passed')
        for wrong in [dict(edge,kind='depends_on'),dict(edge,condition='platform'),{'from':'leaf','to':'host','kind':'contains'}]:
            self.assertEqual(score([host,leaf],case,edges=[wrong])['status'], 'mismatch')
        leaf['archiveReferences'] = host.pop('archiveReferences')
        self.assertEqual(score([host,leaf],case,edges=[edge])['status'], 'mismatch')

    def test_embedded_jars_preserve_paths_hashes_and_multiplicity(self):
        case = case_for([dict(id='p1', name='host', version='1.0')], ['embedded_jars'],
                        family='nuget', lifecycle='artifact')
        case['expected']['populations'][0]['embedded_jars'] = [
            dict(owner='p1', path=f'{k}/a.jar', name='a.jar', version=None, sha256='a'*64) for k in 'xy']
        host = package('host','host',family='nuget',collector='nuget-archive')
        children = [dict(package(k,'a.jar','',family='',collector='java-archive'),
                         kind='file', hashes=[dict(alg='SHA-256',content='a'*64)]) for k in 'xy']
        edges = [{'from':'host','to':k,'kind':'contains','evidence':{'pointer':f'/{k}/a.jar'}} for k in 'xy']
        def result(links):
            return score([host,*children],case,edges=links)['status']
        self.assertEqual(result(edges), 'passed')
        for bad in [edges[:1], edges+edges[:1], [edges[0],dict(edges[1], evidence=edges[0]['evidence'])]]:
            self.assertEqual(result(bad), 'mismatch')
        children[0]['hashes'][0]['content'] = 'b'*64
        self.assertEqual(result(edges), 'mismatch')

    def test_nuget_mixed_project_and_restore_evidence(self):
        gold = [{'id': 'a', 'name': 'tools', 'version': '1.0'}]
        declared = case_for(gold, family='nuget', lifecycle='declared')
        restored = case_for(gold, family='nuget', lifecycle='resolved-declaration')
        project = package('p', 'tools', family='nuget', collector='nuget-project')
        for source in ('nuget-lock', 'nuget-assets', 'nuget-packages-config'):
            resolved = package('r', 'tools', family='nuget', collector=source)
            for case, required, other in [(declared, project, resolved), (restored, resolved, project)]:
                with self.subTest(source=source, required=required['id']):
                    self.assertEqual(score([other], case)['status'], 'mismatch')
                    mixed = score([required, dict(other, version=None)], case)
                    self.assertEqual(mixed['status'], 'passed')
                    self.assertEqual(mixed['other_lifecycle_components'][0]['id'], other['id'])
                    for extra in [dict(required, id='extra', version=None), dict(other, evidence=[])]:
                        self.assertEqual(score([required, extra], case)['status'], 'mismatch')

    def test_npm_local_dependency_is_not_an_unreferenced_workspace(self):
        c = case_for([{'id': 'leaf', 'name': 'leaf', 'version': '1.0'}],
                     family='npm', lifecycle='resolved-declaration')
        apps = [dict(package(i, i, family='', collector='npm-lock'), kind='application')
                for i in ['leaf', 'workspace']]
        for kind in ['direct', 'direct_dev', 'optional', 'depends_on', 'requires']:
            edges = [{'from': 'root', 'to': 'leaf', 'kind': kind},
                     {'from': 'root', 'to': 'workspace', 'kind': 'project'}]
            self.assertEqual(score(apps, c, edges=edges)['status'], 'passed', kind)
        self.assertEqual(score(apps, c)['status'], 'mismatch')

    def test_digest_must_be_on_the_artifact_with_the_right_algorithm(self):
        c = case_for([{'id': 'p', 'name': 'parcel', 'version': '1.0', 'artifact_sha256': 'a'*64}],
                     ['artifact_sha256'], family='gem', lifecycle='artifact')
        parcel = package('p', 'parcel', family='gem', collector='ruby-gem')
        good = {'alg': 'SHA-256', 'content': 'a'*64}
        installed = dict(package('i', 'parcel', family='gem', collector='ruby-installed-gemspec'), hashes=[good])
        for hashes in [[], [dict(good, alg='SHA-512')], [dict(good, content='b'*64)],
                       [good, dict(good, content='b'*64)]]:
            self.assertEqual(score([dict(parcel, hashes=hashes), installed], c)['status'], 'mismatch')
        self.assertEqual(score([dict(parcel, hashes=[good])], c)['status'], 'passed')


    def test_go_replacements_keep_module_identity_and_declaration_status_separate(self):
        c=case_for([{'id':'p','name':'example.invalid/core','version':'v1.0.0'}],['go_replacements'],family='golang',lifecycle='declared')
        c['expected']['populations'][0]['replacements']=[{'package':'p','kind':'module','target':'example.invalid/fork','version':'v1.5.0'}]
        component=package('p','example.invalid/core',family='golang',collector='go-manifest');component['version']='v1.0.0'
        origin={'occurrence':'p','kind':'module_replacement','target':'example.invalid/fork@v1.5.0','status':'declared'}
        doc={'schemaVersion':'0.1','components':[component],'edges':[],'origins':[origin]}
        self.assertEqual(benchmark.score_document(doc,c)[0]['status'],'passed')
        origin['status']='inferred'
        self.assertEqual(benchmark.score_document(doc,c)[0]['status'],'mismatch')
        origin.update(status='declared',kind='local',localPath='./fork')
        self.assertEqual(benchmark.score_document(doc,c)[0]['status'],'mismatch')
        c['expected']['populations'][0]['replacements']=[{'package':'p','kind':'local','target':'./fork','version':None}]
        self.assertEqual(benchmark.score_document(doc,c)[0]['status'],'passed')
        for malformed in [{'kind':'local','target':'./fork'}, {'kind':'module','target':'https://example.invalid/fork','version':'v1.0.0'}]:
            with self.assertRaises(benchmark.CorpusError):benchmark.replacement_key(malformed)

    def test_cargo_root_scopes_preserve_conditions_and_reject_unknown_activation(self):
        c=case_for([{'id':'p','name':'core','version':'1.0'}],['root_dependencies'],family='cargo',lifecycle='resolved-declaration')
        c['expected']['populations'][0]['root_dependencies']=[{'to':'p','scope':'cargo','name':'target=cfg(windows)'}]
        component=package('p','core',family='cargo',collector='cargo-lock')
        doc={'schemaVersion':'0.1','components':[component],'edges':[{'from':'root','to':'p','kind':'direct','condition':'target=cfg(windows)'}]}
        self.assertEqual(benchmark.score_document(doc,c)[0]['status'],'passed')
        doc['edges'][0]['condition']='feature_or_target_unselected'
        result=benchmark.score_document(doc,c)[0]
        self.assertEqual(result['status'],'mismatch')
        self.assertTrue(result['metrics']['root_dependencies']['unclassified_scopes'])

    def test_root_dependencies_keep_named_scopes_separate(self):
        c=case_for([{'id':'p','name':'example','version':'1.0'}],
                   ['coordinate_recall','coordinate_precision','root_dependencies'],lifecycle='resolved-declaration')
        c['expected']['populations'][0]['root_dependencies']=[{'to':'p','scope':'extra','name':'feature'},
                                                           {'to':'p','scope':'group','name':'dev'}]
        p=package('p','example',collector='uv-lock')
        edges=[{'from':'root','to':'p','kind':'direct','condition':'extra=feature'},
               {'from':'root','to':'p','kind':'direct','condition':"python_version >= '3.11' && group=dev"}]
        doc={'schemaVersion':'0.1','components':[p],'edges':edges}
        result=benchmark.score_document(doc,c)[0]
        self.assertEqual(result['status'],'passed')
        self.assertEqual(result['metrics']['root_dependencies']['matched'],2)
        edges[0]['condition']=''
        result=benchmark.score_document(doc,c)[0]
        self.assertEqual(result['metrics']['coordinate_recall']['matched'],1)
        self.assertEqual(result['status'],'mismatch')
        self.assertEqual(len(result['metrics']['root_dependencies']['missing']),1)
        self.assertEqual(len(result['metrics']['root_dependencies']['extra']),1)

    def test_root_dependencies_do_not_count_transitive_edges_or_guess_complex_scope(self):
        c=case_for([{'id':'p','name':'example','version':'1.0'}],['root_dependencies'],lifecycle='resolved-declaration')
        c['expected']['populations'][0]['root_dependencies']=[]
        doc={'schemaVersion':'0.1','components':[package('p','example',collector='uv-lock')],
             'edges':[{'from':'p','to':'p','kind':'depends_on'}]}
        self.assertEqual(benchmark.score_document(doc,c)[0]['status'],'passed')
        doc['edges']=[{'from':'root','to':'p','kind':'direct','condition':'(group=dev || group=docs)'}]
        result=benchmark.score_document(doc,c)[0]
        self.assertEqual(result['status'],'mismatch')
        self.assertEqual(len(result['metrics']['root_dependencies']['unclassified_scopes']),1)

    def test_bundler_requires_same_section_evidence_and_same_target_pairs(self):
        registry = 'https://gems.example.invalid/'
        name = 'input/Gemfile.lock'
        text = (f'GEM\n  remote: {registry}\n  specs:\n    core (1.0)\n      leaf\n    core (1.0-java)\n      leaf\n'
                f'\nGEM\n  remote: {registry}\n  specs:\n    leaf (1.0)\n    leaf (1.0-java)\n'
                '\nPLATFORMS\n  java\n  ruby\n\nDEPENDENCIES\n  core\n')
        case = case_for([{'id':k, 'name':k, 'version':'1.0'} for k in ('core','leaf')],
                        ['source_records','record_dependencies'], family='gem', lifecycle='resolved-declaration')
        case['descriptor'] = {'target': {'directory':'input'}}
        pop = case['expected']['populations'][0]
        pop['source_records'] = []
        components, origins = [], []
        def ref(line):
            return {'input':name, 'pointer':f'/lines/{line-1}'}
        for line, key, remote in [(4,'core',2),(6,'core',2),(12,'leaf',10),(13,'leaf',10)]:
            component = package(str(line), key, family='gem', collector='bundler-lock', path=name)
            evidence = component['evidence'][0]
            evidence['line'] = line
            components.append(component)
            origins.append({'occurrence':str(line), 'kind':'declared_registry', 'status':'declared',
                            'safeUrl':registry, 'evidence':dict(evidence, line=remote)})
            pop['source_records'].append(dict(ref(line), package=key,
                                              declared_origins=[{'kind':'declared_registry','url':registry}]))
        pop['record_dependencies'] = [{'from':ref(a),'to':ref(b)} for a,b in [(4,12),(6,13)]]
        edges = [{'from':'4','to':'12','kind':'depends_on'}, {'from':'6','to':'13','kind':'depends_on'}]
        with tempfile.TemporaryDirectory() as directory:
            case['home'] = Path(directory)
            (case['home']/'input').mkdir()
            (case['home']/name).write_text(text)
            def status():
                return score(components,case,edges=edges,origins=origins)['status']
            self.assertEqual(status(), 'passed')
            edges[0]['to'], edges[1]['to'] = '13','12'
            self.assertEqual(status(), 'mismatch')
            edges[0]['to'], edges[1]['to'] = '12','13'
            origins[2]['evidence']['line'] = 2
            self.assertEqual(status(), 'mismatch')
            origins[2]['evidence']['line'] = 10
            del components[0]['evidence'][0]['line']
            self.assertEqual(status(), 'mismatch')

    def test_python_lock_record_sources_are_not_coordinate_wide(self):
        c,components,origins=self.source_record_case()
        pop=c['expected']['populations'][0];pop['ecosystem']='pypi'
        for i,(component,record,origin) in enumerate(zip(components,pop['source_records'],origins)):
            component['purl']='pkg:pypi/example@1.0'
            component['evidence'][0].update(collector='uv-lock',inputPath='/input/uv.lock',pointer=f'/package/{i}')
            record.update(input='input/uv.lock',pointer=f'/package/{i}')
            origin['evidence']=dict(component['evidence'][0])
        self.assertEqual(score(components,c,origins=origins)['status'],'passed')
        origins[0]['safeUrl'],origins[1]['safeUrl']=origins[1]['safeUrl'],origins[0]['safeUrl']
        self.assertEqual(score(components,c,origins=origins)['status'],'mismatch')

    def source_record_case(self):
        origins = [{'kind': 'download_url', 'url': 'https://'+host+'.example.invalid/example.tgz'} for host in ['a','b']]
        c = case_for([{'id': 'p', 'name': 'example', 'version': '1.0', 'declared_origins': origins}],
                     ['coordinate_recall','coordinate_precision','declared_origins','source_records'],
                     family='npm', lifecycle='resolved-declaration')
        c['descriptor'] = {'target': {'directory': 'input'}}
        pop = c['expected']['populations'][0]
        pop['source_records'] = []
        components, declared = [], []
        for i, origin in enumerate(origins):
            source = f'input/apps/{i}/package-lock.json'
            pointer = '/packages/node_modules~1example'
            pop['source_records'].append({'package':'p','input':source,'pointer':pointer,'declared_origins':[origin]})
            component = package(str(i), 'example', family='npm', collector='npm-lock', path='/'+source)
            component['evidence'][0]['pointer'] = pointer
            components.append(component)
            declared.append({'occurrence':str(i),'kind':'download_url','safeUrl':origin['url'],
                             'status':'declared','evidence':dict(component['evidence'][0])})
        return c, components, declared

    def test_equal_coordinates_keep_per_file_source_records(self):
        c, components, origins = self.source_record_case()
        result = score(components, c, origins=origins)
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(result['metrics']['coordinate_recall']['expected'], 1)
        self.assertEqual(result['metrics']['source_records']['expected'], 2)

    def test_swapped_record_origins_cannot_hide_behind_the_coordinate_union(self):
        c, components, origins = self.source_record_case()
        origins[0]['safeUrl'], origins[1]['safeUrl'] = origins[1]['safeUrl'], origins[0]['safeUrl']
        result = score(components, c, origins=origins)
        self.assertEqual(result['metrics']['declared_origins']['matched'], 2)
        self.assertEqual(result['status'], 'mismatch')
        self.assertEqual(len(result['metrics']['source_records']['missing_origins']), 2)
        self.assertEqual(len(result['metrics']['source_records']['extra_origins']), 2)

    def test_collapsed_or_extra_records_fail_even_when_coordinates_match(self):
        c, components, origins = self.source_record_case()
        result = score(components[:1], c, origins=origins)
        self.assertEqual(result['metrics']['coordinate_recall']['matched'], 1)
        self.assertEqual(len(result['metrics']['source_records']['missing']), 1)
        self.assertEqual(result['status'], 'mismatch')
        extra = package('extra', 'example', family='npm', collector='npm-lock', path='/input/extra/package-lock.json')
        extra['evidence'][0]['pointer'] = '/packages/node_modules~1example'
        result = score(components+[extra], c, origins=origins)
        self.assertEqual(result['metrics']['coordinate_precision']['emitted'], 1)
        self.assertEqual(len(result['metrics']['source_records']['extra']), 1)
        self.assertEqual(result['status'], 'mismatch')

    def test_empty_inventory_has_no_fake_precision_or_recall(self):
        c = case_for([], ['empty_inventory'])
        result = score([], c)
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(result['metrics']['empty_inventory']['emitted'], 0)
        self.assertNotIn('coordinate_precision', result['metrics'])
        self.assertEqual(score([package('extra','unexpected')], c)['status'], 'mismatch')

    def test_source_record_format_without_an_adapter_is_unsupported(self):
        c = case_for([{'id':'p','name':'example','version':'1.0'}], ['source_records'])
        c['expected']['populations'][0]['source_records'] = [{'package':'p','input':'input/pyproject.toml',
            'pointer':'/project/dependencies/0','declared_origins':[]}]
        result = score([package('p','example')], c)
        self.assertEqual(result['status'], 'unsupported')
        self.assertIn('source_records:record-format', result['unsupported'])

    def setUp(self):
        self.gold = [{'id': 'a', 'name': 'Example_Package', 'version': '1.0'}]

    def test_normalized_names_and_distinct_installations(self):
        result = score([package('x', 'example-package'), package('y', 'EXAMPLE.PACKAGE')],
                       case_for(self.gold))
        self.assertEqual(result['status'], 'passed')
        self.assertEqual(result['metrics']['coordinate_precision']['emitted'], 1)

    def test_closed_population_does_not_hide_unexpected_names(self):
        result = score([package('x', 'example-package'), package('y', 'extra')], case_for(self.gold))
        self.assertEqual(result['status'], 'mismatch')
        self.assertEqual(result['metrics']['coordinate_precision']['value'], 0.5)
        self.assertEqual(result['metrics']['coordinate_precision']['extra'], [('extra', '1.0')])

    def test_open_observation_does_not_claim_precision(self):
        result = score([package('x', 'example-package'), package('y', 'extra')],
                       case_for(self.gold, ['coordinate_recall'], closed=False))
        self.assertEqual(result['status'], 'passed')
        self.assertNotIn('coordinate_precision', result['metrics'])
        self.assertEqual(result['unreviewed_extra'], [('extra', '1.0')])

    def test_unknown_version_is_not_literal_unknown_or_guessed_release(self):
        c = case_for([{'id': 'a', 'name': 'example', 'version': None, 'version_status': 'unknown'}])
        self.assertEqual(score([package('x', 'example', '')], c)['status'], 'passed')
        for version in ['UNKNOWN', '1.0']:
            with self.subTest(version=version):
                self.assertEqual(score([package('x', 'example', version)], c)['status'], 'mismatch')

    def test_runtime_and_root_do_not_count_as_installed_dependencies(self):
        c = case_for(self.gold)
        records = [package('x', 'example-package'),
                   {**package('root', 'my-project'), 'kind': 'application'},
                   {**package('runtime', 'python'), 'kind': 'runtime'},
                   package('lock', 'declared-only', collector='uv-lock')]
        self.assertEqual(score(records, c, root={'name': 'my-project'})['status'], 'passed')

    def test_authored_installed_metadata_does_not_accept_lock_records(self):
        c = case_for(self.gold, lifecycle='installed-metadata')
        self.assertEqual(score([package('x', 'example-package', collector='uv-lock')], c)['status'], 'mismatch')
        self.assertEqual(score([package('x', 'example-package')], c)['status'], 'passed')

    def test_artifact_metadata_does_not_satisfy_installed_or_declaration_population(self):
        p = package('x', 'example-package', collector='python-wheel')
        for lifecycle in ['installed', 'installed-metadata', 'resolved-declaration']:
            with self.subTest(lifecycle=lifecycle):
                self.assertEqual(score([p], case_for(self.gold, lifecycle=lifecycle))['status'], 'mismatch')
        c = case_for(self.gold, lifecycle='artifact')
        self.assertEqual(score([p], c)['status'], 'passed')
        self.assertEqual(score([package('x', 'example-package')], c)['status'], 'mismatch')

    def test_artifact_enclosing_archive_is_scored_but_scope_label_is_not(self):
        c = case_for([{'id': 'a', 'name': 'example', 'version': '1.0'}], family='maven', lifecycle='artifact')
        outer = {**package('x', 'example', family='maven', collector='java-archive'), 'kind': 'application'}
        scope = {**package('root', 'scope', family='', collector='scope-label'), 'kind': 'application'}
        self.assertEqual(score([outer, scope], c)['status'], 'passed')
        self.assertEqual(score([{**outer, 'version': '2.0'}], c)['status'], 'mismatch')

    def test_unknown_native_schema_is_not_silently_interpreted(self):
        with self.assertRaisesRegex(benchmark.CorpusError, 'schema version'):
            score([package('x', 'example-package')], case_for(self.gold), schemaVersion='next')

    def test_document_root_only_counts_for_explicit_root_population(self):
        c = case_for([{'id': 'a', 'name': 'my-project', 'version': None}],
                     lifecycle='declared-project', family='gem')
        self.assertEqual(score([], c, root={'name': 'my-project', 'evidence': {'method': 'declared'}})['status'], 'passed')
        self.assertEqual(score([], c, root={'name': 'my-project', 'evidence': {'method': 'scope-label'}})['status'], 'mismatch')

    def test_system_and_virtual_environment_are_separate_populations(self):
        c = case_for(self.gold)
        c['evidence']['evidence.json']['method'] = {'entrypoint': '/opt/venv/bin/python', 'arguments': []}
        records = [package('venv', 'example-package', path='image.tar!/opt/venv/lib/python3/site-packages/METADATA'),
                   package('system', 'unrelated', path='image.tar!/usr/lib/python3/dist-packages/METADATA')]
        self.assertEqual(score(records, c)['status'], 'passed')
        c['evidence']['evidence.json']['method']['entrypoint'] = '/usr/bin/python3'
        self.assertEqual(score(records, c)['status'], 'mismatch')

    def test_global_npm_population_excludes_other_prefixes(self):
        c = case_for([{'id': 'a', 'name': '@scope/pkg', 'version': '1.0'}], family='npm')
        c['evidence']['evidence.json']['method'] = {'entrypoint': 'npm', 'arguments': ['list', '--global']}
        records = [package('global', 'display-name', family='npm', collector='node-package-json',
                           path='image.tar!/usr/local/lib/node_modules/@scope/pkg/package.json'),
                   package('opt', 'other', family='npm', collector='node-package-json',
                           path='image.tar!/opt/yarn/node_modules/other/package.json')]
        records[0]['purl'] = 'pkg:npm/%40scope/pkg@1.0?repository_url=https%3A%2F%2Fexample.invalid'
        self.assertEqual(score(records, c)['status'], 'passed')

    def test_missing_purl_can_be_classified_from_deno_evidence(self):
        c = case_for([{'id': 'a', 'name': '@scope/pkg', 'version': '1.0'}],
                     family='jsr', lifecycle='resolved-declaration')
        p = package('x', '@scope/pkg', family='', collector='deno-lock')
        p['evidence'][0]['pointer'] = '/jsr/@scope~1pkg@1.0'
        self.assertEqual(score([p], c)['status'], 'passed')

    def test_unclassified_record_does_not_silently_pass_closed_population(self):
        result = score([package('x', 'example-package'), package('y', 'mystery', family='', collector='new-reader')], case_for(self.gold))
        self.assertEqual(result['status'], 'mismatch')
        self.assertEqual(len(result['unclassified_components']), 1)

    def test_new_ecosystems_can_be_classified_without_purls(self):
        for family, collector in [('conan', 'conan-lock'), ('pub', 'pub-lock'),
                                  ('julia', 'julia-manifest'), ('hex', 'mix-lock')]:
            with self.subTest(family=family):
                c = case_for([{'id': 'a', 'name': 'example', 'version': '1.0'}],
                             family=family, lifecycle='resolved-declaration')
                p = package('x', 'example', family='', collector=collector)
                self.assertEqual(score([p], c)['status'], 'passed')
                p['evidence'][0]['collector'] = 'unrecognized'
                self.assertEqual(score([p], c)['status'], 'mismatch')

    def test_versionless_manifest_modules_are_not_dropped(self):
        c = case_for([{'id': 'a', 'name': 'Example', 'version': None}],
                     family='julia', lifecycle='resolved-declaration')
        p = {**package('x', 'Example', '', family='julia', collector='julia-manifest'),
             'kind': 'module'}
        self.assertEqual(score([p], c)['status'], 'passed')
        self.assertEqual(score([{**p, 'version': '1.0'}], c)['status'], 'mismatch')
        self.assertEqual(score([{**p, 'kind': 'runtime'}], c)['status'], 'mismatch')

    def test_hex_package_coordinate_is_separate_from_application_alias(self):
        c = case_for([{'id': 'a', 'name': 'actual_package', 'version': '1.0'}],
                     family='hex', lifecycle='resolved-declaration')
        p = package('x', 'app_alias', family='hex', collector='mix-lock')
        p['purl'] = 'pkg:hex/actual_package@1.0'
        self.assertEqual(score([p], c)['status'], 'passed')
        p['purl'] = 'pkg:hex/other_package@1.0'
        self.assertEqual(score([p], c)['status'], 'mismatch')

    def test_edge_direction_and_extra_edges_are_scored(self):
        c = case_for(self.gold+[{'id': 'b', 'name': 'leaf', 'version': '1.0'}],
                     ['coordinate_recall', 'dependency_edges'])
        c['expected']['populations'][0]['dependencies'] = [{'from': 'a', 'to': 'b', 'relationship': 'depends_on'}]
        records = [package('x', 'example-package'), package('y', 'leaf')]
        edges = [{'from': 'x', 'to': 'y', 'kind': 'depends_on'}]
        self.assertEqual(score(records, c, edges=edges)['status'], 'passed')
        requires = [{'from': 'x', 'to': 'y', 'kind': 'requires'},
                    {'from': 'root', 'to': 'x', 'kind': 'requires'}]
        self.assertEqual(score(records, c, edges=requires)['status'], 'passed')
        self.assertEqual(score(records, c, edges=[{'from': 'x', 'to': 'y', 'kind': 'installed'}])['status'], 'mismatch')
        self.assertEqual(score(records, c, edges=[{'from': 'y', 'to': 'x', 'kind': 'depends_on'}])['status'], 'mismatch')
        self.assertEqual(score(records, c, edges=edges+[{'from': 'y', 'to': 'x', 'kind': 'depends_on'}])['status'], 'mismatch')

    def test_inferred_or_different_url_does_not_satisfy_declared_url(self):
        c = case_for([{**self.gold[0], 'declared_distribution_url': 'https://example.invalid/a.whl'}],
                     ['coordinate_recall', 'declared_distribution_urls'])
        origin = {'occurrence': 'x', 'kind': 'download_url', 'status': 'declared', 'safeUrl': 'https://example.invalid/a.whl'}
        records = [package('x', 'example-package')]
        self.assertEqual(score(records, c, origins=[origin])['status'], 'passed')
        self.assertEqual(score(records, c, origins=[{**origin, 'status': 'inferred'}])['status'], 'mismatch')
        self.assertEqual(score(records, c, origins=[{**origin, 'safeUrl': 'https://other.invalid/a.whl'}])['status'], 'mismatch')

    def test_forbidden_package_is_scoped_to_installed_population(self):
        c = case_for(self.gold, ['coordinate_recall', 'forbidden_packages'])
        c['expected']['populations'][0]['forbidden_packages'] = [{'name': 'constraint-only', 'version': '1.0'}]
        records = [package('x', 'example-package'), package('y', 'constraint-only', collector='pip-requirements')]
        self.assertEqual(score(records, c)['status'], 'passed')
        records[1]['evidence'][0]['collector'] = 'python-dist-info'
        self.assertEqual(score(records, c)['status'], 'mismatch')

    def test_new_metric_is_unsupported_not_passed(self):
        result = score([package('x', 'example-package')], case_for(self.gold, ['new_metric']))
        self.assertEqual(result['status'], 'unsupported')

    def test_declared_origins_compare_kind_url_ref_and_subdirectory(self):
        gold = [{'id': 'a', 'name': 'example-package', 'version': '1.0', 'declared_origins': [
            {'kind': 'vcs', 'url': 'https://code.example.invalid/library.git',
             'revision': 'release/2', 'subdirectory': 'packages/core'}]}]
        case = case_for(gold, ['coordinate_recall', 'declared_origins'])
        records = [package('x', 'example-package')]
        origin = {'occurrence': 'x', 'kind': 'vcs', 'safeUrl': 'https://code.example.invalid/library.git',
                  'revision': 'release/2', 'target': 'subdirectory=packages/core', 'status': 'declared'}
        self.assertEqual(score(records, case, origins=[origin])['status'], 'passed')
        for field, value in [('kind','download_url'), ('safeUrl','https://other.example.invalid/library.git'),
                             ('revision','other'), ('target','subdirectory=elsewhere'), ('status','inferred')]:
            with self.subTest(field=field):
                result = score(records, case, origins=[{**origin, field: value}])
                self.assertEqual(result['status'], 'mismatch')
        self.assertEqual(score(records, case, origins=[{**origin, 'occurrence':'unrelated'}])['status'], 'mismatch')

    def test_declared_origins_do_not_guess_defaults_or_ignore_extra_origins(self):
        gold = [{'id': 'a', 'name': 'example-package', 'version': '1.0', 'declared_origins': []}]
        c = case_for(gold, ['declared_origins'])
        records = [package('x', 'example-package')]
        registry = {'occurrence':'x', 'kind':'declared_registry', 'safeUrl':'https://pypi.org/simple', 'status':'declared'}
        self.assertEqual(score(records, c, origins=[registry])['status'], 'mismatch')
        self.assertEqual(score(records, c, origins=[{**registry,'status':'inferred'}])['status'], 'passed')
        c['expected']['populations'][0]['packages'][0]['declared_origins'] = [{'kind':'declared_registry','url':'https://pypi.org/simple'}]
        self.assertEqual(score(records, c, origins=[])['status'], 'mismatch')
        other = {**registry, 'safeUrl':'https://other.example.invalid/simple'}
        self.assertEqual(score(records, c, origins=[registry, other])['status'], 'mismatch')

    def test_expected_origin_contract_rejects_unrepresented_fields(self):
        valid = {'kind':'vcs','url':'https://code.example.invalid/library.git','revision':'v1','subdirectory':'packages/core'}
        self.assertEqual(benchmark.expected_origin_key(valid), ('vcs',valid['url'],'v1','packages/core'))
        for patch in [{'url':'https://user:example@code.example.invalid/library.git'},
                      {'url':'https://code.example.invalid/library.git?key=example'},
                      {'url':'https://['}, {'revision':'../other'}, {'subdirectory':'../other'},
                      {'kind':'download_url'}, {'unknown':'value'}]:
            with self.subTest(patch=patch), self.assertRaises(benchmark.CorpusError):
                benchmark.expected_origin_key({**valid, **patch})

    def test_recorded_install_origins_keep_their_evidence_status(self):
        url = 'https://packages.example.invalid/example-1.0.zip'
        gold = [{'id':'a','name':'example-package','version':'1.0',
                 'recorded_origins':[{'kind':'download_url','url':url}]}]
        c = case_for(gold, ['coordinate_recall','coordinate_precision','recorded_origins'])
        native = [package('x','example-package')]
        origin = {'occurrence':'x','kind':'download_url','safeUrl':url,'status':'recorded_in_install_metadata'}
        self.assertEqual(score(native,c,origins=[origin])['status'],'passed')
        for patch in [{'status':'declared'},{'status':'inferred'},{'occurrence':'other'},
                      {'safeUrl':'https://other.example.invalid/example-1.0.zip'}]:
            with self.subTest(patch=patch):
                self.assertEqual(score(native,c,origins=[{**origin,**patch}])['status'],'mismatch')
        self.assertEqual(score(native,c,origins=[])['status'],'mismatch')
        self.assertEqual(score(native,c,origins=[origin,{**origin,'safeUrl':url+'.extra'}])['status'],'mismatch')

    def test_swift_registry_without_purl_remains_in_declared_population(self):
        gold = [{'id': 'a', 'name': 'benchmark.core', 'version': '1.2.3',
                 'declared_origins': []}]
        c = case_for(gold, ['coordinate_recall', 'coordinate_precision', 'declared_origins'],
                     family='swift', lifecycle='resolved-declaration')
        native = package('x', 'benchmark.core', '1.2.3', family='',
                         collector='swiftpm-lock', path='/input/Package.resolved')
        self.assertEqual(score([native], c)['status'], 'passed')
        self.assertEqual(score([], c)['status'], 'mismatch')
        # A registry pin's original SCM URL is not an acquisition origin.
        original_scm = {'occurrence': 'x', 'kind': 'vcs',
                        'safeUrl': 'https://code.example.invalid/benchmark-core.git',
                        'status': 'declared'}
        self.assertEqual(score([native], c, origins=[original_scm])['status'], 'mismatch')
        unknown = {**native, 'evidence': [{'collector': 'unrecognized-lock',
                                         'inputPath': '/input/Package.resolved'}]}
        self.assertEqual(score([unknown], c)['status'], 'mismatch')

    def test_serialization_rules_preserve_versions_and_scopes(self):
        self.assertEqual(benchmark.normalize('Example.ID', '1.0', 'nuget'), ('example.id', '1.0'))
        self.assertEqual(benchmark.normalize('vendor/pkg', 'v2.0', 'composer'), ('vendor/pkg', '2.0'))
        self.assertEqual(benchmark.normalize('pkg', '2:1.0-3', 'deb'), ('pkg', '2:1.0-3'))
        self.assertEqual(benchmark.normalize('https://example.invalid/Org/Repo.git', '1.0', 'swift'), ('repo', '1.0'))


class InputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def fixture(self):
        home = self.root/'cases/test-record'
        (home/'input').mkdir(parents=True)
        (home/'input/requirements.txt').write_text('example==1.0\n')
        ref = {'path': 'input/requirements.txt', 'sha256': benchmark.digest(home/'input/requirements.txt')}
        pop = case_for([{'id': 'a', 'name': 'example', 'version': '1.0'}], lifecycle='declared')['expected']['populations'][0]
        pop['evidence'] = [ref['path']]
        benchmark.dump(home/'expected.json', {'schema_version': 1, 'populations': [pop]})
        desc = {'schema_version': 1, 'id': 'test-record', 'category': 'authored-contract',
                'target': {'kind': 'files', 'directory': 'input', 'files': [ref]},
                'expectations': {'path': 'expected.json', 'sha256': benchmark.digest(home/'expected.json')},
                'evidence': [{**ref, 'method': 'authored fixture metadata'}]}
        benchmark.dump(home/'case.json', desc)
        benchmark.dump(self.root/'catalog.json', {'schema_version': 1, 'cases': [
            {'id': 'test-record', 'path': 'cases/test-record/case.json', 'sha256': benchmark.digest(home/'case.json')}]})
        return home

    def test_hash_chain_rejects_changed_inputs(self):
        home = self.fixture()
        self.assertEqual(len(benchmark.load_corpus(self.root)), 1)
        (home/'input/requirements.txt').write_text('example==9.0\n')
        with self.assertRaisesRegex(benchmark.CorpusError, 'hash mismatch'):
            benchmark.load_corpus(self.root)

    def test_unlisted_file_is_not_scanned(self):
        home = self.fixture()
        (home/'input/unlisted.txt').write_text('unexpected')
        with self.assertRaisesRegex(benchmark.CorpusError, 'unregistered fixture input'):
            benchmark.load_corpus(self.root)

    def test_unsafe_or_symlinked_path_is_rejected(self):
        (self.root/'link').symlink_to(self.root, target_is_directory=True)
        for path in ['../outside', '/absolute', 'a/../b', 'a//b', 'link/file']:
            with self.subTest(path=path), self.assertRaises(benchmark.CorpusError):
                benchmark.safe_path(self.root, path)

    def test_ambiguous_duplicate_json_key_is_rejected(self):
        p = self.root/'duplicate.json'
        p.write_text('{"name":"a","name":"b"}')
        with self.assertRaisesRegex(benchmark.CorpusError, 'duplicate JSON key'):
            benchmark.read_json(p)

    def test_rootfs_is_deterministic_and_verifies_config_identity(self):
        source = self.root/'source'
        source.mkdir()
        (source/'metadata').write_text('first-party fixture\n')
        first, second = self.root/'first.tar', self.root/'second.tar'
        benchmark.rootfs_archive(source, first)
        (source/'metadata').touch()
        benchmark.rootfs_archive(source, second)
        self.assertEqual(benchmark.digest(first), benchmark.digest(second))
        with tarfile.open(first) as archive:
            raw = archive.extractfile('config.json').read()
        target = {'config_digest': 'sha256:'+hashlib.sha256(raw).hexdigest(), 'platform': 'linux/arm64'}
        benchmark.verify_image_archive(first, target)
        with self.assertRaisesRegex(benchmark.CorpusError, 'platform mismatch'):
            benchmark.verify_image_archive(first, {**target, 'platform': 'linux/amd64'})
        with self.assertRaisesRegex(benchmark.CorpusError, 'config mismatch'):
            benchmark.verify_image_archive(first, {**target, 'config_digest': 'sha256:'+'0'*64})

    def test_report_keeps_failures_and_unrun_cases_visible(self):
        rows = [{'id': 'failed', 'category': 'authored-contract', 'status': 'scan_error', 'scan': {'exit': 137}},
                {'id': 'pending', 'category': 'observed-image', 'status': 'not_run'}]
        benchmark.write_reports(self.root, {}, rows)
        result = json.loads((self.root/'results.json').read_text())
        self.assertEqual(result['states'], {'scan_error': 1, 'not_run': 1})
        text = (self.root/'report.md').read_text()
        self.assertIn('137', text)
        self.assertIn('Not scored', text)

    def test_failed_case_does_not_stop_batch_or_return_success(self):
        self.fixture()
        corpus = benchmark.load_corpus(self.root)
        second = {**corpus[0], 'descriptor': {**corpus[0]['descriptor'], 'id': 'second-record'}}
        output = self.root.parent/(self.root.name+'-results')
        self.addCleanup(lambda: benchmark.shutil.rmtree(output, ignore_errors=True))
        argv = ['benchmark_corpus.py', '--corpus', str(self.root), '--output', str(output),
                '--ravel-image', 'test:local', '--ravel-commit', 'a'*40]
        def failed_then_passed(case, *_args):
            checkpoint = json.loads((output/'results.json').read_text())
            if case['descriptor']['id'] == 'test-record':
                self.assertEqual(checkpoint['states'], {'running': 1, 'not_run': 1})
                status = 'timeout'
            else:
                self.assertEqual(checkpoint['states'], {'timeout': 1, 'running': 1})
                status = 'passed'
            return {'id': case['descriptor']['id'], 'category': 'authored-contract', 'status': status}
        with mock.patch('sys.argv', argv), \
             mock.patch.object(benchmark, 'load_corpus', return_value=corpus+[second]), \
             mock.patch.object(benchmark.subprocess, 'check_output', side_effect=[
                 benchmark.CORPUS_COMMIT+'\n', '[{"Id":"sha256:test"}]', 'ravel test']), \
             mock.patch.object(benchmark.subprocess, 'run', return_value=mock.Mock(returncode=0)), \
             mock.patch.object(benchmark, 'run_case', side_effect=failed_then_passed) as scan, \
             mock.patch('builtins.print'):
            self.assertEqual(benchmark.main(), 1)
        self.assertEqual(scan.call_count, 2)
        self.assertEqual(json.loads((output/'results.json').read_text())['states'], {'timeout': 1, 'passed': 1})

    def test_parallel_scans_keep_order_and_report_all_failures(self):
        self.fixture()
        selected = [{'descriptor': {'id': f'case-{i}', 'category': category}}
                    for i, category in enumerate(['observed-image']*3 + ['authored-contract']*3)]
        output = self.root.parent/(self.root.name+'-results')
        self.addCleanup(lambda: benchmark.shutil.rmtree(output, ignore_errors=True))
        argv = ['benchmark_corpus.py', '--parallel', '--corpus', str(self.root), '--output', str(output),
                '--ravel-image', 'test:local', '--ravel-commit', 'a'*40]
        # Block the first two cases in each pool until both pools are busy.
        ready = threading.Barrier(4, timeout=5)
        def scan(case, image, home, timeout, policy):
            desc = case['descriptor']
            self.assertEqual(home, output.resolve()/desc['id'])
            self.assertEqual(benchmark.read_json(home/'case-results.json')['status'], 'running')
            if desc['id'] not in ('case-2', 'case-5'):
                ready.wait()
            if desc['id'] == 'case-0':
                raise OSError('pull failed')
            return dict(desc, status='timeout' if desc['id'] == 'case-3' else 'passed')
        with mock.patch('sys.argv', argv), \
             mock.patch.object(benchmark, 'load_corpus', return_value=selected), \
             mock.patch.object(benchmark.subprocess, 'check_output', side_effect=[
                 benchmark.CORPUS_COMMIT+'\n', '[{"Id":"sha256:test"}]', 'ravel test']), \
             mock.patch.object(benchmark.subprocess, 'run', return_value=mock.Mock(returncode=0)), \
             mock.patch.object(benchmark, 'run_case', side_effect=scan), \
             mock.patch.object(benchmark, 'write_reports', wraps=benchmark.write_reports) as reports, \
             mock.patch('builtins.print'):
            self.assertEqual(benchmark.main(), 1)
            self.assertEqual(reports.call_count, 2)
        result = benchmark.read_json(output/'results.json')
        self.assertEqual(result['states'], {'runner_error': 1, 'timeout': 1, 'passed': 4})
        self.assertEqual(result['cases'][0]['error'], 'OSError: pull failed')
        self.assertEqual([r['id'] for r in result['cases']], [c['descriptor']['id'] for c in selected])
        for row in result['cases']:
            self.assertEqual(benchmark.read_json(output/row['id']/'case-results.json'), row)

    def test_checkpoint_failure_keeps_later_parallel_results(self):
        rows = [dict(id=str(i), category='authored-contract', status='not_run') for i in range(3)]
        selected = [{'descriptor': row.copy()} for row in rows]
        original = benchmark.dump
        def write(path, row):
            if row['id'] == '1' and row['status'] == 'passed':
                raise OSError('checkpoint failed')
            original(path, row)
        def scan(case, *_args):
            return dict(case['descriptor'], status='passed')
        with mock.patch.object(benchmark, 'dump', side_effect=write), \
             mock.patch.object(benchmark, 'scan_one', side_effect=scan), mock.patch('builtins.print'):
            benchmark.run_parallel(selected, None, self.root, rows)
        self.assertEqual([row['status'] for row in rows], ['passed', 'runner_error', 'passed'])
        self.assertEqual(rows[1]['error'], 'OSError: checkpoint failed')

    def test_recover_stale_markdown_from_completed_parallel_results(self):
        rows = [dict(id='done', category='authored-contract', status='passed')]
        benchmark.write_reports(self.root, {'parallel': True}, rows)
        report = self.root/'report.md'
        expected = report.read_text()
        report.write_text('not_run=1')
        benchmark.recover_parallel(self.root)
        self.assertEqual(report.read_text(), expected)
        self.assertNotIn('interrupted', benchmark.read_json(self.root/'results.json')['metadata'])

    def test_recover_interrupted_parallel_scan(self):
        rows = [dict(id=str(i), category='authored-contract', status='not_run') for i in range(3)]
        benchmark.write_reports(self.root, {'parallel': True}, rows)
        for index, status in enumerate(['passed', 'running']):
            benchmark.dump(self.root/str(index)/'case-results.json', dict(rows[index], status=status))
        benchmark.recover_parallel(self.root)
        result = benchmark.read_json(self.root/'results.json')
        self.assertEqual(result['states'], {'running': 1, 'passed': 1, 'not_run': 1})
        self.assertTrue(result['metadata']['interrupted'])
        self.assertIn('The scan was interrupted', (self.root/'report.md').read_text())
        benchmark.dump(self.root/'0'/'case-results.json', rows[2])
        with self.assertRaisesRegex(benchmark.CorpusError, 'identity'):
            benchmark.recover_parallel(self.root)


if __name__ == '__main__':
    unittest.main()
