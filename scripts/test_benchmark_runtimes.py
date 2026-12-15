import copy
import json
import unittest

import benchmark_corpus as corpus
import benchmark_runtimes as runtimes
import compare_benchmark as compare


class RuntimeBenchmarkTests(unittest.TestCase):
    def setUp(self):
        file = 'input/nested/go.mod'
        digest = 'f'*64
        self.case = {'descriptor':{'category':'authored-contract','target':{'kind':'files','directory':'input','files':[{'path':file,'sha256':digest}]}},
                     'evidence':{file:{'sha256':digest}},
                     'expected':{'populations':[], 'runtime_requirements':[
                         {'name':'go','value':'1.23.0','relation':'minimum','scope':'nested','input':file,'selector':'/go'},
                         {'name':'go','value':'1.24.2','relation':'suggested','scope':'nested','input':file,'selector':'/toolchain'}]}}
        self.doc = {'schemaVersion':'0.1','components':[], 'edges':[], 'runtimes':[
            {'name':'go','requirement':value,'relation':relation,'scope':'/input/nested',
             'evidence':{'inputPath':'/input/nested/go.mod','inputDigest':'sha256:'+digest,'pointer':pointer}}
            for value, relation, pointer in [('1.23.0','minimum','go'),('1.24.2','suggested','toolchain')]]}

    def outcome(self, doc):
        return corpus.score_document(doc, self.case)[0]

    def test_missing_wrong_extra_and_unlocatable_declarations(self):
        self.assertEqual(self.outcome(self.doc)['status'],'passed')
        for patch in [{'requirement':'99'}, {'relation':'recorded'}, {'name':'ruby'}, {'scope':'/input'},
                      {'evidence':{'inputPath':'/input/nested/go.mod','pointer':'go','inputDigest':'sha256:wrong'}}]:
            doc = copy.deepcopy(self.doc)
            doc['runtimes'][0].update(patch)
            self.assertEqual(self.outcome(doc)['status'],'mismatch',patch)
        for key, value in [('pointer','toolchain'),('inputPath','/other/nested/go.mod')]:
            doc = copy.deepcopy(self.doc)
            doc['runtimes'][0]['evidence'][key] = value
            self.assertEqual(self.outcome(doc)['status'],'mismatch',key)
        no_runtime = {k:v for k,v in self.doc.items() if k!='runtimes'}
        self.assertEqual(len(self.outcome(no_runtime)['metrics']['runtime_requirements']['missing']),2)
        self.case['expected']['runtime_requirements'] = []
        self.assertEqual(self.outcome(no_runtime)['status'],'passed')
        self.assertEqual(len(self.outcome(self.doc)['metrics']['runtime_requirements']['extra']),2)
        self.assertEqual(self.outcome({**no_runtime,'runtimes':None})['status'],'mismatch')
        del self.case['expected']['runtime_requirements']
        self.assertEqual(corpus.score_document(self.doc,self.case),[])

    def test_input_and_scope_are_registered(self):
        rows = self.case['expected']['runtime_requirements']
        target, evidence = self.case['descriptor']['target'], self.case['evidence']
        runtimes.validate_expected(rows,target,evidence)
        for patch in [{'input':'input/missing'}, {'scope':'..'}, {'selector':'unbound'}, {'relation':'installed'}]:
            with self.assertRaises(ValueError):
                runtimes.validate_expected([{**rows[0],**patch}],target,evidence)
        with self.assertRaises(ValueError):
            runtimes.validate_expected([rows[0],rows[0]],target,evidence)

    def test_cyclonedx_must_retain_scope_and_evidence(self):
        props = [{'name':'ravel:runtimeRequirement','value':json.dumps(r)} for r in self.doc['runtimes']]
        doc = {'bomFormat':'CycloneDX','metadata':{'component':{'properties':props}}}
        self.assertEqual(runtimes.score_cyclonedx(doc, self.case)['status'], 'passed')
        props[0]['value'] = json.dumps({k:v for k,v in self.doc['runtimes'][0].items() if k != 'scope'})
        self.assertEqual(runtimes.score_cyclonedx(doc, self.case)['status'], 'mismatch')

    def test_installed_interpreter_requires_image_evidence(self):
        expected = [{'name':'node','version':'22.0.0'}]
        ev = {'collector':'node-runtime-elf','inputPath':'oci:sha256:'+'a'*64+'!/usr/local/bin/node',
              'inputDigest':'sha256:'+'b'*64}
        component = {'name':'node','version':'22.0.0','evidence':[ev]}
        def state(components):
            return runtimes.score_installed({'components':components, 'runtimes':expected}, expected)['status']
        self.assertEqual(state([]), 'mismatch')
        self.assertEqual(state([{**component, 'evidence':[{**ev, 'collector':'node-package-json'}]}]), 'mismatch')
        self.assertEqual(state([{**component, 'evidence':[{**ev, 'inputPath':'/src/node'}]}]), 'mismatch')
        self.assertEqual(state([{**component, 'version':'22.0.1'}]), 'mismatch')
        self.assertEqual(state([component, {'name':'other', 'version':'1'}]), 'passed')

    def test_runtime_only_case_cannot_earn_a_coordinate_pass(self):
        with self.assertRaises(corpus.CorpusError):
            compare.select_cases({'only':self.case},'all-contracts','only')

    def test_installed_compiler_requires_evidence_from_the_compiler(self):
        ev = {'inputPath': 'oci:sha256:'+'a'*64+'!/bin/rustc', 'inputDigest':'sha256:'+'b'*64}
        for name, collectors in [('rustc', ['rustup-channel-manifest', 'rustc-launcher-elf']), ('go', ['go-buildinfo'])]:
            evidence = [{**ev, 'collector': collector, 'pointer': 'buildinfo/goVersion'} for collector in collectors]
            expected = [{'name': name, 'version': '1.2.3'}]
            def result(name, items):
                return runtimes.score_installed({'components':[{'name':name, 'version':'1.2.3','evidence':items}]}, expected)['status']
            self.assertEqual(result(name, evidence), 'passed')
            self.assertEqual(result('stdlib', evidence), 'mismatch')
            self.assertEqual(result(name, evidence[:-1]), 'mismatch')
            if name == 'go':
                self.assertEqual(result(name, [{**evidence[0], 'pointer':''}]), 'mismatch')

    def test_installed_cyclonedx_requires_a_hashed_implementation_at_its_location(self):
        expected = [{'name':'rustc','version':'1.2.3'}]
        c = {**expected[0], 'hashes':[{'alg':'SHA-256','content':'a'*64}],
             'evidence':{'occurrences':[{'location':'/opt/stable/bin/rustc'}]}}
        def check(patch):
            doc = {'bomFormat':'CycloneDX', 'components':[{'components':[{**c, **patch}]}]}
            return runtimes.score_installed_cyclonedx(doc, expected)['status']
        self.assertEqual(check({}), 'passed')
        for patch in [{'hashes':[]}, {'name':'rust'}, {'version':'0.0'}, {'evidence':{}},
                      {'evidence':{'occurrences':[{'location':'/opt/stable/lib/libstd.so'}]}}]:
            self.assertEqual(check(patch), 'mismatch')
