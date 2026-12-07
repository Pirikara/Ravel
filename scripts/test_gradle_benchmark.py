"""Gradle memberships must preserve native input/configuration associations."""
import copy
import unittest

import benchmark_corpus as benchmark
from test_benchmark_corpus import case_for, package, score


class GradleBenchmark(unittest.TestCase):
    def fixture(self):
        case = case_for([{'id':'p','name':'invalid.example:core','version':'1.0'}],
                        ['coordinate_recall','coordinate_precision','configuration_memberships'],
                        family='maven',lifecycle='resolved-declaration')
        case['descriptor'] = {'target':{'directory':'input'}}
        case['expected']['populations'][0]['configuration_memberships'] = [
            {'package':'p','input':'input/gradle.lockfile','configurations':['compileClasspath','runtimeClasspath']},
            {'package':'p','input':'input/app/gradle.lockfile','configurations':['runtimeClasspath']}]
        components = []
        for i, path in enumerate(['/input/gradle.lockfile','/input/app/gradle.lockfile']):
            component = package(str(i),'invalid.example:core',family='maven',collector='gradle-lock',path=path)
            component['context'] = 'configurations='+('compileClasspath,runtimeClasspath' if i == 0 else 'runtimeClasspath')
            components.append(component)
        return case, components

    def test_equal_coordinates_preserve_membership_per_input(self):
        case, components = self.fixture()
        self.assertEqual(score(components,case)['status'],'passed')
        components[0]['context'] = 'configurations=runtimeClasspath,compileClasspath'
        self.assertEqual(score(components,case)['status'],'passed')
        components[1]['context'] = 'configurations=compileClasspath,runtimeClasspath'
        result = score(components,case)
        self.assertEqual(result['metrics']['coordinate_recall']['value'],1)
        self.assertEqual(result['metrics']['coordinate_precision']['value'],1)
        self.assertEqual(result['status'],'mismatch')
        self.assertEqual(len(result['metrics']['configuration_memberships']['extra']),1)

    def test_missing_malformed_or_unlocated_context_is_not_an_empty_set(self):
        case, original = self.fixture()
        for context in ['', 'runtimeClasspath', 'configurations=', 'configurations=a,,b', 'configurations=a,a']:
            with self.subTest(context=context):
                components = copy.deepcopy(original)
                components[0]['context'] = context
                result = score(components,case)
                self.assertEqual(result['status'],'mismatch')
                self.assertEqual(result['metrics']['configuration_memberships']['unclassified_memberships'],['0'])
        components = copy.deepcopy(original)
        components[0]['evidence'][0]['collector'] = 'gradle-resolved'
        self.assertEqual(score(components,case)['status'],'mismatch')

    def test_configuration_is_never_reconstructed_from_gold(self):
        case, components = self.fixture()
        case['expected']['populations'][0]['configuration_memberships'][0]['configurations'] = ['testRuntimeClasspath']
        result = score(components,case)
        self.assertEqual(result['status'],'mismatch')
        self.assertEqual(result['metrics']['configuration_memberships']['matched'],1)

    def test_unregistered_file_association_is_not_normalized_to_an_expected_path(self):
        case, components = self.fixture()
        components[1]['evidence'][0]['inputPath'] = '/input/other/gradle.lockfile'
        result = score(components,case)
        self.assertEqual(result['status'],'mismatch')
        self.assertTrue(result['metrics']['configuration_memberships']['missing'])
        self.assertTrue(result['metrics']['configuration_memberships']['extra'])
