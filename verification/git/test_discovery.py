"""Scan temporary Git repositories, then check only the pinned objects and native SBOM."""
import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PROFILE = 'git-tree-discovery-v1'
LOCK = {'lockfileVersion': 3, 'packages': {'': {}, 'node_modules/demo': {'version': '1.2.3'}}}
EMPTY = {'lockfileVersion': 2, 'packages': {'': {}}}
ASSETS = {'version': 3, 'targets': {'net8.0': {'Leaf/1.2.3': {'type': 'package'}}},
          'libraries': {'Leaf/1.2.3': {'type': 'package'}}}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Discovery(unittest.TestCase):
    counts = Counter()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root/'repo'
        self.repo.mkdir()
        self.doc = self.root/'result.json'
        self.git('init', '-q')

    def git(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        cmd = ['git', '-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid', *args]
        return subprocess.check_output(cmd, cwd=self.repo, env=env, timeout=15).decode().strip()

    def file(self, name, value):
        path = self.repo/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding='utf-8')

    def scan(self):
        self.git('add', '-f', '.')
        self.git('commit', '-qm', 'Fixture')
        self.commit = self.git('rev-parse', 'HEAD')
        self.tree = self.git('rev-parse', 'HEAD^{tree}')
        subprocess.run([CLI, 'scan', '.', '--all', '--recursive', '--format', 'ravel-json', '--output', self.doc],
                       cwd=self.repo, check=True, timeout=30, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return json.loads(self.doc.read_bytes())

    def verify(self, status='verified', doc=None, commit=None, code=None, route=None):
        if doc is not None:
            self.doc.write_text(json.dumps(doc), encoding='utf-8')
        pin = commit or self.commit
        proc = subprocess.run([VERIFY, '--profile', PROFILE, '--input', self.repo, '--commit', pin,
                               '--sbom', self.doc], cwd=self.root, capture_output=True, timeout=45)
        self.assertEqual(proc.returncode, 0 if status == 'verified' else 3, proc.stderr)
        report = json.loads(proc.stdout)
        if VALIDATOR:
            VALIDATOR.validate(report)
        self.assertEqual((report['profile'], report['stage'], report['status']), (PROFILE, 'draft', status),
                         report['diagnostics'])
        self.assertEqual(report['input']['commit'], pin)
        self.assertEqual(report['subject']['sha256'], digest(self.doc))
        self.assertEqual(report['verifierBuild']['discoverySha256'], digest(VERIFY.with_name('git_discovery.py')))
        self.assertEqual(report['specRevision'], REVISION)
        proven = {c['dimension'] for c in report['claims'] if c['status'] == 'verified'}
        if status == 'verified':
            self.assertEqual(report['input']['tree'], self.tree)
            claims = {'tracked-input-routing'}
            if report['counts']['npmLocks']:
                claims.add('tracked-npm-placements')
            self.assertEqual(proven, claims)
        else:
            self.assertFalse(proven)
            self.assertEqual(report['counts'], {})
            if code:
                self.assertEqual(report['diagnostics'][0]['code'], code)
            if route:
                self.assertEqual(report['diagnostics'][0]['path'], route['source'])
                self.assertEqual(report['diagnostics'][0]['manager'], route['manager'])
        self.counts[status] += 1
        return report['counts']

    def test_multilingual(self):
        cases = ('bun-basic deno-lock-only pnpm-basic yarn-classic-basic swift-v2 cargo-basic composer-basic '
                 'poetry-basic pipenv-basic pdm-basic pub-basic conan-v1 mix-basic rebar-basic shards-v1 '
                 'renv-basic pixi-v6 cocoapods-basic gradle-basic bundler-basic uv-basic maven-basic '
                 'helm-chart nuget-assets-v3 go-vendor-basic')
        for name in cases.split():
            shutil.copytree(ROOT/'testdata/fixtures'/name, self.repo/name)
        self.file('package-lock.json', LOCK)
        self.file('requirements.txt', 'demo==1.2.3\n')
        self.file('requirements-dev.txt', 'toy==2.3.4\n')
        self.file('other/restore/project.assets.json', ASSETS)
        doc = self.scan()
        self.assertEqual(len({s['manager'] for s in doc['coverage']['inputs']}), 27)
        self.assertTrue(any(o['safeUrl'] == 'oci://charts.example/orchard' for o in doc['origins']))
        counts = self.verify()
        self.assertEqual(counts['selectedInputs'], 28)
        self.assertEqual(counts['requirementCompanions'], 1)
        for index, scope in enumerate(doc['coverage']['inputs']):
            with self.subTest(path=scope['source']):
                changed = copy.deepcopy(doc)
                del changed['coverage']['inputs'][index]
                self.verify('mismatch', changed, code='git_missing_route', route=scope)
        doc['sources'].remove('requirements.txt')
        self.verify('mismatch', doc, code='git_requirements')

    def test_tree(self):
        for directory in ('aa', 'bb', 'apps/one', '.hidden', 'dir with spaces', '日本語'):
            self.file(directory+'/package-lock.json', LOCK)
        for directory in ('node_modules', 'testdata', 'obj', 'tmp', 'vendor', 'apps/fixtures', '.cache'):
            self.file(directory+'/nested/package-lock.json', LOCK)
        self.file('ignored/PACKAGE-LOCK.JSON', LOCK)
        self.file('empty/npm-shrinkwrap.json', EMPTY)
        self.file('empty/package-lock.json', LOCK)
        doc = self.scan()
        counts = self.verify()
        self.assertEqual((counts['selectedInputs'], counts['npmLocks'], counts['placements']), (7, 7, 6))
        self.assertEqual(counts['treeEntries'], len(self.git('ls-tree', '-r', '-t', 'HEAD').splitlines()))
        self.file('untracked/package-lock.json', EMPTY)
        self.file('aa/package-lock.json', EMPTY)
        self.git('add', '.')
        self.git('commit', '-qm', 'Different tree')
        self.verify()
        self.verify('mismatch', commit=self.git('rev-parse', 'HEAD'), code='git_binding')
        self.verify('invalid_input', commit='HEAD', code='commit_pin')
        self.verify('inconclusive', commit='0'*40, code='git_object_missing')
        for mutation in ('subtree', 'duplicate', 'excluded', 'wrong collector', 'no evidence', 'omit package',
                         'wrong digest', 'empty snapshot', 'misplaced', 'wrong version', 'dirty'):
            with self.subTest(case=mutation):
                changed = copy.deepcopy(doc)
                scopes = changed['coverage']['inputs']
                rows = changed['components']
                if mutation == 'subtree':
                    changed['coverage']['inputs'] = [s for s in scopes if not s['source'].startswith('apps/')]
                    changed['inputSnapshots'] = [s for s in doc['inputSnapshots'] if not s['path'].startswith('apps/')]
                    changed['components'] = [c for c in rows if not c['evidence'][0]['inputPath'].startswith('apps/')]
                    changed['sources'] = [s for s in changed['sources'] if not s.startswith('apps/')]
                elif mutation == 'duplicate':
                    scopes.append(scopes[0])
                elif mutation == 'excluded':
                    scopes.append(dict(scopes[0], source='vendor/nested/package-lock.json'))
                elif mutation == 'wrong collector':
                    scopes[0]['manager'] = 'yarn'
                elif mutation == 'no evidence':
                    rows[0]['evidence'] = []
                elif mutation == 'omit package':
                    rows.pop()
                elif mutation == 'wrong digest':
                    changed['inputSnapshots'][0]['digest'] = 'sha256:'+'0'*64
                elif mutation == 'empty snapshot':
                    changed['inputSnapshots'] = [s for s in doc['inputSnapshots'] if not s['path'].startswith('empty/')]
                elif mutation == 'misplaced':
                    rows[0]['evidence'][0]['inputPath'] = 'testdata/nested/package-lock.json'
                elif mutation == 'wrong version':
                    rows[0]['version'] = '9.0.0'
                else:
                    changed['git'][0]['dirty'] = True
                self.verify('unsupported' if mutation == 'dirty' else 'mismatch', changed)

    def test_competing_managers(self):
        self.file('package-lock.json', LOCK)
        self.file('package.json', {'packageManager': 'npm@10.0.0'})
        self.file('yarn.lock', '# inactive\n')
        doc = self.scan()
        self.assertEqual(self.verify()['npmLocks'], 1)
        doc['coverage']['issues'] = []
        self.verify('mismatch', doc, code='git_js_selection')

    def test_executable_and_links(self):
        self.file('package-lock.json', LOCK)
        (self.repo/'package-lock.json').chmod(0o755)
        self.file('module/real.json', LOCK)
        self.scan()
        self.verify()
        # A gitlink belongs to another tree. A symlink at a lock path is
        # explicitly unsupported even if it points at a valid local file.
        self.git('update-index', '--add', '--cacheinfo', f'160000,{self.commit},external')
        self.git('commit', '-qm', 'Record gitlink')
        self.commit = self.git('rev-parse', 'HEAD')
        self.tree = self.git('rev-parse', 'HEAD^{tree}')
        unchanged = json.loads(self.doc.read_bytes())
        unchanged['git'][0]['commit'] = self.commit
        self.verify(doc=unchanged)
        (self.repo/'module/package-lock.json').symlink_to('real.json')
        self.git('add', 'module')
        self.git('commit', '-qm', 'Record symlink')
        self.verify('unsupported', commit=self.git('rev-parse', 'HEAD'), code='git_link_input')

    def test_no_selected_locks(self):
        self.file('package-lock.json', LOCK)
        self.scan()
        self.git('mv', 'package-lock.json', 'other.json')
        self.git('commit', '-qm', 'No selected input')
        self.verify('unsupported', commit=self.git('rev-parse', 'HEAD'), code='git_no_targets')

    def test_nuget_precedence(self):
        self.file('nested/obj/project.assets.json', ASSETS)
        self.file('nested/project.assets.json', ASSETS)
        self.file('nested/Other.csproj', '<Project />')
        doc = self.scan()
        self.assertEqual(doc['source'], 'nested/project.assets.json')
        self.verify()
        doc['source'] = 'nested/obj/project.assets.json'
        self.verify('mismatch', doc, code='git_missing_route')

    def test_non_npm(self):
        self.file('app/project.assets.json', ASSETS)
        self.scan()
        self.assertEqual(self.verify()['npmLocks'], 0)

    def test_legacy_gradle_alongside_unified(self):
        self.file('gradle.lockfile', 'example:core:1=compileClasspath\n')
        self.file('gradle/dependency-locks/runtimeClasspath.lockfile', 'example:core:1\n')
        doc = self.scan()
        self.assertEqual(len(doc['coverage']['inputs']), 2)
        self.assertEqual(self.verify()['selectedInputs'], 1)
        doc['coverage']['inputs'].append(dict(manager='gradle', source='fixtures/gradle.lockfile'))
        self.verify('mismatch', doc, code='git_unexpected_route')

    def test_legacy_npm(self):
        self.file('package-lock.json', {'lockfileVersion': 1, 'dependencies': {'alpha': {'version': '1.0.0'}}})
        self.scan()
        self.verify('unsupported', code='lockfile_version')

    def test_wrong_npm_collector(self):
        self.file('package-lock.json', LOCK)
        doc = self.scan()
        doc['components'][0]['evidence'][0]['collector'] = 'npm-lock-v1'
        self.verify('mismatch', doc)

    def test_unsupported_child(self):
        self.file('app/package-lock.json', LOCK)
        self.file('empty/package-lock.json', dict(EMPTY, lockfileVersion=4))
        self.scan()
        self.verify('unsupported')

    def test_missing_blob(self):
        self.file('package-lock.json', LOCK)
        self.scan()
        oid = self.git('rev-parse', 'HEAD:package-lock.json')
        blob = self.repo/'.git/objects'/oid[:2]/oid[2:]
        blob.rename(self.root/'saved-blob')
        self.verify('inconclusive', code='git_object_missing')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cli', type=Path)
    parser.add_argument('verifier', type=Path)
    parser.add_argument('--validate-schema', action='store_true')
    args = parser.parse_args()
    CLI, VERIFY = args.cli.resolve(), args.verifier.resolve()
    lean = ROOT/'verification/lean'
    spec = hashlib.sha256()
    for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'Candidate.lean', 'NpmSpec.lean',
                 '../../spec/npm-lock-v2v3-inventory-v1.md', '../../spec/profiles.json',
                 'git_discovery.py', '../../spec/git-tree-discovery-v1.md'):
        spec.update(bytes.fromhex(digest(lean/name)))
    REVISION = spec.hexdigest()
    VALIDATOR = None
    if args.validate_schema:
        from jsonschema import Draft202012Validator
        VALIDATOR = Draft202012Validator(json.loads((lean/'report.schema.json').read_bytes()))
        VALIDATOR.check_schema(VALIDATOR.schema)
    run = unittest.main(argv=[__file__], exit=False)
    if not run.result.wasSuccessful():
        raise SystemExit(1)
    counts = Discovery.counts
    print(f"Input selection from fixed Git trees: {counts['verified']} verified, {counts['mismatch']} altered reports rejected, "
          f"{counts['unsupported']} unsupported, {counts['invalid_input']} invalid inputs, {counts['inconclusive']} inconclusive. "
          "Covers 27 managers. Package placement and evidence are checked only for supported npm lockfiles.")
