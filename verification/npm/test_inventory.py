"""Run with the Ravel CLI and optionally the packaged verifier. All scans are offline."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from inventory import Invalid, Mismatch, Unsupported, compare, inventory, unique

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1]/'testdata/fixtures'
LOCK = 'package-lock.json'
OBSERVATIONS = json.loads((HERE/'fixtures/npm12.json').read_bytes(), object_pairs_hook=unique)
TOP = 'node_modules/@demo/leaf'
NESTED = 'node_modules/app/node_modules/@demo/leaf'


def encode(value):
    return json.dumps(value).encode()


def sample():
    return dict(lockfileVersion=3, packages={
        '': {'name': 'project', 'version': '1.0.0'},
        TOP: {'version': '1.0.0'},
        'node_modules/app': {'version': '2.0.0'},
        NESTED: {'version': '1.0.0'},
    })


def scan(raw, cli=None):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/LOCK
        path.write_bytes(raw)
        return subprocess.run([cli or CLI, 'scan', LOCK, '--format', 'ravel-json'],
                              cwd=tmp, check=True, capture_output=True, timeout=30).stdout


class InventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.totals = Counter()
        cls.profile = 'npm-lock-v2v3-inventory-v1'
        registry = json.loads((HERE.parents[1]/'spec/profiles.json').read_bytes())
        cls.stages = [p['stage'] for p in registry['profiles'] if p['id'] == cls.profile]
        if not VERIFY:
            return
        lean = HERE.parent/'lean'
        if VALIDATOR:
            VALIDATOR.check_schema(VALIDATOR.schema)
        digest = hashlib.sha256()
        for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'Candidate.lean',
                     'NpmSpec.lean', '../../spec/npm-lock-v2v3-inventory-v1.md', '../../spec/profiles.json'):
            digest.update(hashlib.sha256((lean/name).read_bytes()).digest())
        cls.revision = digest.hexdigest()
        cls.build = {}
        for key, file in [('launcherSha256', VERIFY), ('readerSha256', VERIFY.with_name('dpkg-reader'))]:
            with file.open('rb') as f:
                cls.build[key] = hashlib.file_digest(f, 'sha256').hexdigest()

    def verify(self, raw, subject, path, status, count=None):
        if not VERIFY:
            return
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/LOCK).write_bytes(raw)
            (Path(tmp)/'sbom.json').write_bytes(subject)
            result = subprocess.run([VERIFY, '--profile', self.profile, '--input', LOCK,
                                     '--source-path', path, '--sbom', 'sbom.json'],
                                    cwd=tmp, capture_output=True, timeout=45)
        ok = status == 'verified'
        self.assertEqual(result.returncode, 0 if ok else 3, result)
        try:
            doc = json.loads(result.stdout, object_pairs_hook=unique)
        except ValueError as exc:
            self.fail(f'invalid verifier report: {exc}')
        if VALIDATOR:
            VALIDATOR.validate(doc)
        self.assertEqual(doc['schemaVersion'], '2')
        self.assertEqual(doc['profile'], self.profile)
        self.assertEqual(doc['stage'], 'formal')
        self.assertEqual(self.stages, [doc['stage']])
        self.assertEqual(doc['status'], status, doc['diagnostics'])
        self.assertEqual(doc['specRevision'], self.revision)
        self.assertEqual(doc['verifierBuild'], self.build)
        self.assertEqual(doc['input'], dict(kind='npm-lock-file', path=path,
                                            sha256=hashlib.sha256(raw).hexdigest()))
        self.assertEqual(doc['subject']['sha256'], hashlib.sha256(subject).hexdigest())
        self.assertEqual(doc['counts'], dict(placements=count) if ok else {})
        self.assertEqual(bool(doc['diagnostics']), not ok)
        claims = {c['dimension']: c['status'] for c in doc['claims']}
        self.assertEqual({k for k in claims if claims[k] == 'verified'},
                         {'locked-package-placements', 'occurrence-evidence'} if ok else set())
        for excluded in ('dependency-edges', 'installed-membership', 'project-root', 'origin'):
            self.assertEqual(claims[excluded], 'not_checked')
        self.totals[status] += 1

    def check(self, raw, subject=b'{}', path=LOCK):
        try:
            count = compare(raw, subject, path)
        except (Invalid, Unsupported, Mismatch) as exc:
            statuses = {Invalid: 'invalid_input', Unsupported: 'unsupported', Mismatch: 'mismatch'}
            self.verify(raw, subject, path, statuses[type(exc)])
            raise
        self.verify(raw, subject, path, 'verified', count)
        return count

    def test_scoped_ancestor_and_pointer_escapes(self):
        doc = sample()
        doc['packages'][TOP + '/node_modules/a~b'] = {'version': '0.1.0'}
        doc['packages'][TOP + '/node_modules/@scope/name'] = {'version': '0.0.0'}
        raw = encode(doc)
        subject = scan(raw)
        self.assertIn(b'node_modules~1@demo~1leaf~1node_modules~1a~0b', subject)
        self.assertEqual(self.check(raw, subject), 5)

    def test_boundary_forms(self):
        for record in ({'version': '1.0.0-rc.1'}, {'version': '01.0.0'}, {'link': False},
                       {'resolved': 'https://example.test/.tgz'}, {'resolved': 'https://a/b c.tgz'}):
            doc = sample()
            doc['packages'][TOP].update(record)
            with self.subTest(record=record), self.assertRaises(Unsupported):
                self.check(encode(doc))
        for key in ('node_modules/@scope', 'node_modules/a/', 'node_modules/a/b', 'node_modules//b'):
            doc = sample()
            doc['packages'][key] = {'version': '1.0.0'}
            with self.subTest(key=key), self.assertRaises(Unsupported):
                self.check(encode(doc))
        for value in (None, False, 3.0, '2'):
            with self.subTest(value=value), self.assertRaises(Invalid):
                self.check(encode(dict(sample(), lockfileVersion=value)))
        for record in (None, {}, {'version': 0}, {'version': '1.0.0', 'dependencies': []}):
            doc = sample()
            doc['packages'][TOP] = record
            with self.subTest(record=record), self.assertRaises(Invalid):
                self.check(encode(doc))

    def test_pinned_npm_inventories(self):
        # Compare independently observed locations, including repeated coordinates.
        self.assertEqual(len(OBSERVATIONS['inventories']), 2)
        self.assertEqual(len({f for group in OBSERVATIONS['inventories'] for f in group['locks']}), 4)
        def rows(values):
            return sorted([pointer.removeprefix('/packages/').replace('~1', '/').replace('~0', '~'),
                           name, version] for pointer, name, version in values)

        def check(raw, expected):
            self.assertEqual(rows((p, *nv) for p, nv in inventory(raw).items()), expected)
            subject = scan(raw)
            items = json.loads(subject)['components']
            self.assertEqual(rows((c['evidence'][0]['pointer'], c['name'], c['version'])
                                  for c in items), expected)
            self.assertEqual(self.check(raw, subject), len(expected))

        for group in OBSERVATIONS['inventories']:
            self.assertEqual(len(group['locks']), 2)
            for file, digest in group['locks'].items():
                with self.subTest(file=file):
                    raw = (HERE/'fixtures'/file).read_bytes()
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                    check(raw, group['placements'])
                    doc = json.loads(raw)
                    if doc['lockfileVersion'] == 2:
                        doc['dependencies'] = {'phantom': {'version': '9.9.9'}}
                        check(encode(doc), group['placements'])

    def test_npm_selector_kinds(self):
        self.assertEqual(len(OBSERVATIONS['selectors']), 15)
        for key in ('.', '..', '.local'):
            self.assertEqual(OBSERVATIONS['selectors'][key], 'directory')
        self.assertTrue({'file', 'directory', 'alias', 'git', 'remote', 'version', 'range', 'tag'}
                        <= set(OBSERVATIONS['selectors'].values()))
        for selector, kind in OBSERVATIONS['selectors'].items():
            with self.subTest(selector=selector):
                doc = sample()
                doc['packages']['']['dependencies'] = {'app': selector}
                raw = encode(doc)
                if kind in ('range', 'version', 'tag'):
                    self.assertEqual(self.check(raw, scan(raw)), 3)
                else:
                    with self.assertRaises(Unsupported):
                        self.check(raw)

    def test_npm_generated_and_synthetic(self):
        for file, count in [(FIXTURES/'npm-v2'/LOCK, 1),
                            (FIXTURES/'npm-v3-orphan'/LOCK, 2),
                            (FIXTURES/'npm-v3-stale'/LOCK, 2),
                            (FIXTURES/'npm-artifact-sources'/LOCK, 2),
                            (FIXTURES.parent/'licenses/npm-v2'/LOCK, 11),
                            (FIXTURES.parent/'licenses/npm-v3'/LOCK, 11)]:
            with self.subTest(file=file):
                raw = file.read_bytes()
                self.assertEqual(self.check(raw, scan(raw), LOCK), count)
        for version in (2, 3):
            doc = sample()
            doc['lockfileVersion'] = version
            raw = encode(doc).replace(b'@demo/', br'\u0040demo\u002f')
            self.assertEqual(self.check(raw, scan(raw), LOCK), 3)

    def test_unsupported_scannable_locks(self):
        for fixture in ('npm-v1-generated-12', 'npm-v4-generated-12', 'npm-v3-alias-generated-11',
                        'npm-workspace-graph', 'npm-workspace-missing-name'):
            raw = (FIXTURES/fixture/LOCK).read_bytes()
            subject = scan(raw)
            with self.subTest(fixture=fixture), self.assertRaises(Unsupported):
                self.check(raw, subject)

    def test_empty(self):
        raw = encode(dict(lockfileVersion=3, packages={'': {}}))
        subject = scan(raw)
        self.assertEqual(self.check(raw, subject, LOCK), 0)
        with self.assertRaises(Mismatch):
            self.check(raw+b'\n', subject, LOCK)
        altered = json.loads(subject)
        del altered['inputSnapshots']
        with self.assertRaises(Mismatch):
            self.check(raw, encode(altered), LOCK)

    def test_malformed(self):
        for raw in (b'{}', b'{"lockfileVersion":3,"packages":{}}',
                    br'{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/\u0061":{}}}',
                    encode(sample()) + b'{}', encode(sample())[:-1],
                    b'{"bad":"\xff"}', br'{"bad":"\udfff"}', b'{"bad":NaN}',
                    encode(sample()).replace(b'"version": "1.0.0"', b'"other": 0')):
            with self.subTest(raw=raw), self.assertRaises(Invalid):
                self.check(raw)

    def test_no_partial_credit(self):
        for override in [{'link': True}, {'resolved': 'file:../app'},
                         {'resolved': 'git+https://example.test/p.git#main'},
                         {'name': '@other/leaf'}, {'workspaces': ['lib/*']},
                         {'patched': {}}, {'inBundle': True}]:
            doc = sample()
            doc['packages'][NESTED].update(override)
            with self.subTest(override=override), self.assertRaises(Unsupported):
                self.check(encode(doc))
        for selector in ('npm:other@1', 'file:./other', 'workspace:*', 'org/repo', 'git+ssh://example.test/p',
                         ' lib.tGz\t', r'..\local', r'lib\child', ' .'):
            doc = sample()
            doc['packages']['']['dependencies'] = {'app': selector}
            with self.subTest(selector=selector), self.assertRaises(Unsupported):
                self.check(encode(doc))
        for group in ('devDependencies', 'optionalDependencies', 'peerDependencies'):
            doc = sample()
            doc['packages'][NESTED][group] = {'lib': 'lib.tgz'}
            with self.subTest(group=group), self.assertRaises(Unsupported):
                self.check(encode(doc))
        for version in (1, 4):
            with self.assertRaises(Unsupported):
                self.check(encode(dict(sample(), lockfileVersion=version)))
        doc = sample()
        doc['packages']['packages/inner'] = {'version': '1.0.0'}
        with self.assertRaises(Unsupported):
            self.check(encode(doc))

    def test_invalid_documents(self):
        raw = encode(sample())
        for value in (b'null', b'[]', b'{"bad":true} []', b'{"bad":NaN}', br'{"bad":"\ud800"}'):
            with self.subTest(value=value), self.assertRaises(Invalid):
                self.check(raw, value)

    def test_numeric_metadata(self):
        raw = encode(sample())
        subject = scan(raw).lstrip()
        for token in (b'1e999', b'-1e999'):
            self.assertEqual(self.check(raw, b'{"extra":' + token + b',' + subject[1:]), 3)
        for token in (b'Infinity', b'-Infinity', b'NaN'):
            with self.assertRaises(Invalid):
                self.check(raw, b'{"extra":' + token + b',' + subject[1:])

    def test_wrong_output(self):
        raw = encode(sample())
        good = json.loads(scan(raw))
        good['components'].reverse()
        self.assertEqual(self.check(raw, encode(good), LOCK), 3)
        for label in ('drop', 'extra-root', 'duplicate-id', 'same-placement', 'name',
                      'kind', 'version', 'digest', 'method', 'path', 'line', 'snapshot',
                      'root-id', 'blank-id', 'extra-evidence', 'unknown-manager', 'wrong-snapshot-kind'):
            doc = deepcopy(good)
            items = doc['components']
            leaf, other = [c for c in items if c['name'] == '@demo/leaf']
            evidence = leaf['evidence'][0]
            if label == 'drop':
                items.remove(leaf)
            elif label == 'extra-root':
                items.append(dict(leaf, name='project', id='extra'))
            elif label == 'duplicate-id':
                leaf['id'] = other['id']
            elif label in ('root-id', 'blank-id'):
                leaf['id'] = 'root' if label == 'root-id' else ''
            elif label == 'extra-evidence':
                leaf['evidence'] *= 2
            elif label == 'unknown-manager':
                doc['coverage']['manager'] = 'other'
            elif label == 'wrong-snapshot-kind':
                doc['inputSnapshots'][0]['kind'] = 'other'
            elif label == 'same-placement':
                leaf['evidence'] = other['evidence']
            elif label in ('name', 'kind', 'version'):
                leaf[label] = 'leaf'
            elif label == 'snapshot':
                doc['inputSnapshots'] *= 2
            else:
                key = {'digest': 'inputDigest', 'path': 'inputPath'}.get(label, label)
                evidence[key] = False if key == 'line' else 'other'
            with self.subTest(label=label), self.assertRaises(Mismatch):
                self.check(raw, encode(doc), LOCK)
        with self.assertRaises(Mismatch):
            self.check(raw, encode(good), 'other/package-lock.json')
        with self.assertRaises(Invalid):
            self.check(raw, br'{"compon\u0065nts":[],'+encode(good)[1:], LOCK)

    def exercise_edits(self):
        from mutations import variants
        locks = [encode(sample()), encode(dict(lockfileVersion=2, packages={'': {}}))]
        for raw in locks:
            self.check(raw, scan(raw))
        hits = []
        with tempfile.TemporaryDirectory() as tmp:
            for label, cli in variants(Path(tmp).resolve()):
                raw = locks[1 if label == 'lose-empty-snapshot' else 0]
                subject = scan(raw, cli)
                with self.assertRaises(Mismatch, msg=label):
                    self.check(raw, subject)
                hits.append(label)
                print('Rejected incorrect npm output:', label, flush=True)
        self.assertEqual(len(hits), 6)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('verifier', type=Path, nargs='?')
    parser.add_argument('--validate-schema', action='store_true')
    parser.add_argument('--mutations', action='store_true')
    args = parser.parse_args()
    if args.mutations and not args.verifier:
        parser.error('--mutations requires the compiled verifier')
    CLI = args.ravel.resolve(strict=True)
    VERIFY = args.verifier.resolve(strict=True) if args.verifier else None
    VALIDATOR = None
    if args.validate_schema:
        from jsonschema import Draft202012Validator
        VALIDATOR = Draft202012Validator(json.loads((HERE.parent/'lean/report.schema.json').read_bytes()))
    run = unittest.main(argv=[sys.argv[0]], exit=False)
    if not run.result.wasSuccessful():
        raise SystemExit(1)
    if VERIFY:
        counts = InventoryTest.totals
        print(f"Python and Lean agreed on {sum(counts.values())} npm placement checks "
              f"({counts['verified']} verified, {counts['mismatch']} mismatches, "
              f"{counts['invalid_input']} invalid inputs, {counts['unsupported']} unsupported).")
        if args.mutations:
            InventoryTest().exercise_edits()
            print('Incorrect output was detected for all 6 injected npm collection faults.')
