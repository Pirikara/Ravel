"""Compare Ravel and the packaged graph verifier with the offline Arborist cases."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_inventory import HERE, LOCK, OBSERVATIONS, encode, scan, unique

PROFILE = 'npm-lock-v2v3-graph-v1'
CASES = json.loads((HERE/'fixtures/graphs.json').read_bytes(), object_pairs_hook=unique)
CLAIMS = {'locked-package-placements', 'occurrence-evidence', 'dependency-edges'}


def lock(case, version=3):
    return encode(dict(lockfileVersion=version, packages=case['packages']))


def pointer(location):
    return '/packages/' + location.replace('~', '~0').replace('/', '~1')


def expected(owner, kind, target):
    label = {'prod': 'depends_on' if owner else 'direct', 'dev': 'direct_dev',
             'optional': 'optional', 'peer': 'peer_requirement', 'peerOptional': 'peer_requirement'}[kind]
    condition = label if label in ('optional', 'peer_requirement') else ''
    return pointer(owner), label, pointer(target), condition, pointer(owner)


class GraphTest(unittest.TestCase):
    totals = Counter()

    @classmethod
    def setUpClass(cls):
        digest = hashlib.sha256()
        for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'Candidate.lean',
                     'NpmSpec.lean', '../../spec/npm-lock-v2v3-inventory-v1.md', '../../spec/profiles.json',
                     'OccurrenceGraph.lean', 'OccurrenceGraphProof.lean',
                     'Npm.lean', 'LockGraph.lean', 'LockGraphProof.lean',
                     'NpmGraphSpec.lean', 'NpmGraph.lean', 'NpmGraphProof.lean',
                     '../../spec/npm-lock-v2v3-graph-v1.md'):
            digest.update(hashlib.sha256((HERE.parent/'lean'/name).read_bytes()).digest())
        cls.revision = digest.hexdigest()

    def verify(self, raw, doc, status='verified'):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/LOCK).write_bytes(raw)
            subject = encode(doc)
            (Path(tmp)/'sbom.json').write_bytes(subject)
            result = subprocess.run([VERIFY, '--profile', PROFILE, '--input', LOCK, '--sbom', 'sbom.json'],
                                    cwd=tmp, capture_output=True, timeout=45)
        ok = status == 'verified'
        self.assertEqual(result.returncode, 0 if ok else 3, result)
        report = json.loads(result.stdout, object_pairs_hook=unique)
        if VALIDATOR:
            VALIDATOR.validate(report)
        self.assertEqual(report['profile'], PROFILE)
        self.assertEqual(report['stage'], 'draft')
        self.assertEqual(report['specRevision'], self.revision)
        self.assertEqual(report['input']['sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(report['subject']['sha256'], hashlib.sha256(subject).hexdigest())
        self.assertEqual(report['status'], status, report['diagnostics'])
        self.assertEqual({c['dimension'] for c in report['claims'] if c['status'] == 'verified'},
                         CLAIMS if ok else set())
        if status == 'mismatch':
            self.assertEqual(report['diagnostics'][0]['code'], 'dependency_edges')
        if ok:
            self.assertEqual(report['counts'], dict(placements=len(doc['components']), edges=len(doc['edges'])))
        self.totals[status] += 1

    def test_arborist(self):
        for case in CASES:
            for version in (2, 3):
                with self.subTest(case=case['id'], version=version):
                    raw = lock(case, version)
                    doc = json.loads(scan(raw, CLI), object_pairs_hook=unique)
                    paths = {c['id']: c['evidence'][0]['pointer'] for c in doc['components']}
                    paths['root'] = pointer('')
                    self.assertCountEqual(paths.values(), [pointer(p) for p, rec in case['packages'].items()
                                                          if not rec.get('link')])
                    self.assertCountEqual(
                        [(paths[e['from']], e['kind'], paths[e['to']], e.get('condition', ''),
                          e['evidence']['pointer']) for e in doc['edges']],
                        [expected(*edge) for edge in case['edges']])
                    self.verify(raw, doc)

    def test_npm_generated(self):
        for inventory in OBSERVATIONS['inventories']:
            for name, digest in inventory['locks'].items():
                with self.subTest(lock=name):
                    raw = (HERE/'fixtures'/name).read_bytes()
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                    self.verify(raw, json.loads(scan(raw, CLI)))

    def test_mutations(self):
        raw = lock(next(c for c in CASES if c['id'] == 'scoped-shadowing'))
        doc = json.loads(scan(raw, CLI))
        ids = {c['evidence'][0]['pointer']: c['id'] for c in doc['components']}
        shared = ids[pointer('node_modules/shared')]
        nested = ids[pointer('node_modules/@demo/app/node_modules/shared')]
        index = next(i for i, e in enumerate(doc['edges']) if e['to'] == nested)
        for key, value in [('to', shared), ('from', 'root'), ('to', 'absent'),
                           ('kind', 'direct_dev'), ('condition', 'optional'),
                           ('pointer', pointer('')), ('inputDigest', 'sha256:'+'0'*64)]:
            with self.subTest(field=key, value=value):
                changed = deepcopy(doc)
                edge = changed['edges'][index]
                if key in ('pointer', 'inputDigest'):
                    edge = edge['evidence']
                edge[key] = value
                self.verify(raw, changed, 'mismatch')
        edges = doc['edges']
        self.verify(raw, dict(doc, edges=edges[1:]), 'mismatch')
        self.verify(raw, dict(doc, edges=edges+[edges[0]]), 'mismatch')
        # Preserve the count while replacing one distinct dependency with a duplicate.
        self.verify(raw, dict(doc, edges=[edges[1]]+edges[1:]), 'mismatch')
        # IDs are local references. A consistent relabeling and permutation must pass.
        for c in doc['components']:
            c['id'] = 'new-' + c['id']
        for edge in edges:
            for key in ('from', 'to'):
                if edge[key] != 'root':
                    edge[key] = 'new-' + edge[key]
        doc['components'].reverse()
        edges.reverse()
        self.verify(raw, doc)

    def test_private_peer(self):
        raw = lock(next(c for c in CASES if c['id'] == 'private-peer'))
        doc = json.loads(scan(raw, CLI))
        records = {c['evidence'][0]['pointer']: c for c in doc['components']}
        plugin = records[pointer('node_modules/plugin')]
        for base in ('', 'node_modules/plugin/'):
            target = records[pointer(base+'node_modules/host')]
            extra = {'from': plugin['id'], 'to': target['id'], 'kind': 'peer_requirement',
                     'condition': 'peer_requirement', 'evidence': plugin['evidence'][0]}
            self.verify(raw, dict(doc, edges=doc['edges']+[extra]), 'mismatch')

    def test_boundaries(self):
        case = deepcopy(next(c for c in CASES if c['id'] == 'workspace'))
        doc = json.loads(scan(lock(case), CLI))
        self.verify(b'{', doc, 'invalid_input')
        self.verify(lock(case, 4), doc, 'unsupported')
        root_only = deepcopy(case)
        root_only['packages']['']['workspaces'] = ['*']
        self.verify(lock(root_only), doc, 'unsupported')
        for value in (False, None, 'true', 1):
            case['packages']['node_modules/app']['link'] = value
            self.verify(lock(case), doc, 'unsupported')
        case = deepcopy(next(c for c in CASES if c['id'] == 'scoped-shadowing'))
        case['packages']['']['dependencies']['left'] = '1 || 2'
        self.verify(lock(case), doc, 'unsupported')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cli', type=Path)
    parser.add_argument('verify', type=Path)
    parser.add_argument('--validate-schema', action='store_true')
    args = parser.parse_args()
    CLI, VERIFY = args.cli.resolve(), args.verify.resolve()
    VALIDATOR = None
    if args.validate_schema:
        from jsonschema import Draft202012Validator
        VALIDATOR = Draft202012Validator(json.loads((HERE.parent/'lean/report.schema.json').read_bytes()))
        VALIDATOR.check_schema(VALIDATOR.schema)
    result = unittest.main(argv=[__file__], exit=False).result
    if not result.wasSuccessful():
        raise SystemExit(1)
    counts = GraphTest.totals
    print(f"npm dependency graphs (draft): {counts['verified']} verified, {counts['mismatch']} altered reports rejected, "
          f"{counts['invalid_input']} invalid inputs, {counts['unsupported']} unsupported.")
