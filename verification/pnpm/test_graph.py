"""Run the packaged verifier on native output, independently checking peer contexts."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PROFILE = 'pnpm-lock-v9-graph-v1'
LOCK = 'pnpm-lock.yaml'
PEERS = (HERE/'peers.yaml').read_bytes()
WORKSPACE = (HERE/'workspace.yaml').read_bytes()
EMPTY = b"lockfileVersion: '9.0'\nimporters:\n  .: {}\n"
CLAIMS = {'locked-package-placements', 'occurrence-evidence', 'dependency-edges'}


def scan(raw):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp)/LOCK).write_bytes(raw)
        return json.loads(subprocess.run([CLI, 'scan', LOCK, '--format', 'ravel-json'],
                                         cwd=tmp, capture_output=True, check=True, timeout=30).stdout)


def pointer_map(doc):
    return {c['id']: c['evidence'][0]['pointer'] for c in doc['components']}


def workspace_peers():
    # This tiny two-project workspace was generated with pnpm 10.33.0.
    # Optionally refresh the observations using only the pinned lock.
    peers = {'packages/a': '18.2.0', 'packages/b': '18.3.1'}
    if not REPLAY:
        return peers
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root/LOCK).write_bytes(WORKSPACE)
        (root/'package.json').write_text('{}')
        (root/'pnpm-workspace.yaml').write_text("packages: ['packages/*']\n")
        for name, version in peers.items():
            (root/name).mkdir(parents=True)
            deps = {'react': version, 'react-dom': '18.2.0'}
            (root/name/'package.json').write_text(json.dumps(dict(dependencies=deps)))
        cmd = ['pnpm', '-r', 'list', '--lockfile-only', '--depth', '1', '--json']
        listing = json.loads(subprocess.run(cmd, cwd=root, capture_output=True, check=True, timeout=30).stdout)
        observed = {}
        for item in listing:
            if 'dependencies' in item:
                package = item['dependencies']['react-dom']
                if package['version'] != '18.2.0':
                    raise AssertionError(package)
                observed[Path(item['path']).resolve().relative_to(root).as_posix()] = package['dependencies']['react']['version']
        if observed != peers or (root/LOCK).read_bytes() != WORKSPACE:
            raise AssertionError(observed)
        return observed


class GraphTest(unittest.TestCase):
    totals = Counter()

    @classmethod
    def setUpClass(cls):
        digest = hashlib.sha256()
        for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'Candidate.lean',
                     'NpmSpec.lean', '../../spec/npm-lock-v2v3-inventory-v1.md', '../../spec/profiles.json',
                     'OccurrenceGraph.lean', 'OccurrenceGraphProof.lean', 'Npm.lean',
                     'LockGraph.lean', 'LockGraphProof.lean', 'PnpmLock.lean', 'PnpmGraphSpec.lean',
                     'PnpmGraph.lean', 'PnpmGraphProof.lean', '../../spec/pnpm-lock-v9-graph-v1.md'):
            digest.update(hashlib.sha256((HERE.parent/'lean'/name).read_bytes()).digest())
        cls.revision = digest.hexdigest()

    def verify(self, raw, doc, status='verified', code=None):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/LOCK).write_bytes(raw)
            subject = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
            (Path(tmp)/'sbom.json').write_bytes(subject)
            result = subprocess.run([VERIFY, '--profile', PROFILE, '--input', LOCK, '--sbom', 'sbom.json'],
                                    cwd=tmp, capture_output=True, timeout=45)
        ok = status == 'verified'
        self.assertEqual(result.returncode, 0 if ok else 3, result)
        report = json.loads(result.stdout)
        if VALIDATOR:
            VALIDATOR.validate(report)
        self.assertEqual(report['profile'], PROFILE)
        self.assertEqual(report['stage'], 'draft')
        self.assertEqual(report['specRevision'], self.revision)
        self.assertEqual(report['input'], dict(kind='pnpm-lock-file', path=LOCK, sha256=hashlib.sha256(raw).hexdigest()))
        self.assertEqual(report['subject']['sha256'], hashlib.sha256(subject).hexdigest())
        self.assertEqual(report['status'], status, report['diagnostics'])
        self.assertEqual({c['dimension'] for c in report['claims'] if c['status'] == 'verified'},
                         CLAIMS if ok else set())
        if code:
            self.assertEqual(report['diagnostics'][0]['code'], code)
        if ok:
            self.assertEqual(report['counts'], dict(placements=len(doc['components']), edges=len(doc['edges'])))
        self.totals[status] += 1

    def test_workspace(self):
        doc = scan(WORKSPACE)
        self.verify(WORKSPACE, doc)
        pointers = pointer_map(doc)
        edges = []
        for path, peer in workspace_peers().items():
            edge, = [e for e in doc['edges'] if e['from'] == 'root' and e.get('condition') == 'workspace=' + path
                     and e['evidence']['pointer'].endswith('/react-dom/version')]
            edges.append(edge)
            renderer = edge['to']
            self.assertEqual(pointers[renderer], f'/documents/0/snapshots/react-dom@18.2.0(react@{peer})')
            self.assertIn((renderer, '/documents/0/snapshots/react@' + peer),
                          [(e['from'], pointers[e['to']]) for e in doc['edges']])
        # Same package coordinates and edge count, wrong peer assignments.
        a, b = edges
        a['to'], b['to'] = b['to'], a['to']
        self.verify(WORKSPACE, doc, 'mismatch', 'dependency_edges')

    def test_projection(self):
        doc = scan(PEERS)
        self.verify(PEERS, doc)
        ids = {p.split('/')[-1]: i for i, p in pointer_map(doc).items()}
        self.assertEqual(len(ids), 6)
        self.assertEqual(len(doc['edges']), 9)
        first, second = [ids[f'@demo~1adapter@2.0.0(host@{v}.0.0)'] for v in (3, 4)]
        for change in ('target', 'owner', 'condition', 'kind', 'pointer', 'digest',
                       'missing', 'duplicate', 'extra', 'unknown'):
            with self.subTest(change=change):
                bad = deepcopy(doc)
                edges = bad['edges']
                child = next(e for e in edges if e['from'] == first)
                parent = next(e for e in edges if e['to'] == second and e['from'] != 'root')
                if change == 'target':
                    parent['to'] = first
                elif change == 'owner':
                    child['from'] = second
                elif change == 'condition':
                    self.assertEqual(parent.pop('condition'), 'optional')
                elif change == 'kind':
                    child['kind'] = 'direct'
                elif change == 'pointer':
                    child['evidence']['pointer'] = '/packages'
                elif change == 'digest':
                    child['evidence']['inputDigest'] = 'sha256:' + '0'*64
                elif change == 'missing':
                    edges.remove(child)
                elif change == 'duplicate':
                    edges.append(child)
                elif change == 'extra':
                    edges.append(dict(child, to=second))
                else:
                    parent['to'] = 'missing'
                self.verify(PEERS, bad, 'mismatch', 'dependency_edges')
        for change in ('id', 'evidence', 'missing', 'name', 'version', 'collector'):
            with self.subTest(change=change):
                bad = deepcopy(doc)
                cs = bad['components']
                if change == 'id':
                    cs[0]['id'] = cs[1]['id']
                elif change == 'evidence':
                    cs[0]['evidence'] = cs[1]['evidence']
                elif change == 'missing':
                    cs.pop()
                elif change == 'collector':
                    cs[0]['evidence'][0]['collector'] = 'npm-lock'
                else:
                    cs[0][change] = 'wrong'
                self.verify(PEERS, bad, 'mismatch')
        rename = {old: str(i) for i, old in enumerate(ids.values())}
        for c in doc['components']:
            c['id'] = rename[c['id']]
        for edge in doc['edges']:
            edge['from'] = rename.get(edge['from'], edge['from'])
            edge['to'] = rename[edge['to']]
        doc['components'].reverse()
        doc['edges'].reverse()
        self.verify(PEERS, doc)

    def test_multiple_peers(self):
        # The two targets share not only their base but also their first peer.
        raw = PEERS.replace(b'(host@', b'(@demo/api@1.0.0)(host@')
        raw = raw.replace(b'  host@3.0.0: {}', b"  '@demo/api@1.0.0': {}\n  host@3.0.0: {}")
        raw = raw.replace(b"      host: '*'", b"      '@demo/api': '*'\n      host: '*'")
        raw = raw.replace(b'    dependencies:\n      host:', b"    dependencies:\n      '@demo/api': 1.0.0\n      host:")
        doc = scan(raw)
        self.verify(raw, doc)
        ids = [c['id'] for c in doc['components'] if c['name'] == '@demo/adapter']
        self.assertEqual(len(ids), 2)
        edge = next(e for e in doc['edges'] if e['to'] in ids)
        edge['to'] = next(i for i in ids if i != edge['to'])
        self.verify(raw, doc, 'mismatch', 'dependency_edges')

    def test_boundary(self):
        doc = scan(EMPTY)
        self.verify(EMPTY, doc)
        self.verify(EMPTY + b'\n', doc, 'mismatch', 'pnpm_source')
        self.verify(EMPTY, b'{"edges":[],"edges":[]}', 'invalid_input')
        self.verify(b'importers: {}\n', doc, 'invalid_input')
        for raw in (EMPTY.replace(b'9.0', b'6.0'), EMPTY + b'---\n' + EMPTY,
                    EMPTY + b"importers: {}\n", EMPTY + b'unknown: {}\n',
                    PEERS.replace(b'2.0.0(host@3.0.0)', b'2.0.0(host@5.0.0)', 1),
                    PEERS.replace(b'  left@1.0.0: {}', b'  left@1.0.0: &alias'),
                    PEERS.replace(b'packages:', b'packages:\n  stale@1.0.0: {}'),
                    PEERS.replace(b'  .:', b' .:'), PEERS + b'  "host@3.0.0": {}\n'):
            self.verify(raw, doc, 'unsupported')
        windows = PEERS.replace(b'\n', b'\r\n')
        self.verify(windows, scan(windows))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cli', type=Path)
    parser.add_argument('verify', type=Path)
    parser.add_argument('--validate-schema', action='store_true')
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    CLI, VERIFY, REPLAY = args.cli.resolve(), args.verify.resolve(), args.replay
    VALIDATOR = None
    if args.validate_schema:
        from jsonschema import Draft202012Validator
        VALIDATOR = Draft202012Validator(json.loads((HERE.parent/'lean/report.schema.json').read_bytes()))
        VALIDATOR.check_schema(VALIDATOR.schema)
    result = unittest.main(argv=[__file__], exit=False).result
    if not result.wasSuccessful():
        raise SystemExit(1)
    counts = GraphTest.totals
    print(f"pnpm v9 dependency graphs (draft): {counts['verified']} verified, {counts['mismatch']} altered reports rejected, "
          f"{counts['invalid_input']} invalid inputs, {counts['unsupported']} unsupported. "
          "Detected swapped targets with the same name and version but different peer contexts.")
