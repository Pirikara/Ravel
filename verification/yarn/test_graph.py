"""Check standalone Yarn locks and native documents with the packaged verifier."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
PROFILE = 'yarn-berry-graph-v1'
WORKSPACES = (HERE/'workspaces.lock').read_bytes()
ALIASES = (HERE/'aliases.lock').read_bytes()
PATCH = (HERE/'patch.lock').read_bytes()
EMPTY = b"""__metadata:
  version: 10
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  linkType: soft
"""
CYCLE = EMPTY + b"""  dependencies:
    "@demo/a": "npm:1.0.0"
  dependenciesMeta:
    "@demo/a":
      optional: true
"@demo/a@npm:1.0.0":
  version: 1.0.0
  resolution: "@demo/a@npm:1.0.0"
  linkType: hard
  dependencies:
    b: "npm:1.0.0"
"b@npm:1.0.0":
  version: 1.0.0
  resolution: "b@npm:1.0.0"
  linkType: hard
  dependencies:
    "@demo/a": "npm:1.0.0"
"unreachable@npm:1.0.0":
  version: 1.0.0
  resolution: "unreachable@npm:1.0.0"
  linkType: hard
  dependencies:
    unreachable: "npm:1.0.0"
"""


def scan(raw):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp)/'yarn.lock').write_bytes(raw)
        return json.loads(subprocess.run([CLI, 'scan', 'yarn.lock', '--format', 'ravel-json'],
                                         cwd=tmp, capture_output=True, check=True, timeout=30).stdout)


def replay():
    """Reconstruct the small workspace without installing or fetching packages."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root/'yarn.lock').write_bytes(WORKSPACES)
        manifest = dict(name='root', private=True, workspaces=['packages/*'], packageManager='yarn@4.18.0',
                        dependencies={'alias': 'npm:react@18.2.0'})
        (root/'package.json').write_text(json.dumps(manifest))
        for key, version in [('a', '18.2.0'), ('b', '18.3.1')]:
            workspace = root/'packages'/key
            workspace.mkdir(parents=True)
            package = dict(name='demo-'+key, version='1.1.0', dependencies={'react': version, 'react-dom': '18.2.0'})
            (workspace/'package.json').write_text(json.dumps(package))
        env = dict(os.environ, COREPACK_ENABLE_NETWORK='0', YARN_ENABLE_NETWORK='0',
                   YARN_ENABLE_SCRIPTS='0', YARN_ENABLE_TELEMETRY='0')
        def yarn(*args):
            return subprocess.run(['yarn', *args], env=env, cwd=root, check=True, capture_output=True,
                                  timeout=30).stdout
        if yarn('--version').strip() != b'4.18.0':
            raise AssertionError('Expected Yarn 4.18.0')
        items = [json.loads(line) for line in yarn('info', '-A', '-R', '--virtuals', '--json').splitlines()]
        if (root/'yarn.lock').read_bytes() != WORKSPACES:
            raise AssertionError('Yarn changed the fixture')
        return {item['value']: item['children'] for item in items}


class GraphTest(unittest.TestCase):
    totals = Counter()

    @classmethod
    def setUpClass(cls):
        revision = hashlib.sha256()
        for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'Candidate.lean',
                     'NpmSpec.lean', '../../spec/npm-lock-v2v3-inventory-v1.md', '../../spec/profiles.json',
                     'OccurrenceGraph.lean', 'OccurrenceGraphProof.lean', 'Npm.lean',
                     'LockGraph.lean', 'LockGraphProof.lean', 'YarnLock.lean', 'YarnGraphSpec.lean',
                     'YarnGraph.lean', 'YarnGraphProof.lean', '../../spec/yarn-berry-graph-v1.md'):
            revision.update(hashlib.sha256((HERE.parent/'lean'/name).read_bytes()).digest())
        cls.revision = revision.hexdigest()

    def verify(self, raw, doc, status='verified', code=None):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/'yarn.lock').write_bytes(raw)
            subject = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
            (Path(tmp)/'sbom.json').write_bytes(subject)
            result = subprocess.run([VERIFY, '--profile', PROFILE, '--input', 'yarn.lock', '--sbom', 'sbom.json'],
                                    cwd=tmp, capture_output=True, timeout=45)
        ok = status == 'verified'
        self.assertEqual(result.returncode, 0 if ok else 3, result)
        report = json.loads(result.stdout)
        if VALIDATOR:
            VALIDATOR.validate(report)
        self.assertEqual(report['profile'], PROFILE)
        self.assertEqual(report['stage'], 'draft')
        self.assertEqual(report['specRevision'], self.revision)
        self.assertEqual(report['input'], dict(kind='yarn-lock-file', path='yarn.lock',
                                               sha256=hashlib.sha256(raw).hexdigest()))
        self.assertEqual(report['subject']['sha256'], hashlib.sha256(subject).hexdigest())
        self.assertEqual(report['status'], status, report['diagnostics'])
        if code:
            self.assertEqual(report['diagnostics'][0]['code'], code)
        claims = {'locked-package-placements', 'occurrence-evidence', 'dependency-edges'}
        self.assertEqual({c['dimension'] for c in report['claims'] if c['status'] == 'verified'},
                         claims if ok else set())
        if ok:
            self.assertEqual(report['counts'], dict(placements=len(doc['components']), edges=len(doc['edges'])))
        self.totals[status] += 1

    def test_workspaces(self):
        doc = scan(WORKSPACES)
        self.verify(WORKSPACES, doc)
        self.assertEqual(len(doc['components']), 8)
        self.assertEqual(len(doc['edges']), 11)
        renderer, = [c['id'] for c in doc['components'] if c['name'] == 'react-dom']
        parents = {e['from'] for e in doc['edges'] if e['to'] == renderer}
        self.assertEqual(parents, {c['id'] for c in doc['components'] if c['kind'] == 'application'})
        a, b = [e for e in doc['edges'] if e['from'] in parents and e['to'] != renderer]
        a['to'], b['to'] = b['to'], a['to']
        self.verify(WORKSPACES, doc, 'mismatch', 'dependency_edges')
        a['to'], b['to'] = b['to'], a['to']
        # Inventing a peer edge from the shared record to either React is wrong.
        extra = deepcopy(a)
        extra['from'] = renderer
        extra['evidence']['pointer'] = '/react-dom@npm:18.2.0/dependencies/react'
        doc['edges'].append(extra)
        self.verify(WORKSPACES, doc, 'mismatch', 'dependency_edges')

    def test_official_replay(self):
        if not REPLAY:
            self.skipTest('Use --replay with a cached Yarn 4.18.0')
        yarn = replay()
        base = 'react-dom@npm:18.2.0'
        self.assertEqual(yarn[base]['Instances'], 2)
        contexts = {}
        for key, ver in [('a', '18.2.0'), ('b', '18.3.1')]:
            app = yarn[f'demo-{key}@workspace:packages/{key}']
            virtual, = [d['locator'] for d in app['Dependencies'] if d['locator'].startswith('react-dom@virtual:')]
            peer, = [d['locator'] for d in yarn[virtual]['Peer dependencies'] if d['descriptor'].startswith('react@')]
            self.assertEqual(peer, 'react@npm:' + ver)
            contexts[virtual] = base
        self.assertEqual(len(contexts), 2)
        doc = scan(WORKSPACES)
        locators = {'root': 'root@workspace:.'}
        for c in doc['components']:
            if c['kind'] == 'application':
                value = c['evidence'][0]['pointer'][1:].replace('~1', '/')
            else:
                value = c['name'] + '@npm:' + c['version']
            locators[c['id']] = value
        self.assertCountEqual(locators.values(), [k for k in yarn if k not in contexts])
        expected = [(owner, contexts.get(d['locator'], d['locator']))
                    for owner, item in yarn.items() if owner not in contexts for d in item.get('Dependencies', [])]
        self.assertCountEqual([(locators[e['from']], locators[e['to']]) for e in doc['edges']], expected)

    def test_alias_and_patch(self):
        doc = scan(ALIASES)
        self.verify(ALIASES, doc)
        self.assertEqual([c['name'] for c in doc['components']], ['is-number'])
        self.assertEqual(len(doc['edges']), 2)
        doc['components'][0]['name'] = 'alias'
        self.verify(ALIASES, doc, 'mismatch', 'yarn_placements')
        doc = scan(PATCH)
        self.verify(PATCH, doc)
        self.assertEqual([(c['name'], c['version']) for c in doc['components']], [('is-number', '7.0.0')]*2)
        a, b = doc['edges']
        self.assertNotEqual(a['to'], b['to'])
        a['to'], b['to'] = b['to'], a['to']
        self.verify(PATCH, doc, 'mismatch', 'dependency_edges')
        # Keep the original entry in the lock but remove the only path to it.
        raw = PATCH.replace(b'    plain: "npm:is-number@7.0.0"\n', b'')
        doc = scan(raw)
        self.assertEqual(len(doc['components']), 1)
        self.assertIn('@patch:', doc['components'][0]['evidence'][0]['pointer'])
        self.verify(raw, doc)

    def test_explicit_contexts(self):
        # Synthetic input only. The official workspace example instead
        # stores one common record in the lock and virtualizes it later.
        raw = EMPTY + b"""  dependencies:
    adapter: "virtual:aaa#npm:1.0.0"
    other: "npm:1.0.0"
"other@npm:1.0.0":
  version: 1.0.0
  resolution: "other@npm:1.0.0"
  linkType: hard
  dependencies:
    adapter: "virtual:bbb#npm:1.0.0"
"adapter@virtual:aaa#npm:1.0.0":
  version: 1.0.0
  resolution: "adapter@virtual:aaa#npm:1.0.0"
  linkType: hard
"adapter@virtual:bbb#npm:1.0.0":
  version: 1.0.0
  resolution: "adapter@virtual:bbb#npm:1.0.0"
  linkType: hard
"""
        doc = scan(raw)
        self.verify(raw, doc)
        a, b = [e for e in doc['edges'] if e['evidence']['pointer'].endswith('/adapter')]
        self.assertNotEqual(a['to'], b['to'])
        a['to'], b['to'] = b['to'], a['to']
        self.verify(raw, doc, 'mismatch', 'dependency_edges')

    def test_cycles_and_evidence(self):
        doc = scan(CYCLE)
        self.verify(CYCLE, doc)
        self.assertCountEqual([c['name'] for c in doc['components']], ['@demo/a', 'b'])
        self.assertEqual(len(doc['edges']), 3)
        for change in ('line', 'collector', 'pointer', 'digest', 'missing', 'extra', 'kind', 'scope',
                       'edge_line', 'edge_pointer', 'edge_owner', 'identity', 'omitted'):
            with self.subTest(change=change):
                bad = deepcopy(doc)
                c = bad['components'][0]
                ev = c['evidence'][0]
                edges = bad['edges']
                edge = next(e for e in edges if e['from'] == 'root')
                if change == 'line':
                    ev['line'] += 1
                elif change == 'collector':
                    ev['collector'] = 'yarn-lock'
                elif change == 'pointer':
                    ev['pointer'] = '/other'
                elif change == 'digest':
                    ev['inputDigest'] = 'sha256:' + '1'*64
                elif change == 'missing':
                    edges.remove(edge)
                elif change == 'extra':
                    edges.append(edge)
                elif change == 'kind':
                    edge['kind'] = 'depends_on'
                elif change == 'scope':
                    self.assertEqual(edge.pop('condition'), 'optional')
                elif change == 'edge_line':
                    edge['evidence']['line'] = 1
                elif change == 'edge_pointer':
                    edge['evidence']['pointer'] = '/app@workspace:./dependencies/@demo/a'
                elif change == 'edge_owner':
                    edge['from'] = edge['to']
                elif change == 'identity':
                    c['id'] = bad['components'][1]['id']
                else:
                    bad['components'].pop()
                self.verify(CYCLE, bad, 'mismatch')
        doc['edges'].reverse()
        doc['components'].reverse()
        self.verify(CYCLE, doc)
        raw = CYCLE.replace(b'\n', b'\r\n')
        self.verify(raw, scan(raw))

    def test_archive_evidence(self):
        def archive(name):
            url = f'https://registry.npmjs.org/{name}/-/{name}-4.0.0.tgz'
            return EMPTY + f"""  dependencies:
    {name}: "{url}"
"{name}@{url}":
  version: 4.0.0
  resolution: "{name}@{url}"
  linkType: hard
""".encode()

        raw = archive('js-tokens')
        redacted = scan(raw)
        evidence = redacted['components'][0]['evidence'][0]
        self.assertTrue(evidence['pointer'].startswith('/entries/'))
        self.verify(raw, redacted, 'unsupported', 'lock_record')
        # The document itself must not be able to opt out of verification.
        ordinary = archive('js-widget')
        doc = scan(ordinary)
        self.verify(ordinary, doc)
        doc['components'][0]['evidence'][0]['pointer'] = evidence['pointer']
        self.verify(ordinary, doc, 'mismatch', 'yarn_component_or_evidence')

    def test_boundary(self):
        doc = scan(EMPTY)
        self.verify(EMPTY, doc)
        self.verify(EMPTY+b'\n', doc, 'mismatch', 'yarn_source')
        self.verify(EMPTY, b'{"components":[],"components":[]}', 'invalid_input')
        self.verify(EMPTY, dict(doc, sources=['package.json']), 'unsupported')
        for raw in (EMPTY.replace(b'version: 10', b'version: 99'),
                    EMPTY + EMPTY, EMPTY + b'---\n', EMPTY + b'  dependencies: *alias\n',
                    EMPTY + b'  linkType: soft\n', CYCLE.replace(b'    b:', b'    missing:'),
                    PATCH.replace(b'locator=root', b'locator=other'),
                    PATCH.replace(b'&locator=root', b'&locator=other'),
                    PATCH.replace(b'::version=7.0.0', b'::version=6.0.0'),
                    ALIASES.replace(b'resolution: "is-number', b'resolution: "unrelated'),
                    ALIASES.replace(b'alias@npm:is-number@7.0.0, ', b'is-number@npm:^7.0.0, ')):
            self.verify(raw, doc, 'unsupported')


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
    print(f"Yarn Berry dependency graphs (draft): {counts['verified']} verified, {counts['mismatch']} altered reports rejected, "
          f"{counts['invalid_input']} invalid inputs, {counts['unsupported']} unsupported. "
          "Checked patched vs. original versions, extra peer dependencies, and missing reachable targets.")
