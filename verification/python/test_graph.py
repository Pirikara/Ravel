"""Exercise both Python lock graph profiles using the built CLI and verifier."""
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
UV = (HERE/'uv.lock').read_bytes()
POETRY = (HERE/'poetry.lock').read_bytes()
EMPTY = b'package = []\n[metadata]\nlock-version = "2.1"\n'


def scan(manager, raw):
    with tempfile.TemporaryDirectory() as tmp:
        name = manager + '.lock'
        (Path(tmp)/name).write_bytes(raw)
        return json.loads(subprocess.run([CLI, 'scan', name, '--format', 'ravel-json'],
                                         cwd=tmp, capture_output=True, check=True, timeout=30).stdout)


class GraphTest(unittest.TestCase):
    totals = Counter()

    @classmethod
    def setUpClass(cls):
        revision = hashlib.sha256()
        for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'Candidate.lean',
                     'NpmSpec.lean', '../../spec/npm-lock-v2v3-inventory-v1.md', '../../spec/profiles.json',
                     'OccurrenceGraph.lean', 'OccurrenceGraphProof.lean', 'Npm.lean',
                     'LockGraph.lean', 'LockGraphProof.lean', 'PythonLock.lean', 'PythonGraphSpec.lean',
                     'PythonGraph.lean', 'PythonGraphProof.lean', '../../spec/python-lock-graphs-v1.md'):
            revision.update(hashlib.sha256((HERE.parent/'lean'/name).read_bytes()).digest())
        cls.revision = revision.hexdigest()

    def verify(self, manager, raw, doc, status='verified'):
        profile = manager + '-lock-graph-v1'
        name = manager + '.lock'
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/name).write_bytes(raw)
            subject = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
            (Path(tmp)/'sbom.json').write_bytes(subject)
            result = subprocess.run([VERIFY, '--profile', profile, '--input', name, '--sbom', 'sbom.json'],
                                    cwd=tmp, capture_output=True, timeout=45)
        ok = status == 'verified'
        self.assertEqual(result.returncode, 0 if ok else 3, result)
        report = json.loads(result.stdout)
        if VALIDATOR:
            VALIDATOR.validate(report)
        self.assertEqual(report['profile'], profile)
        self.assertEqual(report['stage'], 'draft')
        self.assertEqual(report['specRevision'], self.revision)
        self.assertEqual(report['input'], dict(kind=manager+'-lock-file', path=name,
                                               sha256=hashlib.sha256(raw).hexdigest()))
        self.assertEqual(report['subject']['sha256'], hashlib.sha256(subject).hexdigest())
        self.assertEqual(report['status'], status, report['diagnostics'])
        claims = {'locked-package-placements', 'occurrence-evidence', 'dependency-edges'}
        self.assertEqual({c['dimension'] for c in report['claims'] if c['status'] == 'verified'},
                         claims if ok else set())
        if ok:
            self.assertEqual(report['counts'], dict(placements=len(doc['components']), edges=len(doc['edges'])))
        self.totals[status] += 1

    def test_branches(self):
        for manager, raw in [('uv', UV), ('poetry', POETRY)]:
            with self.subTest(manager=manager):
                doc = scan(manager, raw)
                self.verify(manager, raw, doc)
                ptr = {c['evidence'][0]['pointer']: c['id'] for c in doc['components']}
                ids = [ptr[f'/package/{i}'] for i in range(len(ptr))]
                by_pair = {(e['from'], e['to']): e for e in doc['edges']}
                first = by_pair[ids[0], ids[1]]
                second = by_pair[ids[0], ids[2]]
                self.assertIn('< ', first['condition'])
                self.assertIn('>= ', second['condition'])
                if manager == 'uv':
                    self.assertEqual(len(by_pair), 7)
                    self.assertEqual(by_pair['root', ids[0]]['kind'], 'project')
                    self.assertIn('extra=net', by_pair[ids[0], ids[3]]['condition'])
                    self.assertIn('group=dev', by_pair[ids[0], ids[4]]['condition'])
                    self.assertIn((ids[2], ids[4]), by_pair)
                    # Both target records say leaf 3.0. Only their source keys differ.
                    swapped = deepcopy(doc)
                    next(e for e in swapped['edges'] if e['from'] == ids[1])['to'] = ids[4]
                    self.verify(manager, raw, swapped, 'mismatch')
                else:
                    self.assertEqual(len(by_pair), 2)
                    self.assertIn('optional', first['condition'])
                    self.assertIn('group=dev', first['condition'])
                    self.assertIn('group=main', second['condition'])
                for change in ('version', 'evidence', 'marker', 'owner', 'target', 'kind',
                               'missing', 'duplicate', 'extra', 'pointer', 'snapshot', 'component'):
                    with self.subTest(change=change):
                        bad = deepcopy(doc)
                        edge = bad['edges'][doc['edges'].index(first)]
                        if change == 'version':
                            bad['components'][0]['version'] = '0'
                        elif change == 'evidence':
                            bad['components'][0]['evidence'][0]['inputDigest'] = 'sha256:' + '0'*64
                        elif change == 'marker':
                            edge['condition'] = second['condition']
                        elif change == 'owner':
                            edge['from'] = ids[2]
                        elif change == 'target':
                            edge['to'] = ids[2]
                        elif change == 'kind':
                            edge['kind'] = 'project'
                        elif change == 'missing':
                            bad['edges'].remove(edge)
                        elif change == 'duplicate':
                            bad['edges'].append(edge)
                        elif change == 'extra':
                            bad['edges'].append(dict(edge, to=ids[0]))
                        elif change == 'pointer':
                            edge['evidence']['pointer'] = '/other'
                        elif change == 'snapshot':
                            del bad['inputSnapshots']
                        else:
                            bad['components'].pop()
                        self.verify(manager, raw, bad, 'mismatch')
                doc['components'].reverse()
                doc['edges'].reverse()
                self.verify(manager, raw, doc)
                self.verify(manager, raw, dict(doc, sources=['pyproject.toml']), 'unsupported')
                self.verify(manager, raw, b'{"edges":', 'invalid_input')
                crlf = raw.replace(b'\n', b'\r\n')
                self.verify(manager, crlf, scan(manager, crlf))

    def test_repeated_requests(self):
        for manager, raw, declaration in [
            ('uv', UV, b'name = "demo_core"'),
            ('poetry', POETRY, b'version = ">=1,<2"'),
        ]:
            with self.subTest(manager=manager):
                line, = [line for line in raw.splitlines(keepends=True) if declaration in line]
                # A second identical request contributes no new fact. A third
                # with the same endpoints but a new condition must survive.
                marker = b'python_full_version' if manager == 'uv' else b'python_version'
                variant = line.replace(marker, b'implementation_version')
                repeated = raw.replace(line, line + variant + line)
                doc = scan(manager, repeated)
                self.assertEqual(len(doc['edges']), len(scan(manager, raw)['edges']) + 1)
                self.assertEqual(doc['coverage']['edges'], len(doc['edges']))
                self.verify(manager, repeated, doc)
                doc['edges'].append(doc['edges'][0])
                self.verify(manager, repeated, doc, 'mismatch')

    def test_source_kind(self):
        raw = UV.replace(b'registry = "https://first.invalid/simple"', b'directory = "local"')
        raw = raw.replace(b'registry = "https://second.invalid/simple"', b'editable = "local"')
        doc = scan('uv', raw)
        self.assertEqual(len(doc['edges']), 7)
        self.verify('uv', raw, doc)

    def test_empty_snapshot(self):
        doc = scan('poetry', EMPTY)
        self.assertEqual(doc['components'], [])
        self.verify('poetry', EMPTY, doc)
        self.verify('poetry', EMPTY + b'# second lock\n', doc, 'mismatch')
        self.verify('poetry', EMPTY.split(b'\n', 1)[1], doc, 'unsupported')

    def test_decline_partial_graphs(self):
        for manager, raw in [
            ('uv', UV.replace(b', source = { registry = "https://first.invalid/simple" }', b'')),
            ('uv', UV.replace(b'name = "demo_core"', b'name = "missing"')),
            ('poetry', POETRY.replace(b'>=1,<2', b'>=1')),
            ('poetry', POETRY.replace(b'^2.0.0', b'==9.1')),
        ]:
            with self.subTest(manager=manager):
                self.verify(manager, raw, scan(manager, raw), 'unsupported')

    def test_syntax_boundary(self):
        for manager, raw in [
            ('uv', UV.replace(b'version = 1', b'version = 2')),
            ('uv', UV.replace(b'revision = 3', b'revision = 3\nrevision = 2')),
            ('uv', UV.replace(b'dependencies = [', b'dependencies = [,')),
            ('uv', UV.replace(b'[[package]]', b'[[\npackage]]')),
            ('uv', UV.replace(b'name = "demo_core"', b'name = "demo_core", name = "x"')),
            ('uv', UV + b'\xff'),
            ('poetry', POETRY.replace(b'2.1"', b'2.0"')),
            ('poetry', POETRY.replace(b'^2.0.0', b'2.*')),
            ('poetry', POETRY.replace(b'[package.dependencies]', b'[package.unknown]')),
            ('poetry', POETRY + b'partial = "'),
        ]:
            with self.subTest(manager=manager, tail=raw[-20:]):
                self.verify(manager, raw, {}, 'unsupported')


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
    print(f"uv and Poetry dependency graphs (draft): {counts['verified']} verified, {counts['mismatch']} altered reports rejected, "
          f"{counts['invalid_input']} invalid inputs, {counts['unsupported']} unsupported. "
          "Checked same-name, same-version packages from different origins, conditional branches, and input binding for empty inventories.")
