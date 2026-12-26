"""Run with the Ravel CLI as the sole argument. All scans are offline."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from inventory import Invalid, Mismatch, Unsupported, compare, inventory

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1]/'testdata/fixtures'
LOCK = 'package-lock.json'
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


def scan(raw):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/LOCK
        path.write_bytes(raw)
        return subprocess.run([CLI, 'scan', LOCK, '--format', 'ravel-json'],
                              cwd=tmp, check=True, capture_output=True, timeout=30).stdout


class InventoryTest(unittest.TestCase):
    def test_npm_generated_and_synthetic(self):
        for file, count in [(HERE/'fixtures/npm12-v2.json', 1),
                            (FIXTURES/'npm-generated-12'/LOCK, 1),
                            (FIXTURES/'npm-v2'/LOCK, 1)]:
            with self.subTest(file=file):
                raw = file.read_bytes()
                self.assertEqual(compare(raw, scan(raw), LOCK), count)
        for version in (2, 3):
            doc = sample()
            doc['lockfileVersion'] = version
            raw = encode(doc).replace(b'@demo/', br'\u0040demo\u002f')
            self.assertEqual(compare(raw, scan(raw), LOCK), 3)

    def test_empty(self):
        raw = encode(dict(lockfileVersion=3, packages={'': {}}))
        subject = scan(raw)
        self.assertEqual(compare(raw, subject, LOCK), 0)
        with self.assertRaises(Mismatch):
            compare(raw+b'\n', subject, LOCK)
        altered = json.loads(subject)
        del altered['inputSnapshots']
        with self.assertRaises(Mismatch):
            compare(raw, encode(altered), LOCK)

    def test_malformed(self):
        for raw in (b'{}', b'{"lockfileVersion":3,"packages":{}}',
                    br'{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/\u0061":{}}}',
                    encode(sample()) + b'{}', encode(sample())[:-1],
                    b'{"bad":"\xff"}', br'{"bad":"\udfff"}', b'{"bad":NaN}',
                    encode(sample()).replace(b'"version": "1.0.0"', b'"other": 0')):
            with self.subTest(raw=raw), self.assertRaises(Invalid):
                inventory(raw)

    def test_no_partial_credit(self):
        for override in [{'link': True}, {'resolved': 'file:../app'},
                         {'resolved': 'git+https://example.test/p.git#main'},
                         {'name': '@other/leaf'}, {'workspaces': ['lib/*']},
                         {'patched': {}}, {'inBundle': True}]:
            doc = sample()
            doc['packages'][NESTED].update(override)
            with self.subTest(override=override), self.assertRaises(Unsupported):
                inventory(encode(doc))
        for selector in ('npm:other@1', 'file:./other', 'workspace:*', 'org/repo', 'git+ssh://example.test/p'):
            doc = sample()
            doc['packages']['']['dependencies'] = {'app': selector}
            with self.subTest(selector=selector), self.assertRaises(Unsupported):
                inventory(encode(doc))
        for version in (1, 4):
            with self.assertRaises(Unsupported):
                inventory(encode(dict(sample(), lockfileVersion=version)))
        doc = sample()
        doc['packages']['packages/inner'] = {'version': '1.0.0'}
        with self.assertRaises(Unsupported):
            inventory(encode(doc))

    def test_wrong_output(self):
        raw = encode(sample())
        good = json.loads(scan(raw))
        good['components'].reverse()
        self.assertEqual(compare(raw, encode(good), LOCK), 3)
        for label in ('drop', 'extra-root', 'duplicate-id', 'same-placement', 'name',
                      'kind', 'version', 'digest', 'method', 'path', 'line', 'snapshot'):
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
                compare(raw, encode(doc), LOCK)
        with self.assertRaises(Mismatch):
            compare(raw, encode(good), 'other/package-lock.json')
        with self.assertRaises(Invalid):
            compare(raw, br'{"compon\u0065nts":[],'+encode(good)[1:], LOCK)


if __name__ == '__main__':
    CLI = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
