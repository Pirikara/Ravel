"""Black-box OCI identity checks on generated content-addressed layouts."""
import argparse
from collections import Counter
from copy import deepcopy
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

PROFILE = 'oci-layout-identity-v1'
IMAGE = 'application/vnd.oci.image.'
AMD = dict(os='linux', architecture='amd64')
ARM = dict(os='linux', architecture='arm64', variant='v8')
LEAN = Path(__file__).resolve().parents[1]/'lean'


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tar():
    status = b'Package: demo\nVersion: 1.0\nArchitecture: amd64\nStatus: install ok installed\n\n'
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as tf:
        entry = tarfile.TarInfo('var/lib/dpkg/status')
        entry.size = len(status)
        tf.addfile(entry, io.BytesIO(status))
    return stream.getvalue()


class Identity(unittest.TestCase):
    counts = Counter()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.layout = self.root/'image'
        self.blobs = self.layout/'blobs/sha256'
        self.blobs.mkdir(parents=True)
        (self.layout/'oci-layout').write_bytes(encode({'imageLayoutVersion': '1.0.0'}))
        self.index = self.layout/'index.json'
        self.sbom = self.root/'image.json'
        self.plain = bytes(1024)
        self.data = tar()
        self.layers = [self.blob('layer.v1.tar', self.plain),
                       self.blob('layer.v1.tar+gzip', gzip.compress(self.data, mtime=0))]
        self.diffs = ['sha256:'+sha(x) for x in (self.plain, self.data)]
        self.pin = self.image()
        self.write_index(self.pin)

    def blob(self, media, data):
        (self.blobs/sha(data)).write_bytes(data)
        return dict(mediaType=IMAGE+media, size=len(data), digest='sha256:'+sha(data))

    def image(self, platform=AMD):
        cfg = dict(**platform, rootfs=dict(type='layers', diff_ids=self.diffs))
        self.config = self.blob('config.v1+json', encode(cfg))
        manifest = dict(schemaVersion=2, config=self.config, layers=self.layers)
        return self.blob('manifest.v1+json', encode(manifest))

    def write_index(self, *descs):
        self.index.write_bytes(encode(dict(schemaVersion=2, manifests=descs)))

    def scan(self, platform='linux/amd64'):
        subprocess.run([CLI, 'scan', 'image', '--manager', 'oci', '--format', 'ravel-json',
                        '--platform', platform, '--output', self.sbom, '--no-cache'],
                       cwd=self.root, timeout=30, capture_output=True, check=True)
        return json.loads(self.sbom.read_bytes())

    def verify(self, expected, pin=None, platform='linux/amd64', code=None):
        digest = pin if pin is not None else self.pin['digest']
        cmd = [VERIFY, '--profile', PROFILE, '--input', self.layout, '--sbom', self.sbom,
               '--platform', platform, '--manifest-digest', digest]
        p = subprocess.run(cmd, cwd=self.root, timeout=45, capture_output=True)
        self.assertEqual(p.returncode, 0 if expected == 'verified' else 3, p)
        doc = json.loads(p.stdout)
        if VALIDATOR:
            VALIDATOR.validate(doc)
        self.assertEqual((doc['status'], doc['profile'], doc['stage']), (expected, PROFILE, 'draft'), doc)
        self.assertEqual(doc['specRevision'], REVISION)
        self.assertEqual(doc['verifierBuild'], BUILD)
        self.assertEqual(doc['subject']['sha256'], sha(self.sbom.read_bytes()))
        self.assertEqual(doc['input']['manifestDigest'], digest)
        self.assertEqual(doc['input']['platform'], platform)
        proven = {c['dimension'] for c in doc['claims'] if c['status'] == 'verified'}
        if expected == 'verified':
            self.assertEqual(proven, {'selected-manifest', 'ordered-layer-identity'})
            self.assertEqual(doc['counts'], {'layers': len(self.layers)})
            self.assertEqual(doc['input']['sha256'], digest[7:])
            self.assertEqual(doc['input']['indexSha256'], sha(self.index.read_bytes()))
            self.assertEqual(doc['input']['configSha256'], self.config['digest'][7:])
            self.assertEqual(doc['diagnostics'], [])
        else:
            self.assertFalse(proven)
            self.assertEqual(doc['counts'], {})
            self.assertTrue(doc['diagnostics'])
            if code:
                self.assertEqual(doc['diagnostics'][0]['code'], code)
        self.counts[expected] += 1

    def test_recorded_chain(self):
        doc = self.scan()
        self.assertEqual([c['name'] for c in doc['components']], ['demo'])
        self.assertEqual(doc['inputSnapshots'], [
            dict(kind='oci-manifest', path='oci:manifest', digest=self.pin['digest']),
            dict(kind='oci-config', path='oci:config', digest=self.config['digest']),
            *[dict(kind='oci-layer', path='oci:'+d['digest'], digest=h)
              for d, h in zip(self.layers, self.diffs, strict=True)]])
        self.verify('verified')
        # The claim deliberately covers identity even when the package list is wrong.
        doc['components'] = []
        self.sbom.write_bytes(encode(doc))
        self.verify('verified')
        for change in ('pin', 'config', 'path', 'diff', 'kind', 'drop', 'extra', 'order',
                       'platform', 'manager', 'unknown-field', 'absent'):
            with self.subTest(change=change):
                altered = deepcopy(doc)
                chain = altered['inputSnapshots']
                if change in ('pin', 'config', 'diff'):
                    chain[{'pin': 0, 'config': 1, 'diff': 3}[change]]['digest'] = self.diffs[0]
                elif change == 'path':
                    chain[-1]['path'] = chain[-2]['path']
                elif change == 'kind':
                    chain[-1]['kind'] = 'oci-config'
                elif change == 'drop':
                    chain.pop()
                elif change == 'extra':
                    chain.append(chain[-1])
                elif change == 'order':
                    chain[2:] = reversed(chain[2:])
                elif change == 'platform':
                    altered['coverage']['platforms'].append('linux/arm64')
                elif change == 'manager':
                    altered['coverage']['manager'] = 'dpkg'
                elif change == 'unknown-field':
                    chain[0]['other'] = 1
                else:
                    del altered['inputSnapshots']
                self.sbom.write_bytes(encode(altered))
                self.verify('mismatch', code='oci_identity')

    def test_reader_measurement_binding(self):
        # The launcher rejects many inconsistencies before Lean sees them.
        # Exercise the packaged reader independently with fixed measurements.
        doc = self.scan()
        index = json.loads(self.index.read_bytes())
        manifest = json.loads((self.blobs/self.pin['digest'][7:]).read_bytes())
        config = json.loads((self.blobs/self.config['digest'][7:]).read_bytes())
        measured = [self.pin['digest'], 'amd64', '', self.pin['digest'], self.config['digest']]
        for layer, diff in zip(self.layers, self.diffs, strict=True):
            measured.extend([layer['mediaType'], layer['digest'], str(layer['size']), diff])

        def check(inputs, params, valid=False):
            paths = [self.root/name for name in ('index', 'manifest', 'config', 'subject')]
            for file, value in zip(paths, inputs, strict=True):
                file.write_bytes(encode(value))
            proc = subprocess.run([VERIFY.with_name('dpkg-reader'), '--check-oci', *paths, *params],
                                  cwd=self.root, timeout=30, capture_output=True)
            self.assertEqual(proc.returncode, 0 if valid else 1, proc)
            self.assertEqual(json.loads(proc.stdout)['status'], 'accepted' if valid else 'mismatch')

        original = (index, manifest, config, doc)
        check(original, measured, valid=True)
        for n, arg in enumerate(measured):
            with self.subTest(argument=n):
                changed = measured.copy()
                changed[n] = arg + '0'
                check(original, changed)
        for change in ('layers', 'order', 'platform', 'diffs', 'ambiguity', 'count', 'size', 'snapshot'):
            with self.subTest(change=change):
                idx, man, cfg, sbom = deepcopy(original)
                if change == 'layers':
                    man['layers'].clear()
                elif change == 'order':
                    man['layers'].reverse()
                elif change == 'platform':
                    cfg['architecture'] = 'arm64'
                elif change == 'diffs':
                    cfg['rootfs']['diff_ids'].reverse()
                elif change == 'ambiguity':
                    idx['manifests'].append(idx['manifests'][0])
                elif change == 'count':
                    cfg['rootfs']['diff_ids'].append(self.diffs[0])
                elif change == 'size':
                    idx['manifests'][0]['size'] += 1
                else:
                    sbom['inputSnapshots'].reverse()
                check((idx, man, cfg, sbom), measured)

    def test_exact_platform(self):
        arm = dict(self.image(ARM), platform=ARM, artifactType=IMAGE+'config.v1+json')
        amd = dict(self.pin, platform=AMD)
        self.write_index(amd, arm)
        plat = 'linux/arm64/v8'
        self.scan(plat)
        self.verify('verified', arm['digest'], plat)
        self.verify('mismatch', arm['digest'], 'linux/arm64', 'platform_missing')
        self.verify('mismatch', self.pin['digest'], plat, 'manifest_pin')
        self.verify('mismatch', self.pin['digest'], 'linux/amd64', 'oci_identity')
        self.write_index(amd, arm, arm)
        self.verify('unsupported', arm['digest'], plat, 'ambiguous_platform')
        self.write_index(amd, self.pin)
        self.verify('unsupported', code='unlabelled_platform')
        self.write_index(dict(arm, platform=AMD))
        self.verify('mismatch', arm['digest'], code='config_platform')

    def test_repeated_and_zero_layers(self):
        self.layers.append(self.layers[0])
        self.diffs.append(self.diffs[0])
        self.pin = self.image()
        self.write_index(self.pin)
        self.scan()
        self.verify('verified')
        self.layers.clear()
        self.diffs.clear()
        self.pin = self.image()
        self.write_index(self.pin)
        self.scan()
        self.verify('verified')

    def test_metadata_number_tokens(self):
        self.scan()
        original = self.index.read_bytes()
        self.index.write_bytes(b'{"extension":[1e999,' + b'9'*5000 + b'],' + original[1:])
        self.verify('verified')
        for value in (b'NaN', b'Infinity', b'-Infinity'):
            self.index.write_bytes(b'{"extension":' + value + b',' + original[1:])
            self.verify('invalid_input', code='non_json_number')
        self.index.write_bytes(b'{"extension":"\\ud800",' + original[1:])
        self.verify('invalid_input', code='malformed_json')
        self.index.write_bytes(original.replace(b'"schemaVersion":2', b'"schemaVersion":2e0'))
        self.verify('invalid_input', code='index_schema')
        size = str(self.pin['size']).encode()
        self.index.write_bytes(original.replace(b'"size":' + size, b'"size":1e999'))
        self.verify('invalid_input', code='descriptor_size')

    def test_input_errors(self):
        self.scan()
        self.write_index(dict(self.pin, size=self.pin['size']+1))
        self.verify('invalid_input', code='blob_size')
        self.write_index(dict(self.pin, mediaType=IMAGE+'index.v1+json'))
        self.verify('unsupported', code='media_type')
        self.write_index(dict(self.pin, artifactType='application/example'))
        self.verify('unsupported', code='artifact_type')
        self.index.write_bytes(b'{"schemaVersion":2,' + self.index.read_bytes()[1:])
        self.verify('invalid_input', code='duplicate_key')
        self.write_index(self.pin)
        for record in (self.pin, self.config, *self.layers):
            path = self.blobs/record['digest'][7:]
            original = path.read_bytes()
            path.write_bytes(original[:-1]+bytes([original[-1] ^ 1]))
            self.verify('invalid_input')
            path.write_bytes(original)
        path.unlink()
        self.verify('inconclusive')

    def test_ambiguous_candidate_and_report_destination(self):
        self.scan()
        original = self.index.read_bytes()
        cmd = [VERIFY, '--profile', PROFILE, '--input', self.layout, '--sbom', self.sbom,
               '--platform', 'linux/amd64', '--manifest-digest', self.pin['digest'], '--report', self.index]
        self.assertEqual(subprocess.run(cmd, capture_output=True, timeout=10).returncode, 2)
        self.assertEqual(self.index.read_bytes(), original)
        self.sbom.write_bytes(b'{"inputSnapshots":[],' + self.sbom.read_bytes().lstrip()[1:])
        self.verify('invalid_input', code='duplicate_key')
        self.sbom.write_bytes(b'{}{}')
        self.verify('invalid_input', code='malformed_json')

    def test_config_and_payload(self):
        self.scan()
        self.diffs.reverse()
        self.pin = self.image()
        self.write_index(self.pin)
        self.verify('invalid_input', code='diff_id')
        self.diffs.pop()
        self.pin = self.image()
        self.write_index(self.pin)
        self.verify('invalid_input', code='layer_count')
        self.diffs = ['sha256:'+sha(self.plain), 'sha256:'+sha(self.data)]
        # Bytes beyond tar's terminator are still part of the DiffID.
        self.layers[-1] = self.blob('layer.v1.tar+gzip', gzip.compress(self.data+b'extra'))
        self.pin = self.image()
        self.write_index(self.pin)
        self.verify('invalid_input', code='diff_id')
        self.layers[-1] = self.blob('layer.v1.tar+gzip', gzip.compress(self.data)[:-3])
        self.pin = self.image()
        self.write_index(self.pin)
        self.verify('invalid_input', code='gzip_stream')
        self.layers *= 65
        self.diffs *= 65
        self.pin = self.image()
        self.write_index(self.pin)
        self.verify('inconclusive', code='layer_limit')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('verifier', type=Path)
    parser.add_argument('--validate-schema', action='store_true')
    args = parser.parse_args()
    CLI, VERIFY = args.ravel.resolve(strict=True), args.verifier.resolve(strict=True)
    BUILD = {key: sha(file.read_bytes()) for key, file in (
        ('launcherSha256', VERIFY), ('readerSha256', VERIFY.with_name('dpkg-reader')),
        ('ociSha256', VERIFY.with_name('oci_identity.py')))}
    spec = hashlib.sha256()
    for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'OciSpec.lean',
                 '../../spec/oci-layout-identity-v1.md', '../../spec/profiles.json'):
        spec.update(hashlib.sha256((LEAN/name).read_bytes()).digest())
    REVISION = spec.hexdigest()
    VALIDATOR = None
    if args.validate_schema:
        from jsonschema import Draft202012Validator
        VALIDATOR = Draft202012Validator(json.loads((LEAN/'report.schema.json').read_bytes()))
        VALIDATOR.check_schema(VALIDATOR.schema)
    run = unittest.main(argv=[__file__], exit=False)
    if not run.result.wasSuccessful():
        raise SystemExit(1)
    counts = Identity.counts
    print(f"OCI の入力同一性は {counts['verified']} 件一致、異常・対象外など "
          f"{sum(counts.values())-counts['verified']} 件を拒否。ファイル・パッケージの内容は判定対象外です。")
