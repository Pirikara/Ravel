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

from filesystem_cases import FilesystemCases
from lock_cases import LockCases
from image_dpkg_cases import ImageDpkgCases

PROFILE = 'oci-layout-identity-v1'
TAR = 'oci-tar-inventory-v1'
FS = 'oci-final-filesystem-v1'
LOCK = 'oci-lock-correlation-v1'
DPKG = 'oci-dpkg-status-inventory-v1'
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


class Identity(LockCases, FilesystemCases, ImageDpkgCases, unittest.TestCase):
    counts = Counter()
    tar_counts = Counter()
    fs_counts = Counter()
    lock_counts = Counter()
    dpkg_counts = Counter()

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

    def verify(self, expected, pin=None, platform='linux/amd64', code=None, tar=False, fs=False, dpkg=False, lock=False):
        fs = fs or dpkg or lock
        tar = tar or fs
        profile = LOCK if lock else DPKG if dpkg else FS if fs else TAR if tar else PROFILE
        digest = pin if pin is not None else self.pin['digest']
        cmd = [VERIFY, '--profile', profile, '--input', self.layout, '--sbom', self.sbom,
               '--platform', platform, '--manifest-digest', digest]
        p = subprocess.run(cmd, cwd=self.root, timeout=45, capture_output=True)
        self.assertEqual(p.returncode, 0 if expected == 'verified' else 3, p)
        doc = json.loads(p.stdout)
        if VALIDATOR:
            VALIDATOR.validate(doc)
        self.assertEqual((doc['status'], doc['profile'], doc['stage']), (expected, profile, 'draft'), doc)
        revisions = {PROFILE: REVISION, TAR: TAR_REVISION, FS: FS_REVISION, DPKG: DPKG_REVISION, LOCK: LOCK_REVISION}
        self.assertEqual(doc['specRevision'], revisions[profile])
        build = BUILD.copy()
        if lock:
            build['correlationSha256'] = sha(VERIFY.with_name('oci_correlation.py').read_bytes())
        self.assertEqual(doc['verifierBuild'], build)
        self.assertEqual(doc['subject']['sha256'], sha(self.sbom.read_bytes()))
        self.assertEqual(doc['input']['manifestDigest'], digest)
        self.assertEqual(doc['input']['platform'], platform)
        proven = {c['dimension'] for c in doc['claims'] if c['status'] == 'verified'}
        if expected == 'verified':
            claims = {'selected-manifest', 'ordered-layer-identity'}
            counts = {'layers': len(self.layers)}
            if tar:
                claims.add('tar-inventory')
                layers = doc['tarInventory']
                counts['members'] = sum(len(layer['members']) for layer in layers)
                self.assertEqual([layer['diffID'] for layer in layers], self.diffs)
            if fs:
                claims.add('final-filesystem')
                counts['paths'] = len(doc['finalFilesystem'])
                paths = [row['path'] for row in doc['finalFilesystem']]
                self.assertEqual(paths, sorted(set(paths)))
            if lock:
                claims.add('lock-correlation')
                counts.update({k: doc['counts'][k] for k in ('declarations', 'observations', 'correlations')})
            if dpkg:
                claims.update(('oci-dpkg-occurrences', 'oci-dpkg-evidence', 'oci-dpkg-membership'))
                n = doc['counts']['installed']
                counts.update(installed=n, components=n, edges=n)
                db = doc['dpkgStatus']
                self.assertEqual(db['blob'], self.layers[db['layer']]['digest'])
                self.assertIn({k: v for k, v in db.items() if k != 'blob'}, doc['finalFilesystem'])
            self.assertEqual(proven, claims)
            self.assertEqual(doc['counts'], counts)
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
        if expected != 'verified' or not tar:
            self.assertNotIn('tarInventory', doc)
        if expected != 'verified' or not fs:
            self.assertNotIn('finalFilesystem', doc)
        if expected != 'verified' or not dpkg:
            self.assertNotIn('dpkgStatus', doc)
        if lock:
            self.lock_counts[expected] += 1
            return doc
        if dpkg:
            self.dpkg_counts[expected] += 1
            return doc
        if fs:
            self.fs_counts[expected] += 1
            return doc.get('finalFilesystem')
        (self.tar_counts if tar else self.counts)[expected] += 1
        return doc.get('tarInventory')

    def install_layers(self, *layers):
        # Bind even structurally broken archives to consistent descriptors and
        # snapshots so rejection cannot be attributed to a bad digest.
        self.layers = [self.blob('layer.v1.tar', raw) for raw in layers]
        self.diffs = [item['digest'] for item in self.layers]
        self.pin = self.image()
        self.write_index(self.pin)
        snapshots = [dict(kind='oci-manifest', path='oci:manifest', digest=self.pin['digest']),
                     dict(kind='oci-config', path='oci:config', digest=self.config['digest'])]
        snapshots.extend(dict(kind='oci-layer', path='oci:'+d, digest=d) for d in self.diffs)
        self.sbom.write_bytes(encode(dict(schemaVersion='0.1', components=[], edges=[], inputSnapshots=snapshots,
                                          coverage=dict(manager='oci', platforms=['linux/amd64']))))

    def test_dpkg_reader_span(self):
        # Bypass the launcher's selection. Even identical database bytes in
        # two layers must be bound to the visible occurrence.
        self.install_layers(self.data, self.data)
        self.scan()
        raw = self.root/'layer.tar'
        raw.write_bytes(self.data)
        data = self.data[512:1024].rstrip(b'\0')
        for index, header, size in [(1, 0, len(data)), (0, 0, len(data)),
                                    (1, 512, len(data)), (1, 0, len(data)-1)]:
            cmd = [VERIFY.with_name('dpkg-reader'), '--filesystem-dpkg', self.sbom, 'linux/amd64',
                   self.layers[1]['digest'], 'sha256:'+sha(data), str(index), str(header), str(size), raw, raw]
            run = subprocess.run(cmd, timeout=30, capture_output=True)
            if (index, header, size) == (1, 0, len(data)):
                self.assertEqual(run.returncode, 0, run)
                self.assertEqual(json.loads(run.stdout)['installed'], 1)
            else:
                self.assertEqual(run.returncode, 1, run)
                self.assertEqual(json.loads(run.stdout)['code'], 'status_binding')

    def test_tar_binding(self):
        doc = self.scan()
        layers = self.verify('verified', tar=True)
        self.assertEqual(layers[0]['members'], [])
        self.assertEqual(layers[1]['members'], [
            dict(start=0, header=0, data=512, next=1024, size=len(self.data[512:1024].rstrip(b'\0')),
                 name='var/lib/dpkg/status', link='', kind='file')])
        doc['inputSnapshots'][2:] = reversed(doc['inputSnapshots'][2:])
        self.sbom.write_bytes(encode(doc))
        self.verify('mismatch', tar=True, code='oci_identity')
        self.install_layers(self.data, self.data)
        layers = self.verify('verified', tar=True)
        self.assertEqual(layers[0], layers[1])
        self.install_layers()
        self.assertEqual(self.verify('verified', tar=True), [])

    def test_tar_records(self):
        long = 'a'*99 + '/item'
        entry = tarfile.TarInfo(long)
        entry.size = 513
        directory = tarfile.TarInfo('dir')
        directory.type = tarfile.DIRTYPE
        hard = tarfile.TarInfo('short')
        hard.type, hard.linkname = tarfile.LNKTYPE, 'file'
        link = tarfile.TarInfo('é'*80)
        link.type, link.linkname = tarfile.SYMTYPE, '../' + long
        raw = (entry.tobuf(tarfile.USTAR_FORMAT) + b'A'*513 + bytes(511)
               + directory.tobuf(tarfile.GNU_FORMAT) + hard.tobuf(tarfile.GNU_FORMAT)
               + link.tobuf(tarfile.PAX_FORMAT) + bytes(1536))
        self.install_layers(raw)
        self.scan()
        rows = self.verify('verified', tar=True)[0]['members']
        self.assertEqual(rows, [
            dict(start=0, header=0, data=512, size=513, next=1536, name=long, kind='file', link=''),
            dict(start=1536, header=1536, data=2048, size=0, next=2048, name='dir/', kind='directory', link=''),
            dict(start=2048, header=2048, data=2560, size=0, next=2560, name='short', kind='hardlink', link='file'),
            dict(start=2560, header=3584, data=4096, size=0, next=4096, name=link.name,
                 kind='symlink', link=link.linkname)])

    def test_tar_distinct_unicode_paths(self):
        # Canonically equivalent names can still be distinct Linux directory entries.
        names = ['docs/caf\u00e9', 'docs/cafe\u0301']
        records = [tarfile.TarInfo(name).tobuf(tarfile.PAX_FORMAT) for name in names]
        for name, raw in zip(names, records, strict=True):
            self.assertIn(b'path=' + name.encode() + b'\n', raw)
        self.install_layers(b''.join(records)+bytes(1024))
        self.scan()
        members = self.verify('verified', tar=True)[0]['members']
        self.assertEqual([m['name'].encode() for m in members], [name.encode() for name in names])

    def test_tar_control_character_boundaries(self):
        for cp, status in ((0x7f, 'unsupported'), (0x80, 'unsupported'), (0x85, 'unsupported'),
                           (0x9f, 'unsupported'), (0xa0, 'verified')):
            for fmt in (tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT):
                with self.subTest(codepoint=cp, format=fmt):
                    item = tarfile.TarInfo('dir/' + chr(cp) + 'file')
                    self.install_layers(item.tobuf(fmt) + bytes(1024))
                    self.verify(status, tar=True)
        for fmt in (tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT):
            link = tarfile.TarInfo('link')
            link.type, link.linkname = tarfile.SYMTYPE, 'a\u0085b'
            self.install_layers(link.tobuf(fmt) + bytes(1024))
            self.verify('unsupported', tar=True)

    def test_tar_boundaries(self):
        header = self.data[:512]
        body = self.data[512:1024]
        end = bytes(1024)
        bad_header = bytes([header[0] ^ 1]) + header[1:]
        for name, raw in {
                'missing': b'', 'short-header': header[:511], 'no-end': header+body,
                'partial-payload': header+body[:10], 'padding': header+body[:-1]+b'x'+end,
                'one-block': header+body+bytes(512), 'misaligned': self.data+b'\0',
                'checksum': bad_header+body+end, 'hidden': end+self.data,
                'bad-tail': self.data+bytes(511)+b'x', 'gap': bytes(512)+self.data,
        }.items():
            with self.subTest(name=name):
                self.install_layers(self.data, raw)
                self.verify('verified')
                self.verify('invalid_input', tar=True, code='tar_structure')

    def test_tar_conflicts_and_extensions(self):
        def hdr(path, kind=tarfile.REGTYPE, link='', pax=None):
            f = tarfile.TarInfo(path)
            f.type, f.linkname, f.pax_headers = kind, link, pax or {}
            return f.tobuf(tarfile.PAX_FORMAT)

        file = hdr('file')
        directory = hdr('file', tarfile.DIRTYPE)
        nested = hdr('file/child')
        for name, records, code in (
                ('dup', file+file, 'tar_duplicate'), ('alias', directory+file, 'tar_duplicate'),
                ('parent', file+nested, 'tar_parent'), ('reverse', nested+file, 'tar_parent'),
                ('link-parent', hdr('file', tarfile.SYMTYPE, 'dir')+nested, 'tar_parent'),
                ('absolute', hdr('/file'), 'tar_feature'), ('up', hdr('../file'), 'tar_feature'),
                ('double', hdr('a//b'), 'tar_feature'), ('dot', hdr('a/./b'), 'tar_feature'),
                ('pax-name', hdr('safe', pax={'path': '../other'}), 'tar_feature'),
                ('hardlink', hdr('file', tarfile.LNKTYPE, '/file'), 'tar_feature'),
                ('sparse', hdr('file', tarfile.GNUTYPE_SPARSE), 'tar_feature'),
                ('fifo', hdr('file', tarfile.FIFOTYPE), 'tar_feature'),
                ('override', hdr('file', pax={'size': '0'}), 'tar_feature')):
            with self.subTest(name=name):
                self.install_layers(records+bytes(1024))
                self.verify('unsupported', tar=True, code=code)

        extended = hdr('file', pax={'path': 'resolved'})
        for raw in (extended[:512]+b'0'+extended[513:], extended[:1024],
                    extended[:1023]+b'X'+extended[1024:]):
            self.install_layers(raw+bytes(1024))
            self.verify('invalid_input' if len(raw) > 1024 else 'unsupported', tar=True)
        self.install_layers(hdr('file', pax={'path': 'p'*5000})+bytes(1024))
        self.verify('inconclusive', tar=True, code='tar_limit')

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
    for name in ('TarSpec.lean', '../../spec/oci-tar-inventory-v1.md'):
        spec.update(hashlib.sha256((LEAN/name).read_bytes()).digest())
    TAR_REVISION = spec.hexdigest()
    for name in ('FsSpec.lean', 'Fs.lean', '../../spec/oci-final-filesystem-v1.md'):
        spec.update(hashlib.sha256((LEAN/name).read_bytes()).digest())
    FS_REVISION = spec.hexdigest()
    lock = spec.copy()
    for name in ('CorrelationSpec.lean', 'Correlation.lean', '../../spec/oci-lock-correlation-v1.md'):
        lock.update(hashlib.sha256((LEAN/name).read_bytes()).digest())
    LOCK_REVISION = lock.hexdigest()
    database = hashlib.sha256()
    for name in ('Spec.lean', 'Candidate.lean', 'JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean',
                 '../../spec/dpkg-status-inventory-v1.md', '../../spec/profiles.json'):
        database.update(hashlib.sha256((LEAN/name).read_bytes()).digest())
    spec.update(database.digest())
    for name in ('ImageDpkgSpec.lean', '../../spec/oci-dpkg-status-inventory-v1.md'):
        spec.update(hashlib.sha256((LEAN/name).read_bytes()).digest())
    DPKG_REVISION = spec.hexdigest()
    VALIDATOR = None
    if args.validate_schema:
        from jsonschema import Draft202012Validator
        VALIDATOR = Draft202012Validator(json.loads((LEAN/'report.schema.json').read_bytes()))
        VALIDATOR.check_schema(VALIDATOR.schema)
    run = unittest.main(argv=[__file__], exit=False)
    if not run.result.wasSuccessful():
        raise SystemExit(1)
    counts = Identity.counts
    print(f"OCI input identity: {counts['verified']} verified and {sum(counts.values())-counts['verified']} rejected, "
          "including invalid and unsupported cases. File and package contents are outside this check.")
    counts = Identity.tar_counts
    print(f"OCI tar inventories: {counts['verified']} verified and {sum(counts.values())-counts['verified']} rejected, "
          "including invalid and unsupported cases. Final filesystem layout is outside this check.")
    counts = Identity.fs_counts
    print(f"OCI final filesystem layout: {counts['verified']} verified and {sum(counts.values())-counts['verified']} rejected, "
          "including invalid and unsupported cases. Package extraction results are outside this check.")
    counts = Identity.lock_counts
    print(f"OCI lockfiles: {counts['verified']} verified, {counts['mismatch']} altered reports rejected, "
          f"{counts['unsupported']} unsupported, {counts['invalid_input']} invalid inputs, {counts['inconclusive']} inconclusive.")
    counts = Identity.dpkg_counts
    print(f"OCI dpkg inventory, evidence, and ownership: {counts['verified']} verified, "
          f"{counts['mismatch']} mismatches, {counts['invalid_input']} invalid inputs, {counts['unsupported']} unsupported.")
