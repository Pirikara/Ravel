"""Synthetic changesets with explicit final path and content expectations."""
import hashlib
import io
import json
import tarfile


def layer(*members):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.PAX_FORMAT) as tf:
        for name, value in members:
            entry = tarfile.TarInfo(name)
            if isinstance(value, bytes):
                entry.size = len(value)
                tf.addfile(entry, io.BytesIO(value))
            else:
                if value is None:
                    entry.type = tarfile.DIRTYPE
                else:
                    entry.type, entry.linkname = value
                tf.addfile(entry)
    return stream.getvalue()


def file(path, content, index=0, header=0):
    return dict(path=path, kind='file', layer=index, header=header, data=header+512,
                size=len(content), sha256=hashlib.sha256(content).hexdigest())


def directory(path):
    return dict(path=path, kind='directory')


def sym(target):
    return tarfile.SYMTYPE, target


def hard(target):
    return tarfile.LNKTYPE, target


class FilesystemCases:
    def test_fs_binding(self):
        doc = self.scan()
        expected = [directory(p) for p in ('/var', '/var/lib', '/var/lib/dpkg')]
        expected.append(file('/var/lib/dpkg/status', self.data[512:1024].rstrip(b'\0'), 1))
        self.assertEqual(self.verify('verified', fs=True), expected)
        # This profile checks snapshots, not the inventory of installed packages.
        doc.update(components=[], edges=[])
        self.sbom.write_text(json.dumps(doc))
        self.assertEqual(self.verify('verified', fs=True), expected)
        doc['inputSnapshots'][2:] = reversed(doc['inputSnapshots'][2:])
        self.sbom.write_text(json.dumps(doc))
        self.verify('mismatch', fs=True, code='oci_identity')
        self.install_layers()
        self.assertEqual(self.verify('verified', fs=True), [])

    def test_fs_changesets(self):
        base = layer(('d/old/n', b'x'), ('d/keep', b'y'), ('dd', b'z'))
        for marker in ('.wh.d', 'd/.wh..wh..opq', '.wh..wh..opq'):
            for first in (False, True):
                entries = [(marker, b''), ('d/keep', b'new')]
                upper = layer(*(entries if first else reversed(entries)))
                self.install_layers(base, upper)
                expected = [directory('/d'), file('/d/keep', b'new', 1, 512 if first else 0)]
                if marker != '.wh..wh..opq':
                    expected.append(file('/dd', b'z', header=2048))
                with self.subTest(marker=marker, first=first):
                    self.assertEqual(self.verify('verified', fs=True), expected)
        self.install_layers(base, layer(('d', b'flat')))
        self.assertEqual(self.verify('verified', fs=True),
                         [file('/d', b'flat', 1), file('/dd', b'z', header=2048)])
        self.install_layers(base, layer(('d', b'flat')), layer(('d', None), ('d/new', b'x')))
        self.assertEqual(self.verify('verified', fs=True),
                         [directory('/d'), file('/d/new', b'x', 2, 512), file('/dd', b'z', header=2048)])
        self.install_layers(base, layer(('d', sym('dd'))), layer(('.wh.dd', b'')))
        self.assertEqual(self.verify('verified', fs=True),
                         [dict(path='/d', kind='symlink', link='dd', resolved=None)])

    def test_fs_links(self):
        data = b'x'*513
        base = layer(('a', data), ('b', hard('a')), ('c', hard('b')))
        for name, value in (('a', b'new'), ('.wh.a', b'')):
            self.install_layers(base, layer((name, value)))
            expected = [file('/a', value, 1)] if value else []
            for dest, src in (('/b', 'a'), ('/c', 'b')):
                expected.append(dict(file(dest, data), kind='hardlink', link=src))
            self.assertEqual(self.verify('verified', fs=True), expected)
        targets = {'abs': ('/d/sub', '/d/sub'), 'rel': ('abs/../f', '/d/f'),
                   'd/up': ('../../../d/./f', '/d/f'), 'root': ('/', '/'),
                   'loop': ('loop', None), 'a': ('b', None), 'b': ('a', None),
                   'lost': ('no/file', None), 'slash': ('d/f/', None), 'bad': ('d/f/..', None)}
        self.install_layers(layer(*[(p, sym(dest)) for p, (dest, _) in targets.items()]),
                            layer(('d/f', b'x'), ('d/sub', None)))
        expected = [directory('/d'), directory('/d/sub'), file('/d/f', b'x', 1)]
        expected.extend(dict(path='/'+p, kind='symlink', link=dest, resolved=result)
                        for p, (dest, result) in targets.items())
        self.assertEqual(self.verify('verified', fs=True), sorted(expected, key=lambda e: e['path']))

    def test_fs_invalid(self):
        for name, value in (('.wh.', b''), ('.wh..', b''), ('.wh...', b''), ('.wh..wh.bad', b''),
                            ('.wh.x', b'bad'), ('.wh..wh..opq', None), ('.wh.x', sym('y'))):
            self.install_layers(layer((name, value)))
            self.verify('invalid_input', fs=True, code='fs_marker')
        for layers in (
            [layer(('.wh.x/file', b''))],
            [layer(('b', hard('a')), ('a', b''))],
            [layer(('a', hard('b')), ('b', hard('a')))],
            [layer(('b', hard('missing')))],
            [layer(('a', sym('dest')), ('b', hard('a')))],
            [layer(('a', b'')), layer(('b', hard('a')))],
            [layer(('a', sym('d'))), layer(('a/b', b''))],
            [layer(('a', b'')), layer(('a/b', b''))],
        ):
            self.install_layers(*layers)
            self.verify('unsupported', fs=True, code='fs_feature')

    def test_fs_limits(self):
        # A small number of headers can imply a large number of directories.
        deep = layer(*[(f'd{i}'+'/x'*254, b'') for i in range(130)])
        self.install_layers(layer(('x'+'/y'*256, b'')))
        self.verify('inconclusive', tar=True, code='tar_limit')
        self.verify('inconclusive', fs=True, code='tar_limit')
        for raw in (deep, layer(('a', sym('./'*210+'a')))):
            self.install_layers(raw)
            self.verify('verified', tar=True)
            self.verify('inconclusive', fs=True, code='fs_limit')
