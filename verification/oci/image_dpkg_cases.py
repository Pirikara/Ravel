"""Bind the dpkg projection of a native OCI document to the final database."""
from copy import deepcopy
import hashlib
import json

from filesystem_cases import hard, layer, sym

STATUS = 'var/lib/dpkg/status'
RECORD = b'Package: demo\nVersion: 2.0\nArchitecture: amd64\nStatus: install ok installed\n\n'


class ImageDpkgCases:
    def test_database_selection(self):
        self.scan()
        report = self.verify('verified', dpkg=True)
        self.assertEqual(report['counts']['installed'], 1)
        self.assertEqual(report['dpkgStatus']['layer'], 1)
        second = RECORD.replace(b'demo', b'other').replace(b'amd64', b'all')
        for marker in ('var/lib/dpkg/.wh.status', 'var/lib/.wh..wh..opq'):
            data = RECORD + second
            self.install_layers(self.data, layer((marker, b''), (STATUS, data)), layer(('keep', b'x')))
            self.scan()
            result = self.verify('verified', dpkg=True)
            self.assertEqual(result['counts']['installed'], 2)
            db = result['dpkgStatus']
            self.assertEqual((db['layer'], db['header'], db['data'], db['size'], db['sha256']),
                             (1, 512, 1024, len(data), hashlib.sha256(data).hexdigest()))
        self.install_layers(layer((STATUS, RECORD.replace(b'install ok installed', b'deinstall ok config-files'))))
        self.assertEqual(self.verify('verified', dpkg=True)['counts']['installed'], 0)

    def test_database_absence(self):
        for raw, code in [
            ([], 'dpkg_missing'),
            ([self.data, layer(('var/lib/.wh.dpkg', b''))], 'dpkg_removed'),
            ([self.data, layer(('var/.wh..wh..opq', b''))], 'dpkg_removed'),
            ([self.data, layer(('var', b''))], 'dpkg_removed'),
            ([layer((STATUS, sym('/db')), ('db', RECORD))], 'dpkg_not_regular'),
            ([layer(('db', RECORD), (STATUS, hard('db')))], 'dpkg_not_regular'),
            ([layer((STATUS, None))], 'dpkg_not_regular'),
            ([layer(('var/lib/dpkg', sym('/db')), ('db/status', RECORD))], 'dpkg_indirect'),
            ([layer((STATUS+'.d/demo', RECORD))], 'dpkg_fragments'),
            ([self.data, layer((STATUS+'.d/demo', RECORD))], 'dpkg_mixed'),
        ]:
            with self.subTest(code=code):
                self.install_layers(*raw)
                self.verify('unsupported', dpkg=True, code=code)
        self.install_layers(layer((STATUS, b'Package: missing-fields\n')))
        self.verify('invalid_input', dpkg=True, code='status_grammar')

    def test_database_correspondence(self):
        self.install_layers(self.data, layer((STATUS, RECORD)))
        doc = self.scan()
        self.assertEqual(len(doc['components']), 1)
        base = doc['components'][0]
        self.assertEqual(base['version'], '2.0')
        doc['components'].append(dict(id='other:1', kind='package', evidence=[]))
        doc['edges'].append(dict(kind='installed', **{'from': 'root', 'to': 'other:1'}))
        base['evidence'].insert(0, dict(collector='oci-os-release'))
        self.sbom.write_text(json.dumps(doc))
        self.assertEqual(self.verify('verified', dpkg=True)['counts']['installed'], 1)
        for attr, value in [('version', '1.0'), ('name', 'new'), ('platform', 'arm64'),
                            ('context', 'status=installed;image=linux/arm64'), ('id', 'other:1'),
                            ('id', 'renamed:2'), ('evidence', base['evidence']*2), ('evidence', [])]:
            with self.subTest(field=attr):
                altered = deepcopy(doc)
                altered['components'][0][attr] = value
                self.sbom.write_text(json.dumps(altered))
                self.verify('mismatch', dpkg=True)
        for attr, value in [('inputDigest', 'sha256:'+'0'*64), ('line', 2),
                            ('inputPath', 'oci:'+self.layers[0]['digest']+'!/'+STATUS),
                            ('collector', 'other'), ('method', 'other')]:
            altered = deepcopy(doc)
            altered['components'][0]['evidence'][1][attr] = value
            altered['edges'][0]['evidence'][attr] = value
            self.sbom.write_text(json.dumps(altered))
            self.verify('mismatch', dpkg=True)
        for attr, value in [('from', 'other:1'), ('to', 'other:1'), ('condition', 'test'),
                            ('kind', 'depends_on'), ('evidence', {})]:
            altered = deepcopy(doc)
            altered['edges'][0][attr] = value
            self.sbom.write_text(json.dumps(altered))
            self.verify('mismatch', dpkg=True)
        for key in ('components', 'edges'):
            for replacement in ([], doc[key]+doc[key][:1]):
                self.sbom.write_text(json.dumps(dict(doc, **{key: replacement})))
                self.verify('mismatch', dpkg=True)
        self.sbom.write_text(json.dumps(dict(doc, components=[], edges=[])))
        self.verify('verified', fs=True)
        self.verify('mismatch', dpkg=True, code='occurrence_or_line')
        doc['inputSnapshots'][2:] = reversed(doc['inputSnapshots'][2:])
        self.sbom.write_text(json.dumps(doc))
        self.verify('mismatch', dpkg=True, code='oci_identity')
