"""O5 tests use native scans and mutations of those same documents."""
import copy
import json

from filesystem_cases import layer


def encode(value):
    return json.dumps(value).encode()


def install(name='alpha', version='1.0.0', **kwargs):
    return 'a/node_modules/'+name+'/package.json', encode(dict(name=name, version=version, **kwargs))


def lock(version='1.0.0', host='one.test', prefix='', pair=False, generation=3, **kwargs):
    obj = dict(version=version, resolved='https://'+host+'/a.tgz', **kwargs)
    packages = {'': {}, prefix+'node_modules/alpha': obj}
    if pair:
        obj['dependencies'] = {'beta': '2.0.0'}
        packages[prefix+'node_modules/beta'] = dict(version='2.0.0')
    return encode(dict(lockfileVersion=generation, packages=packages))


NEAR = 'a/package-lock.json'
FAR = ('package-lock.json', lock(prefix='a/', host='far.test'))
SECOND = 'a/npm-shrinkwrap.json'
RUBY = ('app/gems/3.3.0/specifications/alpha-1.0.0.gemspec',
        b'# stub: alpha 1.0.0 ruby lib\nGem::Specification.new do |s|\n'
        b'  s.name = "alpha".freeze\n  s.version = "1.0.0".freeze\nend\n')
GEM = b'GEM\n  remote: https://one.test\n  specs:\n    alpha (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  alpha\n'
PYTHON = ('app/site-packages/demo_project-1.0.0.dist-info/METADATA',
          b'Metadata-Version: 2.3\nName: demo-project\nVersion: 1.0.0\n')
PIP = b'Demo_Project==1.0.0\n'


class LockCases:
    def correlation(self, expected, *layers):
        self.install_layers(*layers)
        doc = self.scan()
        counts = self.verify('verified', lock=True)['counts']
        self.assertEqual(tuple(counts[k] for k in ('observations', 'declarations', 'correlations')), expected)
        return doc

    def test_lock_scope(self):
        for label, seen, files, n in [
            ('near', install(), [FAR, (NEAR, lock())], 1),
            ('wrong version', install(), [FAR, (NEAR, lock('2.0.0'))], 0),
            ('other placement', install(), [FAR, (NEAR, lock(prefix='node_modules/b/'))], 1),
            ('known conflict', install(_resolved='https://far.test/a.tgz'), [FAR, (NEAR, lock())], 0),
            ('known', install(_resolved='https://one.test/a.tgz'), [FAR, (NEAR, lock())], 1),
            ('equivalent', install(), [(NEAR, lock()), (SECOND, lock())], 1),
            ('different sources', install(), [(NEAR, lock()), (SECOND, lock(host='two.test'))], 0),
            ('different hashes', install(), [(NEAR, lock(integrity='sha256-'+'A'*43+'=')), (SECOND, lock())], 0),
            ('python', PYTHON, [('requirements.txt', PIP), ('app/requirements.txt', PIP.replace(b'1.', b'2.'))], 0),
            ('ruby', RUBY, [('Gemfile.lock', GEM), ('app/Gemfile.lock', GEM.replace(b'1.', b'2.'))], 0),
        ]:
            for reverse in (False, True):
                with self.subTest(case=label, reverse=reverse):
                    self.correlation((1, 2, n), layer(seen), layer(*(files[::-1] if reverse else files)))

    def test_lock_stale_ancestor(self):
        # Reuse the exact same lower layer. Its evidence is still byte-correct,
        # but a nearer contradictory declaration now rules out the attachment.
        lower = layer(install(), FAR)
        before = self.correlation((1, 1, 1), lower)
        after = self.correlation((1, 2, 0), lower, layer((NEAR, lock('2.0.0'))))
        after['components'][0]['evidence'].append(before['components'][0]['evidence'][1])
        self.sbom.write_bytes(encode(after))
        self.verify('mismatch', lock=True, code='lock_correlation')

    def test_lock_overlay(self):
        self.correlation((3, 3, 3), layer(RUBY, PYTHON, install()), layer(('app/Gemfile.lock', GEM),
                         ('app/requirements.txt', PIP), (NEAR, lock(generation=2))))
        self.correlation((1, 1, 1), layer(install(), FAR, (NEAR, lock('2.0.0'))), layer(('a/.wh.package-lock.json', b'')))
        self.correlation((0, 2, 0), layer(install(), (NEAR, lock(pair=True))),
                         layer(('a/node_modules/.wh.alpha', b'')))
        self.correlation((1, 2, 1), layer(install(), (NEAR, lock(pair=True))))
        self.correlation((1, 1, 1), layer(PYTHON, ('build/requirements.txt', PIP)))
        self.correlation((2, 1, 0), layer(PYTHON, ('other/'+PYTHON[0], PYTHON[1]), ('build/requirements.txt', PIP)))

    def test_lock_mutations(self):
        original = self.correlation((2, 2, 2), layer(install(), install('beta', '2.0.0')),
                                    layer((NEAR, lock(pair=True, integrity='sha256-'+'A'*43+'='))))
        original['components'].reverse()
        original['edges'].reverse()
        for c in original['components']:
            c['evidence'].reverse()
        self.sbom.write_bytes(encode(original))
        self.verify('verified', lock=True)
        for change in ('missing', 'duplicate', 'name', 'version', 'placement', 'hash', 'detach', 'wrong pointer',
                       'origin', 'promote', 'membership', 'dependency', 'reverse', 'condition', 'edge proof'):
            with self.subTest(change=change):
                doc = copy.deepcopy(original)
                c = doc['components'][0]
                edge = next(e for e in doc['edges'] if e['kind'] == 'depends_on')
                if change == 'missing':
                    doc['components'].clear()
                elif change == 'duplicate':
                    clone = copy.deepcopy(c)
                    clone['id'] = 'extra'
                    doc['components'].append(clone)
                elif change in ('name', 'version'):
                    c[change] = 'other'
                elif change == 'placement':
                    c['evidence'][1]['inputPath'] += '.old'
                elif change == 'hash':
                    c['hashes'] = [dict(alg='SHA-256', content='0'*64)]
                elif change == 'detach':
                    c['evidence'].pop(0)
                elif change == 'wrong pointer':
                    c['evidence'][0]['pointer'] += 'other'
                elif change == 'origin':
                    doc['origins'].clear()
                elif change == 'promote':
                    doc['origins'][0]['status'] = 'recorded_in_install_metadata'
                elif change == 'membership':
                    doc['edges'] = [edge]
                elif change == 'dependency':
                    doc['edges'].remove(edge)
                elif change == 'reverse':
                    edge['from'], edge['to'] = edge['to'], edge['from']
                elif change == 'condition':
                    del edge['condition']
                else:
                    edge['evidence']['line'] = 3
                self.sbom.write_bytes(encode(doc))
                self.verify('mismatch', lock=True, code='lock_correlation')

    def test_lock_outside_contract(self):
        for expected, file in [('unsupported', ('README', b'')), ('unsupported', (NEAR, lock(generation=4))),
                               ('unsupported', (NEAR, lock(link=True))), ('invalid_input', (NEAR, b'{')),
                               ('inconclusive', (NEAR, b' ' * (2**20+1)))]:
            with self.subTest(expected=expected, name=file[0]):
                self.install_layers(layer(install(), file))
                self.scan()
                self.verify(expected, lock=True)
