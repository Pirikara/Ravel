"""Trusted, bounded O5 adapters. No use of the production parsers or resolver."""
import hashlib
import json
import re

from oci_identity import require

LIMIT = 256
DOCUMENT_BYTES = 8 << 20
METADATA_BYTES = 1 << 20
NAME = r'[a-z][a-z0-9_-]*'
VERSION = r'[0-9]+\.[0-9]+\.[0-9]+'
DOWNLOAD = r'https://[a-z0-9.-]+/[a-z0-9./_-]+'
METHOD = 'image-lockfile-correlation'


def supported(ok):
    require(ok, 'lock_shape', 'unsupported')


def budget(ok):
    require(ok, 'lock_limit', 'inconclusive')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def python_name(name):
    return re.sub('[-_.]+', '-', name.lower())


class Inputs:
    def __init__(self):
        self.seen, self.pins, self.links = [], [], []
        self.locks = []

    def read(self, row, blob, raw, decode):
        slot = row['path'][1:]
        base, _, file = slot.rpartition('/')
        supported(re.fullmatch(r'[A-Za-z0-9_./-]+', slot) and len(slot) <= 512)

        def evidence(collector, method=METHOD, line=0, pointer=''):
            ev = dict(inputPath='oci:'+blob+'!'+row['path'], inputDigest='sha256:'+row['sha256'],
                      collector=collector, method=method, line=line)
            if pointer:
                ev['pointer'] = pointer
            return canonical(ev)

        def observe(eco, name, version, proof, source='', source_proof=''):
            self.seen.append(dict(eco=eco, name=name, version=version, slot=slot, proof=proof,
                                  source=source, sourceProof=source_proof))

        def pin(eco, name, version, proof, source='', source_proof='', placement='', signature=''):
            self.pins.append(dict(eco=eco, name=name, version=version, base=base, file=slot,
                                  proof=proof, source=source, sourceProof=source_proof or proof,
                                  placement=placement, signature=signature))
            budget(len(self.pins) <= LIMIT)

        if file in ('package-lock.json', 'npm-shrinkwrap.json'):
            self.locks.append(('npm', base))
            supported('node_modules' not in base.split('/'))
            lock = decode(raw)
            supported(isinstance(lock, dict) and set(lock) == {'lockfileVersion', 'packages'}
                      and type(lock['lockfileVersion']) is int and lock['lockfileVersion'] in (2, 3))
            packages = lock['packages']
            supported(isinstance(packages, dict) and packages.get('') == {})

            def pointer(path):
                return evidence('npm-lock', pointer='/packages/'+path.replace('/', '~1'))

            for path, obj in packages.items():
                if not path:
                    continue
                supported(re.fullmatch(r'(?:[a-z0-9_-]+/)*node_modules/'+NAME, path)
                          and len(path) <= 512 and isinstance(obj, dict)
                          and set(obj) <= {'version', 'resolved', 'dependencies', 'integrity'}
                          and re.fullmatch(VERSION, str(obj.get('version'))))
                if 'integrity' in obj:
                    supported(re.fullmatch(r'sha256-[a-zA-Z0-9+/]{42}[AEIMQUYcgkosw048]=', str(obj['integrity'])))
                if 'resolved' in obj:
                    supported(re.fullmatch(DOWNLOAD, str(obj['resolved'])))
                parent, _, name = path.rpartition('/')
                pin('npm', name, obj['version'], pointer(path), obj.get('resolved', ''),
                    placement='/'.join(filter(None, (base, path, 'package.json'))),
                    signature=obj.get('integrity', ''))
                deps = obj.get('dependencies', {})
                supported(isinstance(deps, dict))
                for dep, v in deps.items():
                    target = parent+'/'+dep
                    supported(dep != name and re.fullmatch(NAME, dep)
                              and isinstance(packages.get(target), dict) and packages[target].get('version') == v)
                    self.links.append(dict(src=pointer(path), dst=pointer(target)))
                    budget(len(self.links) <= LIMIT)
        elif file == 'package.json':
            obj = decode(raw)
            supported(isinstance(obj, dict) and set(obj) <= {'name', 'version', '_resolved'}
                      and isinstance(obj.get('name'), str) and re.fullmatch(NAME, obj['name'])
                      and re.fullmatch(VERSION, str(obj.get('version')))
                      and ('/'+base).endswith('/node_modules/'+obj['name']))
            if '_resolved' in obj:
                supported(re.fullmatch(DOWNLOAD, str(obj['_resolved'])))
            observe('npm', obj['name'], obj['version'], evidence('node-package-json', 'installed-metadata'),
                    obj.get('_resolved', ''), evidence('node-package-json', 'installed-metadata', pointer='/_resolved'))
        elif file == 'requirements.txt':
            self.locks.append(('pypi', base))
            supported(raw.strip())
            names = set()
            for n, line in enumerate(raw.decode().splitlines(), 1):
                match = re.fullmatch(r'([A-Za-z][A-Za-z0-9_.-]*)==('+VERSION+')', line)
                supported(match)
                name = python_name(match[1])
                supported(name not in names)
                names.add(name)
                pin('pypi', name, match[2], evidence('pip-requirements', line=n, pointer=f'line:{n}'))
        elif file == 'METADATA':
            match = re.fullmatch(r'Metadata-Version: 2.3\nName: ([a-z][a-z0-9-]*)\nVersion: ('+VERSION+r')\n', raw.decode())
            supported(match and base.endswith('/site-packages/'+match[1].replace('-', '_')+'-'+match[2]+'.dist-info'))
            observe('pypi', match[1], match[2], evidence('python-dist-info', 'installed-metadata'))
        elif file == 'Gemfile.lock':
            self.locks.append(('gem', base))
            match = re.fullmatch(r'GEM\n  remote: (https://[a-z0-9.-]+)\n  specs:\n    ('+NAME+r') \(('+VERSION+
                                 r')\)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  \2\n', raw.decode())
            supported(match)
            pin('gem', match[2], match[3], evidence('bundler-lock', line=4), match[1], evidence('bundler-lock', line=2))
        elif file.endswith('.gemspec'):
            match = re.fullmatch(r'# stub: ('+NAME+r') ('+VERSION+r') ruby lib\nGem::Specification.new do \|s\|\n'
                                 r'  s.name = "\1"\.freeze\n  s.version = "\2"\.freeze\nend\n', raw.decode())
            supported(match and file == match[1]+'-'+match[2]+'.gemspec'
                      and re.search('/gems/'+VERSION+'/specifications$', '/'+base))
            observe('gem', match[1], match[2], evidence('ruby-installed-gemspec', 'installed-gemspec-analysis',
                                                        pointer='Gem::Specification/name,version'))
        else:
            supported(False)

    def finish(self):
        supported(self.locks)
        # For multiple equivalent files the representative evidence for a
        # dependency may differ from the representative for either endpoint.
        if self.links:
            scopes = [base for eco, base in self.locks if eco == 'npm']
            supported(len(set(scopes)) == len(scopes))
        for s in self.seen:
            scopes = {base for eco, base in self.locks if eco == s['eco']}
            groups = {t['slot'].rsplit('/', 2)[0] for t in self.seen
                      if all(t[k] == s[k] for k in ('eco', 'name', 'version'))}
            s['fallback'] = s['eco'] in ('pypi', 'gem') and len(scopes) == len(groups) == 1


def project(doc):
    """Project by installation evidence, never by trusting a candidate package id."""
    def check(ok):
        require(ok, 'lock_correlation', 'mismatch')

    def field(obj, key):
        check(isinstance(obj, dict) and isinstance(obj.get(key), str) and obj[key])
        return obj[key]

    def records(obj, key):
        check(isinstance(obj.get(key), list) and all(isinstance(x, dict) for x in obj[key]))
        return obj[key]

    families = {'node-package-json': 'npm', 'ruby-installed-gemspec': 'gem', 'python-dist-info': 'pypi'}
    ids, rows = {}, []
    check(isinstance(doc, dict) and not doc.get('development'))
    for k in ('edges', 'origins', 'components'):
        check(isinstance(doc.get(k), list))
        budget(len(doc[k]) <= 2*LIMIT)
    for c in records(doc, 'components'):
        ident = field(c, 'id')
        check(ident != 'root' and ident not in ids and c.get('kind') == 'package' and not c.get('hashes'))
        evidence = records(c, 'evidence')
        check(len(evidence) <= 2)
        primary = [e for e in evidence if e.get('method') != METHOD]
        check(len(primary) == 1)
        ev = primary[0]
        eco = families.get(field(ev, 'collector'))
        check(eco)
        slot = ids[ident] = field(ev, 'inputPath').partition('!/')[2]
        budget(len(slot) <= 512)
        name = field(c, 'name')
        rows.append(['observed', slot, eco, python_name(name) if eco == 'pypi' else name,
                     field(c, 'version'), canonical(ev)])
        rows.extend(['correlation', slot, canonical(e)] for e in evidence if e is not ev)
    for o in records(doc, 'origins'):
        key = field(o, 'occurrence')
        check(key in ids and set(o) == {'occurrence', 'status', 'kind', 'safeUrl', 'evidence'})
        rows.append(['origin', ids[key], field(o, 'status'), field(o, 'kind'), field(o, 'safeUrl'),
                     canonical(o['evidence'])])
    for e in records(doc, 'edges'):
        src, dst = field(e, 'from'), field(e, 'to')
        check(dst in ids and 'evidence' in e)
        if src == 'root':
            check(field(e, 'kind') == 'installed' and set(e) == {'from', 'to', 'kind', 'evidence'})
            rows.append(['member', ids[dst], canonical(e['evidence'])])
        else:
            check(src in ids and set(e) == {'from', 'to', 'kind', 'condition', 'evidence'})
            rows.append(['edge', ids[src], ids[dst], field(e, 'kind'), field(e, 'condition'), canonical(e['evidence'])])
    return rows


def prepare(fs, entries, work, decode):
    inputs = Inputs()
    files = [e for e in entries if e['kind'] != 'directory']
    supported(all(e['kind'] == 'file' for e in files))
    budget(len(files) <= LIMIT and sum(e['size'] for e in files) <= METADATA_BYTES)
    for row in files:
        with fs.files[row['layer']].open('rb') as stream:
            stream.seek(row['data'])
            raw = stream.read(row['size'])
        require(hashlib.sha256(raw).hexdigest() == row['sha256'], 'snapshot_changed', 'inconclusive')
        try:
            inputs.read(row, fs.blobs[row['layer']], raw, decode)
        except UnicodeError:
            require(False, 'lock_encoding')
    inputs.finish()
    budget((work/'subject').stat().st_size <= DOCUMENT_BYTES)
    actual = project(decode((work/'subject').read_bytes()))
    budget(len(actual) <= 5*LIMIT)
    data = canonical(dict(seen=inputs.seen, pins=inputs.pins, links=inputs.links, actual=actual)).encode()
    budget(len(data) <= DOCUMENT_BYTES)
    (work/'facts').write_bytes(data)
    return len(inputs.seen), len(inputs.pins)
