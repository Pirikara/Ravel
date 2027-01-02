"""Independent examples and graph-only mutations for the packaged checker."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import baseline
import experiment

PROFILE = 'dpkg-dependency-graph-v1'


def spec_revision():
    root = Path(__file__).resolve().parents[1]/'lean'
    digest = hashlib.sha256()
    for name in ('Spec.lean', 'Candidate.lean', 'JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean',
                 '../../spec/dpkg-status-inventory-v1.md', '../../spec/profiles.json',
                 'OccurrenceGraph.lean', 'OccurrenceGraphProof.lean',
                 'DependencySpec.lean', 'Dependency.lean', 'DependencyProof.lean',
                 '../../spec/dpkg-dependency-graph-v1.md'):
        digest.update(hashlib.sha256((root/name).read_bytes()).digest())
    return digest.hexdigest()


def report(verifier, source, subject, expected='verified'):
    result = experiment.command([verifier, '--profile', PROFILE, '--input', source,
                                 '--sbom', subject], timeout=45)
    doc = json.loads(result.stdout, object_pairs_hook=baseline.unique_object)
    ok = expected == 'verified'
    claims = {entry['dimension'] for entry in doc['claims'] if entry['status'] == 'verified'}
    baseline.require(doc['profile'] == PROFILE and doc['stage'] == 'draft'
                     and doc['specRevision'] == spec_revision() and doc['schemaVersion'] == '2'
                     and doc['input']['sha256'] == baseline.digest(source.read_bytes())
                     and doc['subject']['sha256'] == baseline.digest(subject.read_bytes())
                     and doc['status'] == expected and result.returncode == (0 if ok else 3)
                     and claims == (experiment.CLAIMS | {'dependency-edges'} if ok else set()),
                     (expected, doc))
    if expected == 'mismatch':
        baseline.require(doc['diagnostics'][0]['code'] == 'dependency_edges', doc)
    return doc


def package(name, extra='', version='1', arch='amd64', state='installed'):
    return (f'Package: {name}\nVersion: {version}\nArchitecture: {arch}\n'
            f'Status: install ok {state}\n{extra}').rstrip()+'\n'


def dependency(target, condition='', kind='depends_on', line=5):
    return 'app', target, kind, 'alternative='+condition if condition else '', line


def examples():
    yield 'providers', [
        package('app', 'Depends: api (>= 2),\n backend | other, missing, api (>= 2)\n'
                'Pre-Depends: api (>= 2)'),
        package('api', version='1'), package('bare', 'Provides: api', version='9'),
        package('backend', 'Provides: api (= 2)'), package('other'),
        package('missing', state='config-files')
    ], [dependency('backend'), dependency('backend', 'backend | other'),
        dependency('other', 'backend | other'), dependency('backend', kind='pre_depends_on', line=7)]
    yield 'multiarch', [
        package('app', 'Depends: remote:any, foreign, specific:arm64, ignored:any, local, portable'),
        package('remote', 'Multi-Arch: allowed', arch='arm64'),
        package('foreign', 'Multi-Arch: foreign', arch='arm64'),
        package('specific', arch='arm64'), package('ignored', 'Multi-Arch: foreign'),
        package('local', 'Multi-Arch: same', arch='arm64'), package('portable', arch='all')
    ], [dependency('remote'), dependency('foreign'), dependency('specific'), dependency('portable', 'portable')]
    yield 'discarded architecture ambiguity', [
        package('app', 'Depends: old (>= 2) | current, feature (= 2) | current'),
        package('old', 'Provides: feature', arch='all'), package('current')
    ], [dependency('current')]
    yield 'same ID twice', [
        package('app', 'Depends: backend | alias'),
        package('backend', 'Provides: alias')
    ], [dependency('backend')]
    yield 'multiple providers', [
        package('app', 'Depends: api'),
        package('api'), package('backend', 'Provides: api')
    ], [dependency('api', 'api'), dependency('backend', 'api')]
    yield 'unresolved', [package('app', 'Depends: missing')], []
    yield 'empty', [package('old', state='config-files')], []


def versions():
    # Strictly ordered pairs, plus equivalences. Exercise all operators in
    # both directions. On Debian runners cross-check every answer with dpkg.
    pairs = [('1~~', '1~'), ('1~rc1', '1'), ('1', '1a'), ('1a', '1+'),
             ('1.009', '1.10'), ('1-2', '1-10'), ('2:0', '10:0'),
             ('1:2:3', '1:2:4'), ('2.0-1~b', '2.0-1'), ('1A', '1a')]
    equal = [('1', '1-0'), ('0:1', '1'), ('1.01', '1.1'), ('1a0', '1a')]
    dpkg = shutil.which('dpkg')
    packages, groups, expected = [], [], []
    for a, b, order in ([(a, b, -1) for a, b in pairs] + [(b, a, 1) for a, b in pairs]
                        + [(a, b, 0) for a, b in equal]):
        for op, ok in [('<<', order < 0), ('<=', order <= 0), ('=', order == 0),
                       ('>=', order >= 0), ('>>', order > 0)]:
            if dpkg:
                rc = subprocess.run([dpkg, '--compare-versions', a, op, b], timeout=5).returncode
                baseline.require(rc == (0 if ok else 1), (a, op, b, rc))
            name = 'lib'+str(len(packages))
            packages.append(package(name, version=a))
            groups.append(f'{name} ({op} {b})')
            if ok:
                expected.append(dependency(name))
    print(f'- Version constraints: {len(groups)}. ' +
          ('Cross-checked with the dpkg command.' if dpkg else 'The dpkg command cross-check was skipped.'))
    return 'versions', [package('app', 'Depends: '+', '.join(groups)), *packages], expected


def mutations(doc):
    edges = doc['edges']
    pos = next(i for i, e in enumerate(edges) if e.get('condition'))
    edge = edges[pos]
    ids = {c['name']: c['id'] for c in doc['components']}
    yield 'missing', edges[:pos]+edges[pos+1:]
    yield 'duplicate', edges+[edge]
    # Preserve the count while replacing one distinct alternative with another.
    other = next(e for e in edges if e.get('condition') == edge['condition'] and e['to'] != edge['to'])
    yield 'masked omission', edges[:pos]+[other]+edges[pos+1:]
    yield 'extra', edges+[dict(edge, to=ids['bare'])]
    for key, value in [('from', ids['api']), ('to', ids['bare']), ('kind', 'pre_depends_on'),
                       ('condition', ''), ('condition', 'alternative=other'),
                       ('evidence', dict(edge['evidence'], line=6)),
                       ('evidence', dict(edge['evidence'], inputPath='other'))]:
        yield key, edges[:pos]+[dict(edge, **{key: value})]+edges[pos+1:]


def exercise(cli, verifier, root):
    source, subject = root/'status', root/'sbom.json'
    rejected = 0
    for label, records, expected in [*examples(), versions()]:
        raw = '\n'.join(records).encode()
        doc = json.loads(experiment.scan(cli, source, subject, raw))
        names = {c['id']: c['name'] for c in doc['components']}
        actual = [(names[e['from']], names[e['to']], e['kind'], e.get('condition', ''),
                   e['evidence']['line']) for e in doc['edges'] if e['kind'] != 'installed']
        baseline.require(sorted(actual) == sorted(expected), (label, actual, expected))
        report(verifier, source, subject)
        if label != 'providers':
            continue
        for change, edges in mutations(doc):
            subject.write_text(json.dumps(dict(doc, edges=edges)))
            outcome = report(verifier, source, subject, 'mismatch')
            if change not in ('extra', 'duplicate'):
                baseline.require(outcome['diagnostics'][0]['line'] == 5, (change, outcome))
            rejected += 1
        reordered = copy.deepcopy(doc)
        reordered['components'].reverse()
        reordered['edges'].reverse()
        refs = {'root': 'root'}
        for i, component in enumerate(reordered['components']):
            refs[component['id']] = component['id'] = f'package-{i}'
        for edge in reordered['edges']:
            for key in ('from', 'to'):
                edge[key] = refs[edge[key]]
        subject.write_text(json.dumps(reordered))
        report(verifier, source, subject)
        experiment.scan(cli, source, subject, raw.replace(b'\n', b'\r\n'))
        report(verifier, source, subject)
    # Deliberately swap two valid IDs with the same package name and version.
    raw = '\n'.join([package('app', 'Depends: lib:arm64'),
                     package('lib', 'Multi-Arch: same'),
                     package('lib', 'Multi-Arch: same', arch='arm64')]).encode()
    doc = json.loads(experiment.scan(cli, source, subject, raw))
    report(verifier, source, subject)
    ids = {c['platform']: c['id'] for c in doc['components'] if c['name'] == 'lib'}
    edge, = [e for e in doc['edges'] if e['kind'] == 'depends_on']
    baseline.require(edge['to'] == ids['arm64'], edge)
    edge['to'] = ids['amd64']
    subject.write_text(json.dumps(doc))
    report(verifier, source, subject, 'mismatch')
    rejected += 1
    del edge['evidence']
    subject.write_text(json.dumps(doc))
    report(verifier, source, subject, 'invalid_input')
    for extra in ['Depends: lib:native', 'Depends: lib |', 'Provides: api (>= 2)',
                  'Multi-Arch: unknown']:
        experiment.scan(cli, source, subject, package('app', extra).encode())
        report(verifier, source, subject, 'unsupported')
    print(f'- dpkg dependency graph checks passed. All {rejected} changes that preserved the inventory were detected.')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(directory))
