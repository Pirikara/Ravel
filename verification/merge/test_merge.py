"""Exercise the same CLI inputs across native, CycloneDX and SPDX outputs."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from interchange import cyclonedx, spdx
from native import Mismatch, project, read, require


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# Keep the corpus explicit. Future fixture additions require checking the
# projections and the applicable loss categories before inclusion.
PAIRS = '''
apk-basic bun-basic bundler-basic cabal-freeze-basic cargo-basic cocoapods-basic
composer-basic conda-lock-basic dpkg-basic gemspec-basic github-actions-basic/.github/workflows/ci.yml
go-vendor-basic gradle-basic java-jar-basic/sample.jar maven-basic maven-pom-basic mix-basic npm-v1 npm-v2
nuget-packages-config-basic pdm-basic pipenv-basic pnpm-basic poetry-basic pub-basic pylock-basic rebar-basic
renv-basic requirements-basic rpm-bdb-basic rpm-ndb-basic rpm-sqlite-basic sbt-basic stack-basic
swift-v1 swift-v2 swift-v3 uv-basic yarn-berry-basic yarn-classic-basic
'''.split()
EXPORTS = [('cyclonedx-json', cyclonedx), ('spdx-json', spdx)]


def run(*args, cwd=ROOT, data=None):
    p = subprocess.run(args, cwd=cwd, input=data, capture_output=True, text=True, timeout=90)
    require(p.returncode == 0, f'{args}: {p.stderr} {p.stdout[:500]}')
    return p.stdout


def identity_change(doc):
    result = deepcopy(doc)
    keys = {c['id']: f'new-{n}' for n, c in enumerate(result['components'])}
    keys['root'] = 'root'
    for c in result['components']:
        c['id'] = keys[c['id']]
    for e in result['edges']:
        for k in ('from', 'to'):
            e[k] = keys[e[k]]
    for row in result['origins'] + result['development']:
        row['occurrence'] = keys[row['occurrence']]
    for issue in result['coverage']['issues']:
        for key in ('name', 'scope'):
            if issue.get(key) in keys:
                issue[key] = keys[issue[key]]
    for field in ('components', 'edges', 'origins', 'development'):
        result[field].reverse()
    return result


def additional_input(bun):
    # The owner, kind and evidence have to survive independently of coordinates.
    doc = deepcopy(bun)
    doc.pop('root')
    parent, child = [c['id'] for c in doc['components']]
    evidence = doc['components'][0]['evidence'][0]
    doc['development'].append(dict(occurrence=parent, safeUrl='https://code.example.test/beta',
                                   evidence=evidence, status='declared'))
    for src, dst, kind in [('root', parent, 'observed'), (parent, child, 'contains')]:
        doc['edges'].append({'from': src, 'to': dst, 'kind': kind, 'evidence': evidence})
    doc['coverage']['edges'] = len(doc['edges'])
    return doc


def native_mutations(doc):
    def conditional(d):
        return next(e for e in d['edges'] if e.get('condition'))

    def redirect(d):
        # Cross two scopes with the same name and version.
        same = [c['id'] for c in d['components'] if c['name'] == 'beta' and c['version'] == '2.0.0']
        require(len(same) == 2, 'missing coordinate collision')
        edge = next(e for e in d['edges'] if e['to'] in same)
        edge['to'] = next(key for key in same if key != edge['to'])

    def move(d, group):
        row = d[group][0]
        row['occurrence'] = next(c['id'] for c in d['components'] if c['id'] != row['occurrence'])

    def change_purl(d):
        next(c for c in d['components'] if 'purl' in c)['purl'] = 'pkg:npm/other@1.0.0'

    def erase_edge(d):
        d['edges'].pop()
        d['coverage']['edges'] -= 1

    def duplicate(d):
        d['components'].append(d['components'][0])
        d['coverage']['packages'] += 1

    def drop_node(d):
        d['components'].pop()
        d['coverage']['packages'] -= 1

    def duplicate_edge(d):
        d['edges'].append(d['edges'][0])
        d['coverage']['edges'] += 1

    changes = {
        'rewired same coordinate': redirect,
        'conditional promoted': lambda d: conditional(d).pop('condition'),
        'edge kind': lambda d: conditional(d).update(kind='contains'),
        'dangling endpoint': lambda d: conditional(d).update(to='absent'),
        'edge evidence': lambda d: conditional(d)['evidence'].update(line=42),
        'duplicate occurrence': duplicate,
        'missing edge': erase_edge,
        'missing occurrence': drop_node,
        'duplicated edge': duplicate_edge,
        'extra origin': lambda d: d['origins'].append(d['origins'][0]),
        'wrong origin': lambda d: move(d, 'origins'),
        'wrong upstream': lambda d: move(d, 'development'),
        'altered PURL': change_purl,
        'missing PURL': lambda d: next(c for c in d['components'] if 'purl' in c).pop('purl'),
        'component evidence': lambda d: d['components'][0]['evidence'][0].update(inputPath='elsewhere'),
        'input digest': lambda d: d['inputSnapshots'][0].update(digest='sha256:' + '0' * 64),
        'coverage promotion': lambda d: d['coverage'].update(graphState='complete_for_scope'),
        'missing leaf': lambda d: d['coverage']['inputs'].pop(),
        'lost diagnostic': lambda d: d['coverage']['issues'].pop(),
    }
    for name, mutate in changes.items():
        altered = deepcopy(doc)
        mutate(altered)
        require(altered != doc, name)
        yield name, altered


def check_graphs(valid, inputs, candidate):
    batch = []
    for label, docs, result in valid:
        try:
            batch.append((label, True, project(docs, result)))
        except Mismatch as error:
            raise Mismatch(f'{label} {error}') from error
    _, twin_inputs, twins = next(row for row in valid if row[0] == 'repeated payloads')
    swapped = deepcopy(twins)
    left, right = swapped['development']
    left['occurrence'], right['occurrence'] = right['occurrence'], left['occurrence']
    batch.append(('swapped upstream', False, project(twin_inputs, swapped)))
    rejected = 0
    for label, altered in native_mutations(candidate):
        try:
            projection = project(inputs, altered)
        except Mismatch:
            rejected += 1
            continue
        batch.append((label, False, projection))
    for label, change in [
        ('noninjective', lambda p: p['bindings'][0].update(target=p['bindings'][1]['target'])),
        ('duplicate local ID', lambda p: p['bindings'][0].update(localId=p['bindings'][1]['localId'])),
        ('unresolved local ID', lambda p: p['links'][0].update(src='absent')),
        ('reserved ID', lambda p: p['bindings'][0].update(target='root')),
    ]:
        projection = project(inputs, candidate)
        change(projection)
        batch.append((label, False, projection))
    data = json.dumps([row for _, _, row in batch])
    output = run('lean', '-DwarningAsError=true', '--run', 'Check.lean', cwd=HERE, data=data)
    decisions = json.loads(output)
    require(len(decisions) == len(batch), 'missing Lean decision')
    for (label, expected, _), actual in zip(batch, decisions):
        require(actual is expected, f'{label} expected {expected}, got {actual}')
    print(f'- Ravel JSON で正常な結合 {len(valid)} 件を受理し、グラフと対応付けの誤り '
          f'{len(batch) - len(valid)} 件、付随情報の誤り {rejected} 件を検出しました。')


def check_exports(doc, merge, paths):
    for fmt, check in EXPORTS:
        out, loss = merge(fmt, *paths)
        bom, report = read(out), read(loss)
        check(doc, bom, report)
        if fmt == 'cyclonedx-json':
            items = bom['components']
            conditional = next(p for c in items for p in c.get('properties', [])
                               if p['name'] == 'ravel:conditionalEdge')
            upstream = next(p for c in items for p in c.get('properties', [])
                            if p['name'] == 'ravel:developmentRepositoryEvidence')
            incomplete = next(row for row in bom['compositions'] if row['aggregate'] == 'incomplete')
            refs = incomplete['dependencies']
            require(len(refs) > 1, 'missing aggregate incomplete composition')
            split = [row for row in bom['compositions'] if row is not incomplete]
            split.extend(dict(incomplete, dependencies=part) for part in (refs[:1], refs[1:]))
            corruptions = [
                (upstream, 'value', '{}'),
                (conditional, 'value', '{"kind":"direct","condition":"always","to":"root"}'),
                (bom['dependencies'][0], 'dependsOn', ['absent']),
                (next(c for c in items if 'purl' in c), 'purl', 'pkg:npm/other@1'),
                (incomplete, 'aggregate', 'complete'),
                (incomplete, 'dependencies', refs[1:]),
                (incomplete, 'dependencies', [*refs, refs[0]]),
                (bom, 'compositions', split),
            ]
        else:
            rels = bom['relationships']
            refs = [r for c in bom['packages'] for r in c.get('externalRefs', [])]
            upstream = next(c for c in bom['packages'] if 'Development repository metadata: ' in c.get('comment', ''))
            corruptions = [
                (upstream, 'comment', ''),
                (next(r for r in rels if r['relationshipType'] == 'OTHER'), 'relationshipType', 'DEPENDS_ON'),
                (rels[0], 'relatedSpdxElement', 'SPDXRef-absent'),
                (next(r for r in refs if r['referenceType'] == 'purl'), 'referenceLocator', 'pkg:npm/other@1'),
                (next(r for r in rels if r['relationshipType'] == 'CONTAINS'), 'relationshipType', 'DEPENDS_ON'),
            ]
        corruptions.append((report['outputLosses'][0], 'count', 999))
        for row, field, wrong in corruptions:
            old, row[field] = row[field], wrong
            try:
                check(doc, bom, report)
            except Mismatch:
                row[field] = old
            else:
                raise AssertionError(f'{fmt} accepted altered {field}')
        print(f'- {fmt} の出力を照合し、意図的に変更した {len(corruptions)} 件をすべて検出しました。')


def exercise(cli, work):
    sequence = 0

    def merge(fmt, *paths):
        nonlocal sequence
        sequence += 1
        out = work / f'out-{sequence}.json'
        loss = out.with_suffix('.report')
        run(cli, 'merge', '--format', fmt, '--output', out, '--report', loss, *paths)
        return out, loss

    def native(*paths):
        return merge('ravel-json', *paths)[0]

    paths = []
    for name in ('npm-v3', 'bun-basic', 'cargo-basic'):
        path = work / (name + '.json')
        run(cli, 'scan', 'testdata/fixtures/' + name, '--format', 'ravel-json', '--output', path)
        paths.append(path)
    a, b, c = paths
    ab = native(a, b)
    nested = native(ab, c)
    flat = native(*paths)
    docs = list(map(read, paths))
    valid = [
        ('flat', docs, read(flat)),
        ('reordered', docs[::-1], read(flat)),
        ('relabeled', docs, identity_change(read(flat))),
        ('nested', [read(ab), read(c)], read(nested)),
        ('regrouped', docs, read(nested)),
    ]
    # The CLI sorts paths. Reverse the contents under the same names as well.
    first, last = a.read_bytes(), c.read_bytes()
    a.write_bytes(last)
    c.write_bytes(first)
    valid.append(('permuted files', docs, read(native(*paths))))
    a.write_bytes(first)
    c.write_bytes(last)
    b.write_text(json.dumps(additional_input(read(b))))
    docs = list(map(read, paths))
    candidate = read(native(*paths))
    valid.append(('mixed relations', docs, candidate))
    # Identical records in distinct scopes need different owners, even when
    # the only distinguishing input metadata is the project name.
    twin = deepcopy(docs[1])
    twin['project'] += '-other'
    twin['development'][0]['safeUrl'] += '-other'
    copy_path = work / 'twin.json'
    copy_path.write_text(json.dumps(twin))
    twins = read(native(b, copy_path))
    valid.append(('repeated payloads', [docs[1], twin], twins))
    empty = []
    for k in ('empty-a', 'empty-b'):
        path = work / k
        path.write_text(json.dumps(dict(schemaVersion='0.1', source=k, project=k, components=[],
                                        edges=[], origins=[], development=[],
                                        coverage=dict(manager='npm', graphState='unknown',
                                                      originState='unknown', packages=0, edges=0, issues=[]))))
        empty.append(path)
    empty_native = read(native(*empty))
    valid.append(('empty unknown inputs', list(map(read, empty)), empty_native))
    out, report = merge('cyclonedx-json', *empty)
    cyclonedx(empty_native, read(out), read(report))
    for name in PAIRS:
        other = work / 'other.json'
        run(cli, 'scan', 'testdata/fixtures/' + name, '--format', 'ravel-json', '--output', other)
        combined = read(native(a, other))
        valid.append((name, [read(a), read(other)], combined))
        for fmt, check in EXPORTS:
            out, report = merge(fmt, a, other)
            try:
                check(combined, read(out), read(report))
            except Mismatch as error:
                raise Mismatch(f'{name} {fmt} {error}') from error
    check_graphs(valid, docs, candidate)
    print(f'- npm v3 と別入力を組み合わせた {len(PAIRS)} 件で、両形式への変換結果と損失件数を確認しました。')
    check_exports(candidate, merge, paths)
    for fmt, check in EXPORTS:
        # A complete graph must also describe its leaves.
        out, report = merge(fmt, a, b)
        check(read(native(a, b)), read(out), read(report))
        out, report = merge(fmt, ab, c)
        check(read(nested), read(out), read(report))


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        exercise(Path(sys.argv[1]).resolve(strict=True), Path(tmp))
