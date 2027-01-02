"""Interchange projections for the bounded non-image merge fixtures."""

from collections import defaultdict
from hashlib import sha256
import json

from native import bag, require, unique


def inventory(doc):
    return {'root': (doc['project'], '', '')} | {
        c['id']: (c['name'], c['version'], c.get('purl', '')) for c in doc['components']
    }


def check_losses(doc, report, fmt):
    require(report['outputFormat'] == fmt, 'report format')
    edges = doc['edges']
    conditional = sum(bool(e.get('condition')) for e in edges)
    evidence = sum(len(c['evidence']) for c in doc['components'])
    evidence += sum(bool(r['evidence']['collector']) for r in edges + doc['origins'])
    declarations = doc.get('runtimes', []) + doc.get('tools', [])
    paths = {doc['source'], *doc['sources']}
    if fmt == 'cyclonedx-json':
        paths.difference_update(row['evidence']['inputPath'] for row in declarations)
    else:
        evidence += sum(bool(row['evidence'].get('collector')) for row in declarations)
        evidence += sum('evidence' in src for row in declarations for src in row.get('sources', []))
    expected = {
        'conditional_edges_annotated': conditional,
        'edge_kinds_omitted': sum(e['kind'] != 'contains' and not e.get('condition') for e in edges),
        'evidence_records_omitted': evidence,
        'source_paths_omitted': len(paths),
        'coverage_issues_omitted': len(doc['coverage']['issues']),
        'origin_records_as_text': len(doc['origins']) if fmt == 'spdx-json' else 0,
    }
    if fmt == 'spdx-json':
        expected['component_platforms_omitted'] = sum(bool(c.get('platform')) for c in doc['components'])
    else:
        expected['origin_statuses_omitted'] = sum(bool(o['status']) and not o['safeUrl'] for o in doc['origins'])
    require(bag(report['outputLosses']) == bag(dict(code=k, count=v) for k, v in expected.items() if v),
            'loss accounting')


def cyclonedx(doc, bom, report):
    require(bom['bomFormat'] == 'CycloneDX' and bom['specVersion'] == '1.7', 'format')
    root = bom['metadata']['component']
    require(root['bom-ref'] == 'root', 'root')
    nodes, contained, conditions, registries = {}, [], [], []
    upstream, upstream_urls, bases = [], [], []

    def visit(item, parent=None):
        key = item['bom-ref']
        require(key not in nodes, 'duplicate bom-ref')
        nodes[key] = (item['name'], item.get('version', ''), item.get('purl', ''))
        if parent is not None:
            contained.append((parent, key))
        for prop in item.get('properties', []):
            if prop['name'] == 'ravel:conditionalEdge':
                conditions.append((key, json.loads(prop['value'], object_pairs_hook=unique)))
            if prop['name'] == 'ravel:developmentRepositoryEvidence':
                upstream.append((key, json.loads(prop['value'], object_pairs_hook=unique)))
            if prop['name'] == 'ravel:developmentRepository':
                upstream_urls.append((key, prop['value']))
            if prop['name'] == 'ravel:purlBasis':
                bases.append((key, prop['value']))
            if prop['name'] == 'ravel:declaredRegistry':
                registries.append((key, prop['value']))
        for child in item.get('components', []):
            visit(child, key)

    for component in [root, *bom.get('components', [])]:
        visit(component)
    require(nodes == inventory(doc), 'CycloneDX components')
    require(bag(bases) == bag((c['id'], c['purlBasis']) for c in doc['components'] if c.get('purlBasis')),
            'PURL basis')
    require(bag(upstream) == bag((r['occurrence'], r) for r in doc['development']), 'upstream evidence')
    require(bag(upstream_urls) == bag((r['occurrence'], r['safeUrl']) for r in doc['development']), 'upstream URL')
    require(bag(registries) == bag((o['occurrence'], o['safeUrl']) for o in doc['origins']
                                   if o['kind'] == 'declared_registry'), 'registry assignment')
    expected_conditions, expected_contained = [], set()
    deps = defaultdict(set)
    for e in doc['edges']:
        src, dst = e['from'], e['to']
        if e.get('condition'):
            expected_conditions.append((src, {k: e[k] for k in ('kind', 'condition', 'to')}))
        elif e['kind'] == 'contains':
            expected_contained.add((src, dst))
        elif e['kind'] != 'observed':
            deps[src].add(dst)
    require(bag(contained) == bag(expected_contained), 'containment')
    require(sorted(bag(conditions)) == sorted(bag(expected_conditions)) and
            len(conditions) == len(bag(expected_conditions)), 'conditional properties')
    owners = {key for key, _ in expected_conditions}
    graph_state = doc['coverage']['graphState']
    if graph_state == 'complete_for_scope':
        for key in nodes.keys() - owners:
            deps.setdefault(key, set())
    expected = [(src, sorted(targets)) for src, targets in deps.items()]
    require(bag((row['ref'], sorted(row['dependsOn'])) for row in bom.get('dependencies', [])) ==
            bag(expected), 'dependency endpoints')

    expected_coverage = dict.fromkeys(
        nodes, 'complete' if graph_state == 'complete_for_scope' else 'unknown')
    expected_coverage.update(dict.fromkeys(nodes if graph_state == 'partial' else owners, 'incomplete'))
    expected_scopes = defaultdict(list)
    for ref, aggregate in expected_coverage.items():
        expected_scopes[aggregate].append(ref)
    actual_scopes = []
    for row in bom.get('compositions', []):
        require(row.keys() == {'aggregate', 'dependencies'} and row['dependencies'],
                'invalid dependency composition scope')
        actual_scopes.append((row['aggregate'], sorted(row['dependencies'])))
    require(bag(actual_scopes) == bag((state, sorted(refs)) for state, refs in expected_scopes.items()),
            'dependency composition coverage')
    check_losses(doc, report, 'cyclonedx-json')


def spdx_id(key):
    if key == 'root':
        return 'SPDXRef-Root'
    return 'SPDXRef-Package-' + sha256(key.encode()).hexdigest()


def spdx(doc, bom, report):
    require(bom['documentDescribes'] == [spdx_id('root')], 'document root')
    require(bom['spdxVersion'] == 'SPDX-2.3', 'SPDX version')
    nodes, upstream = {}, []
    decoder = json.JSONDecoder(object_pairs_hook=unique)
    sources = {}
    for item in bom['packages']:
        key = item['SPDXID']
        require(key not in nodes, 'duplicate SPDXID')
        sources[key] = item.get('sourceInfo', '').splitlines()
        rest = item.get('comment', '')
        marker = 'Development repository metadata: '
        while marker in rest:
            rest = rest.partition(marker)[2]
            record, end = decoder.raw_decode(rest)
            upstream.append((key, record))
            rest = rest[end:]
        urls = [r['referenceLocator'] for r in item.get('externalRefs', []) if r['referenceType'] == 'purl']
        require(len(urls) <= 1, 'duplicate PURL')
        nodes[key] = (item['name'], item.get('versionInfo', ''), urls[0] if urls else '')
    require(nodes == {spdx_id(k): v for k, v in inventory(doc).items()}, 'SPDX packages')
    require(bag(upstream) == bag((spdx_id(r['occurrence']), r) for r in doc['development']), 'SPDX upstream')
    for origin in doc['origins']:
        if origin['safeUrl']:
            fields = {'Source kind: ' + origin['kind'], 'location: ' + origin['safeUrl'], 'status: ' + origin['status']}
            require(any(fields.issubset(line.split('; ')) for line in sources[spdx_id(origin['occurrence'])]),
                    'SPDX origin assignment')
    expected = set()
    for e in doc['edges']:
        kind, annotation = 'DEPENDS_ON', ''
        if e.get('condition'):
            kind, annotation = 'OTHER', (e['kind'], e['condition'])
        elif e['kind'] in ('contains', 'observed'):
            kind = 'CONTAINS'
        expected.add((spdx_id(e['from']), spdx_id(e['to']), kind, annotation))
    actual = []
    for r in bom.get('relationships', []):
        annotation = ''
        if 'comment' in r:
            prefix = 'ravel:conditionalEdge='
            require(r['comment'].startswith(prefix), 'conditional annotation')
            data = json.loads(r['comment'][len(prefix):], object_pairs_hook=unique)
            require(data.keys() == {'kind', 'condition'}, 'annotation shape')
            annotation = (data['kind'], data['condition'])
        actual.append((r['spdxElementId'], r['relatedSpdxElement'], r['relationshipType'], annotation))
    require(bag(actual) == bag(expected), 'SPDX relationships')
    check_losses(doc, report, 'spdx-json')
