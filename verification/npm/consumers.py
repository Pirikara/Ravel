# /// script
# requires-python = ">=3.11"
# dependencies = ["cyclonedx-python-lib==11.5.0", "spdx-tools==0.8.3"]
# ///
"""Replay the pinned npm graphs through two independent SBOM readers."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

from cyclonedx.model.bom import Bom
from spdx_tools.spdx.parser.parse_anything import parse_file

from test_graph import CASES, expected, lock, pointer, unique

MARKER = 'ravel:conditionalEdge'


def check(ok, label):
    if not ok:
        raise ValueError(label)


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def native(case, doc):
    """Establish the mapping from fixture paths to opaque IDs before following exports."""
    placements = {pointer(path): (pkg.get('name', path.split('node_modules/')[-1]), pkg.get('version', ''))
                  for path, pkg in case['packages'].items() if not pkg.get('link')}
    ids = {pointer(''): 'root'}
    for component in doc['components']:
        key = component['evidence'][0]['pointer']
        check(key not in ids and placements[key] == (component['name'], component['version']), 'native placement')
        ids[key] = component['id']
    check(ids.keys() == placements.keys() and len(set(ids.values())) == len(ids), 'native occurrences')
    nodes = [(ids[key], name, version) for key, (name, version) in placements.items()]
    edges = []
    for edge in case['edges']:
        owner, label, target, condition, _ = expected(*edge)
        edges.append((ids[owner], ids[target], label, condition))
    actual = [(e['from'], e['to'], e['kind'], e.get('condition', '')) for e in doc['edges']]
    check(Counter(actual) == Counter(edges), 'native edges')
    return ids, nodes, edges


def cyclonedx(path):
    bom = Bom.from_json(read(path))
    nodes, edges = [], []
    for component in [bom.metadata.component, *bom.components]:
        ref = str(component.bom_ref)
        nodes.append((ref, component.name, component.version or ''))
        for prop in component.properties:
            if prop.name == MARKER:
                annotation = json.loads(prop.value, object_pairs_hook=unique)
                edges.append((ref, annotation['to'], annotation['kind'], annotation['condition']))
    for dep in bom.dependencies:
        edges.extend((str(dep.ref), str(child.ref), '', '') for child in dep.dependencies)
    return nodes, edges


def spdx(path):
    doc = parse_file(str(path))
    nodes = [(p.spdx_id, p.name, p.version or '') for p in doc.packages]
    edges = []
    for rel in doc.relationships:
        source, target = rel.spdx_element_id, rel.related_spdx_element_id
        kind = rel.relationship_type.name
        if kind == 'DESCRIBES':
            check(source == doc.creation_info.spdx_id and target == 'SPDXRef-Root', 'described root')
        elif kind == 'DEPENDS_ON':
            edges.append((source, target, '', ''))
        else:
            check(kind == 'OTHER' and rel.comment.startswith(MARKER+'='), 'unexpected relationship')
            annotation = json.loads(rel.comment.split('=', 1)[1], object_pairs_hook=unique)
            edges.append((source, target, annotation['kind'], annotation['condition']))
    return nodes, edges


def identifier(fmt, ref):
    if fmt == 'cyclonedx-json':
        return ref
    if ref == 'root':
        return 'SPDXRef-Root'
    return 'SPDXRef-Package-' + sha256(ref.encode()).hexdigest()


def verify(fmt, graph, report, imported):
    _, nodes, edges = graph
    actual, relations = imported
    expected_nodes = [(identifier(fmt, ref), name, version) for ref, name, version in nodes]
    check(Counter(actual) == Counter(expected_nodes), 'imported occurrences')
    mapping = [(identifier(fmt, source), identifier(fmt, target), kind if condition else '', condition)
               for source, target, kind, condition in edges]
    check(Counter(relations) == Counter(mapping), 'imported relationships')
    losses = [x['count'] for x in report.get('outputLosses', []) if x['code'] == 'conditional_edges_annotated']
    count = sum(bool(condition) for _, _, _, condition in edges)
    check(report['outputFormat'] == fmt and losses == ([count] if count else []), 'conditional loss count')


def scan(cli, work, fmt):
    path = work/(fmt+'.json')
    report = work/(fmt+'-report.json')
    subprocess.run([cli, 'scan', 'package-lock.json', '--format', fmt,
                    '--output', path.name, '--report', report.name],
                   cwd=work, check=True, timeout=30, capture_output=True)
    return path, read(report)


def controls(case, fmt, graph, path, report, reader):
    """Make the reader import valid-looking, semantically wrong relationships."""
    doc = read(path)
    def ref(location):
        return identifier(fmt, graph[0][pointer(location)])

    if case['id'] == 'scoped-shadowing':
        owner = ref('node_modules/left')
        wrong = ref('node_modules/@demo/app/node_modules/shared')
        if fmt == 'cyclonedx-json':
            dep, = [d for d in doc['dependencies'] if d['ref'] == owner]
            dep['dependsOn'] = [wrong]
        else:
            rel, = [r for r in doc['relationships'] if r['spdxElementId'] == owner]
            rel['relatedSpdxElement'] = wrong
    elif case['id'] == 'range-boundaries':
        if fmt == 'cyclonedx-json':
            root = doc['metadata']['component']
            prop, = root.pop('properties')
            dep, = doc['dependencies']
            dep['dependsOn'].append(json.loads(prop['value'])['to'])
        else:
            rel, = [r for r in doc['relationships'] if r['relationshipType'] == 'OTHER']
            rel['relationshipType'] = 'DEPENDS_ON'
            del rel['comment']
    else:
        return 0
    changed = path.with_name('changed.json')
    changed.write_text(json.dumps(doc))
    imported = reader(changed)
    try:
        verify(fmt, graph, report, imported)
    except ValueError as exc:
        check(str(exc) == 'imported relationships', 'unrelated rejection')
    else:
        raise ValueError('missed wrong relationship')
    if case['id'] == 'range-boundaries':
        try:
            verify(fmt, graph, dict(report, outputLosses=[]), reader(path))
        except ValueError as exc:
            check(str(exc) == 'conditional loss count', 'unrelated rejection')
        else:
            raise ValueError('missed unreported loss')
        return 2
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    cli = parser.parse_args().ravel.resolve(strict=True)
    total = rejected = 0
    for case in CASES:
        for version in (2, 3):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work/'package-lock.json').write_bytes(lock(case, version))
                native_file, _ = scan(cli, work, 'ravel-json')
                graph = native(case, read(native_file))
                for fmt, reader in [('cyclonedx-json', cyclonedx), ('spdx-json', spdx)]:
                    path, report = scan(cli, work, fmt)
                    verify(fmt, graph, report, reader(path))
                    rejected += controls(case, fmt, graph, path, report, reader)
                    total += 1
    check(rejected == 12, 'missing negative controls')
    print(f'{total} imports on {len(CASES)} npm cases, {rejected} negative controls detected')


if __name__ == '__main__':
    main()
