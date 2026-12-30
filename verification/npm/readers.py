"""Recover occurrence graphs from npm exports, using pinned readers only on request."""
from hashlib import sha256
import json

if __package__:
    from .inventory import unique
else:
    from inventory import unique

MARKER = 'ravel:conditionalEdge'


def check(ok, label):
    if not ok:
        raise ValueError(label)


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def annotation(value):
    data = json.loads(value, object_pairs_hook=unique)
    check(data['kind'] and data['condition'], 'empty conditional annotation')
    return data


def cyclonedx(path):
    from cyclonedx.model.bom import Bom
    bom = Bom.from_json(read(path))
    check(str(bom.metadata.component.bom_ref) == 'root', 'CycloneDX root')
    nodes, edges = [], []
    for component in [bom.metadata.component, *bom.components]:
        ref = str(component.bom_ref)
        nodes.append((ref, component.name, component.version or ''))
        for prop in component.properties:
            if prop.name == MARKER:
                value = annotation(prop.value)
                edges.append((ref, value['to'], value['kind'], value['condition']))
    for dep in bom.dependencies:
        edges.extend((str(dep.ref), str(child.ref), '', '') for child in dep.dependencies)
    return nodes, edges


def spdx(path):
    from spdx_tools.spdx.parser.parse_anything import parse_file
    doc = parse_file(str(path))
    nodes = [(p.spdx_id, p.name, p.version or '') for p in doc.packages]
    edges = []
    described = []
    for rel in doc.relationships:
        source, target = rel.spdx_element_id, rel.related_spdx_element_id
        kind = rel.relationship_type.name
        if kind == 'DESCRIBES':
            described.append((source, target))
        elif kind == 'DEPENDS_ON':
            edges.append((source, target, '', ''))
        else:
            check(kind == 'OTHER' and rel.comment.startswith(MARKER+'='), 'unexpected relationship')
            value = annotation(rel.comment.split('=', 1)[1])
            edges.append((source, target, value['kind'], value['condition']))
    check(described == [(doc.creation_info.spdx_id, 'SPDXRef-Root')], 'described root')
    return nodes, edges


def identifier(fmt, ref):
    if fmt == 'cyclonedx-json':
        return ref
    if ref == 'root':
        return 'SPDXRef-Root'
    return 'SPDXRef-Package-' + sha256(ref.encode()).hexdigest()


def project(fmt, nodes, edges):
    """One ordinary link per pair. Preserve the role of each distinct annotation."""
    refs = {ref: identifier(fmt, ref) for ref, _, _ in nodes}
    expected = [(refs[ref], name, version) for ref, name, version in nodes]
    relations = {(refs[source], refs[target], kind if condition else '', condition)
                 for source, target, kind, condition in edges}
    return expected, relations


def emitted(fmt, doc):
    """Inspect the flat npm JSON before any reader can normalize duplicate facts."""
    nodes, edges = [], []
    if fmt == 'cyclonedx-json':
        check(doc['bomFormat'] == 'CycloneDX' and doc['specVersion'] == '1.7', 'CycloneDX version')
        root = doc['metadata']['component']
        check(root['bom-ref'] == 'root', 'CycloneDX root')
        for component in [root, *doc['components']]:
            ref = component['bom-ref']
            check(not component.get('components'), 'unexpected nested npm components')
            nodes.append((ref, component['name'], component.get('version', '')))
            for prop in component.get('properties', []):
                if prop['name'] == MARKER:
                    value = annotation(prop['value'])
                    edges.append((ref, value['to'], value['kind'], value['condition']))
        for dep in doc.get('dependencies', []):
            edges.extend((dep['ref'], target, '', '') for target in dep['dependsOn'])
    else:
        check(doc['spdxVersion'] == 'SPDX-2.3' and doc['documentDescribes'] == ['SPDXRef-Root'], 'SPDX root or version')
        nodes = [(p['SPDXID'], p['name'], p.get('versionInfo', '')) for p in doc['packages']]
        for rel in doc.get('relationships', []):
            pair = rel['spdxElementId'], rel['relatedSpdxElement']
            if rel['relationshipType'] == 'DEPENDS_ON':
                edges.append((*pair, '', ''))
            else:
                check(rel['relationshipType'] == 'OTHER' and rel['comment'].startswith(MARKER+'='),
                      'unexpected relationship')
                value = annotation(rel['comment'].split('=', 1)[1])
                edges.append((*pair, value['kind'], value['condition']))
    return nodes, edges
