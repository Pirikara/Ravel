"""Independent adapter for finalized Ravel input files and a candidate merge."""

from collections import Counter, defaultdict
from hashlib import sha256
import json


class Mismatch(ValueError):
    pass


def require(ok, label):
    if not ok:
        raise Mismatch(label)


def unique(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs), 'duplicate JSON member')
    return value


def read(path):
    doc = json.loads(path.read_bytes(), object_pairs_hook=unique)
    if doc.get('schemaVersion') == '0.1':
        # Native JSON allows null for empty collections, including Bundler's
        # development records. A missing required key is still an error.
        for key in ('components', 'edges', 'origins', 'development'):
            if doc[key] is None:
                doc[key] = []
        if doc['coverage']['issues'] is None:
            doc['coverage']['issues'] = []
    return doc


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), sort_keys=True, allow_nan=False)


def bag(items):
    return Counter(map(encode, items))


def without(obj, *keys):
    return {k: v for k, v in obj.items() if k not in keys}


def expanded_nodes(doc):
    nodes = list(doc['components'])
    identity = doc.get('root', {})
    if identity.get('name'):
        app = {k: identity[k] for k in ('name', 'licenses', 'supplier', 'manufacturer') if k in identity}
        app.update(kind='application', id='root', version=identity.get('version', ''),
                   evidence=[identity['evidence']])
        nodes.append(app)
    return nodes


def direct_id(scope, key):
    # A disambiguator for identical payloads. Never used to compare graph content.
    seed = encode([*scope, key])
    for char in '<>&\u2028\u2029':
        seed = seed.replace(char, f'\\u{ord(char):04x}')
    return 'merge:' + sha256(seed.encode()).hexdigest()[:24]


def relations(doc):
    for edge in doc['edges']:
        yield edge['from'], edge['to'], encode(['edge', without(edge, 'from', 'to')])
    for tag in ('origins', 'development'):
        for row in doc[tag]:
            yield row['occurrence'], row['occurrence'], encode([tag, without(row, 'occurrence')])


def check_coverage(inputs, merged, issues):
    scopes, sources = [], set()
    for doc in inputs:
        cov = doc['coverage']
        if cov['manager'] == 'multi':
            require(cov.get('inputs'), 'missing leaf scopes')
            scopes.extend(cov['inputs'])
        else:
            leaf = {k: cov[k] for k in ('manager', 'graphState', 'originState', 'packages', 'edges', 'issues')}
            scopes.append(dict(leaf, project=doc['project'], source=doc['source']))
        sources.update(doc.get('sources', []))
    sources.update(s['source'] for s in scopes)
    keys = {(s['manager'], s['project'], s['source']) for s in scopes}
    require(len(keys) == len(scopes), 'duplicate scope')
    got = merged['coverage']
    require(got['manager'] == 'multi' and bag(got['inputs']) == bag(scopes), 'scope coverage')
    require(bag(merged['sources']) == bag(sources), 'sources')
    require(bag(got['issues']) == bag(issues), 'diagnostics')
    require(got['packages'] == len(merged['components']) and got['edges'] == len(merged['edges']), 'counts')
    for dim in ('graphState', 'originState'):
        states = {x[dim] for x in scopes + [d['coverage'] for d in inputs]}
        require(states <= {'complete_for_scope', 'partial', 'unknown'}, dim)
        expected = next(iter(states)) if len(states) == 1 else 'partial'
        require(got[dim] == expected, dim)
    for field in ('inputSnapshots', 'git', 'runtimes', 'tools'):
        require(bag(merged.get(field, [])) == bag(row for d in inputs for row in d.get(field, [])), field)


def project(inputs, merged):
    """Propose a witness. Lean checks uniqueness, closure and both bags."""
    require(len(inputs) >= 2 and all(d['schemaVersion'] == '0.1' for d in [*inputs, merged]), 'schema')
    require('root' not in merged and merged['source'] == 'merged', 'unexpected merged root')
    nodes = [[c['id'], encode(without(c, 'id'))] for c in merged['components']]
    by_body = defaultdict(list)
    for key, body in nodes:
        by_body[body].append(key)
    bindings, links, issues = [], [], []
    for index, doc in enumerate(inputs):
        cov = doc['coverage']
        scope = (cov['manager'], doc['project'], doc['source'])
        local = {c['id'] for c in doc['components']}
        require('root' not in local and '' not in local and len(local) == len(doc['components']), 'input IDs')
        has_root = bool(doc.get('root', {}).get('name'))

        def scoped(key):
            if key == 'root' and not has_root:
                return 'root'
            require(key == 'root' or key in local, 'dangling input reference')
            return encode([index, key])

        targets = {}
        for c in expanded_nodes(doc):
            key, body = c['id'], encode(without(c, 'id'))
            matches = by_body[body]
            # Order and grouping can change opaque IDs. Use the payload for
            # unique matches and require an explicit witness for ties.
            target = matches[0] if len(matches) == 1 else direct_id(scope, key)
            if len(matches) > 1:
                require(target in matches, 'ambiguous occurrence witness')
            targets[key] = target
            bindings.append(dict(localId=scoped(key), target=target, payload=body))
        for row in doc['origins'] + doc['development']:
            require(row['occurrence'] in local, 'dangling input record')
        for src, dst, payload in relations(doc):
            links.append(dict(src=scoped(src), dst=scoped(dst), payload=payload))
        if has_root:
            direct = {'kind': 'direct', 'evidence': doc['root']['evidence']}
            links.append(dict(src='root', dst=scoped('root'), payload=encode(['edge', direct])))
        for original in cov['issues']:
            issue = dict(original)
            for field in ('scope', 'name'):
                if issue.get(field) in local:
                    issue[field] = targets[issue[field]]
            if not issue.get('scope'):
                issue['scope'] = doc['source']
            issues.append(issue)
    check_coverage(inputs, merged, issues)
    return dict(bindings=bindings, links=links, nodes=nodes, relations=list(relations(merged)))
