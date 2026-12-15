"""Score installed tool distributions and resolved Kubernetes declarations."""
import re
from collections import Counter, defaultdict


def scored_sets(metric, want, actual):
    missing = sorted((Counter(want) - Counter(actual)).elements())
    extra = sorted((Counter(actual) - Counter(want)).elements())
    return {'id': '@' + metric, 'status': 'mismatch' if missing or extra else 'passed',
            'metrics': {metric: {'expected': len(want), 'matched': len(want) - len(missing),
                                 'missing': missing, 'extra': extra}}}


def projection(component, cyclonedx):
    name = component.get('name', '')
    version = component.get('version')
    if not version:
        return None
    if cyclonedx:
        context = next((p['value'] for p in component.get('properties', []) if p['name'] == 'ravel:context'), '')
        paths = {v.removeprefix('manifest=').lstrip('/') for v in context.split(';') if v.startswith('manifest=')}
        files = {r['location'] for r in component.get('evidence', {}).get('occurrences', [])}
    else:
        context = component.get('context', '')
        paths = {ev['inputPath'].split('!/', 1)[1] for ev in component.get('evidence', [])
                 if re.fullmatch(r'oci:sha256:[0-9a-f]{64}!/.+', ev.get('inputPath', ''))
                 and re.fullmatch(r'sha256:[0-9a-f]{64}', ev.get('inputDigest', ''))}
        files = {'/' + path for path in paths}
    if name == 'javac' and any(path.endswith('/bin/javac') for path in files):
        return 'java-compiler', name, version
    if name == 'dotnet-sdk' and 'toolchain=dotnet-sdk' in context.split(';'):
        if (any(v.startswith('location=/') and v.endswith('/sdk/'+version) for v in context.split(';'))
                and (cyclonedx or any(p.endswith('/sdk/'+version+'/dotnet.dll') for p in paths))):
            return 'dotnet-sdks', name, version
    match = re.fullmatch(r'([A-Za-z0-9_.-]+)\.Runtime\..+', name)
    if match:
        framework = match[1]
        if any(p.endswith('/shared/'+framework+'/'+version+'/'+framework+'.deps.json') for p in paths):
            return 'dotnet-frameworks', framework, version
    # A component explicitly claiming the tool identity still counts against a
    # closed negative when its installation evidence is missing.
    if name in {'javac', 'dotnet-sdk'} and component.get('purl', '').startswith('pkg:generic/'+name+'@'):
        group = 'java-compiler' if name == 'javac' else 'dotnet-sdks'
        return group, name, version + ' (unverified installation)'
    return None


def score_tools(doc, groups, cyclonedx=False):
    found = defaultdict(set)
    stack = list(doc['components'])
    while stack:
        component = stack.pop()
        if cyclonedx:
            stack.extend(component.get('components', []))
        row = projection(component, cyclonedx)
        if row:
            found[row[0]].add(row[1:])
    prefix = 'cyclonedx_' if cyclonedx else ''
    return [scored_sets(prefix + group['kind'], {(m['name'], m['version']) for m in group['members']},
                        found[group['kind']]) for group in groups]


FIELDS = ('api_version', 'kind', 'namespace', 'workload', 'role', 'container', 'image')


def score_workloads(doc, records):
    components = {c['id']: c for c in doc['components']}
    parents, images = defaultdict(list), defaultdict(list)
    for edge in doc['edges']:
        if edge['kind'] == 'contains':
            parents[edge['to']].append(edge['from'])
        elif edge['kind'] == 'depends_on':
            images[edge['from']].append(edge['to'])
    actual, workloads, resolved = [], [], []
    for cid, component in components.items():
        k = component.get('kubernetes')
        if component.get('image'):
            resolved.append((component['image']['reference'], component['image']['platform']))
        if not k:
            continue
        identity = (k['apiVersion'], k['kind'], k.get('namespace', ''), k['name'])
        if not k.get('container'):
            workloads.append(identity if parents[cid] == ['root'] else (*identity, 'invalid-root'))
            continue
        owner = components.get(parents[cid][0], {}).get('kubernetes', {}) if len(parents[cid]) == 1 else {}
        target = components.get(images[cid][0], {}).get('image', {}) if len(images[cid]) == 1 else {}
        row = (*identity, k['containerType'], k['container'], k['declaredImage'])
        owner_id = (owner.get('apiVersion'), owner.get('kind'), owner.get('namespace', ''), owner.get('name'))
        if owner_id != identity or owner.get('container') or target.get('reference') != k['declaredImage'] or target.get('platform') != 'linux/amd64':
            row += ('invalid-binding',)
        actual.append(row)
    want = [tuple(record[f] for f in FIELDS) for record in records]
    return [scored_sets('workload_images', want, actual),
            scored_sets('workloads', {r[:4] for r in want}, workloads),
            scored_sets('resolved_images', {(r[-1], 'linux/amd64') for r in want}, resolved)]
