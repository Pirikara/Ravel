"""Compare static repository runtime declarations with a case-wide oracle."""
from pathlib import PurePosixPath
import json
import re

FIELDS = ('name', 'value', 'relation', 'scope', 'input', 'selector')
RELATIONS = {'selection', 'minimum', 'suggested', 'compatibility', 'resolved', 'recorded'}


def validate_expected(records, target, evidence):
    if target.get('kind') != 'files' or target.get('layout', 'project') != 'project':
        raise ValueError('runtime expectations require a project fixture')
    if not isinstance(records, list) or len(records) > 96:
        raise ValueError('invalid runtime expectations')
    inputs = {r['path'] for r in target['files']}
    base = PurePosixPath(target['directory'])
    scopes = {'.'}
    for file in inputs:
        path = PurePosixPath(file).relative_to(base)
        scopes.update(str(p) for p in (path, *path.parents))
    seen = set()
    for r in records:
        if not isinstance(r, dict) or set(r) != set(FIELDS) or not all(
            isinstance(v, str) and 0 < len(v) <= 256 for v in r.values()
        ):
            raise ValueError('invalid runtime declaration')
        key = tuple(r[f] for f in FIELDS)
        if (key in seen or r['relation'] not in RELATIONS or r['scope'] not in scopes
                or r['input'] not in inputs or r['input'] not in evidence
                or not re.fullmatch(r'filename|line:[1-9][0-9]*|/(?:[^~]|~[01])*', r['selector'])):
            raise ValueError('duplicate or invalid runtime declaration or evidence')
        seen.add(key)


def input_path(value, root):
    if not isinstance(value, str) or not value or '\\' in value:
        raise ValueError('missing or invalid path')
    path = PurePosixPath(value)
    if '..' in path.parts or not path.is_relative_to(root):
        raise ValueError('path outside scan root')
    return str(path.relative_to(root))


def selector(ev):
    raw = ev.get('pointer', '')
    if not raw:
        return 'line:'+str(ev['line']) if isinstance(ev.get('line'), int) and ev['line'] > 0 else ''
    if raw == 'filename' or raw.startswith('line:'):
        return raw
    if raw.startswith('/'):
        # pnpm numbers YAML documents in its evidence path. These authored
        # lockfiles contain a single document.
        if ev.get('collector') == 'pnpm-lock' and raw.startswith('/documents/0/'):
            return raw[len('/documents/0'):]
        return raw
    # TOML key paths, named directives and YAML sequence positions.
    if not re.fullmatch(r'[\w:-]+(?:\[[0-9]+\]|\.[\w:-]+)*', raw):
        return ''
    return '/' + re.sub(r'\[([0-9]+)\]', r'/\1', raw).replace('.', '/')


def score(doc, case, scan_root):
    target = case['descriptor']['target']
    root = PurePosixPath(scan_root)
    want = {tuple(r[f] for f in FIELDS) for r in case['expected']['runtime_requirements']}
    got, invalid = set(), []
    rows = doc.get('runtimes', [])
    if not isinstance(rows, list):
        invalid.append('invalid runtimes array')
        rows = []
    for index, row in enumerate(rows):
        try:
            if not isinstance(row, dict) or not isinstance(row.get('evidence'), dict):
                raise ValueError('invalid runtime record')
            ev = row['evidence']
            name, value, relation = row.get('name'), row.get('requirement'), row.get('relation')
            if not all(isinstance(x, str) and x for x in (name, value, relation)):
                raise ValueError('missing runtime name, value or relation')
            source = str(PurePosixPath(target['directory']) / input_path(ev.get('inputPath'), root))
            ref = case['evidence'].get(source)
            if not ref or ev.get('inputDigest') != 'sha256:'+ref['sha256']:
                raise ValueError('unregistered source or wrong digest')
            scope = input_path(row.get('scope'), root)
            field = selector(ev)
            if not field:
                raise ValueError('missing source locator')
            got.add((name, value, relation, scope, source, field))
        except (TypeError, ValueError, AttributeError) as err:
            invalid.append(f'record {index}: {err}')
    def records(keys):
        return [dict(zip(FIELDS, key)) for key in sorted(keys)]
    detail = {'expected':len(want), 'matched':len(want & got), 'missing':records(want-got),
              'extra':records(got-want), 'unclassified_records':invalid}
    return {'id':'@repository-runtimes', 'status':'passed' if want == got and not invalid else 'mismatch',
            'metrics':{'runtime_requirements':detail}}


def score_cyclonedx(doc, case, scan_root='/input'):
    if doc.get('bomFormat') != 'CycloneDX':
        raise ValueError('expected CycloneDX document')
    root = doc['metadata']['component']
    records = [json.loads(p['value']) for p in root.get('properties', [])
               if p['name'] == 'ravel:runtimeRequirement']
    result = score({'runtimes': records}, case, scan_root)
    return {'id': '@cyclonedx-runtimes', 'status': result['status'],
            'metrics': {'cyclonedx_runtime_requirements': result['metrics']['runtime_requirements']}}


def score_installed(doc, observations):
    """Only image runtime evidence can satisfy an observed interpreter version."""
    collectors = {'node-runtime-elf': 'node', 'python-runtime-elf': 'python', 'ruby-runtime-elf': 'ruby'}
    found = set()
    for component in doc['components']:
        for ev in component.get('evidence', []):
            name = collectors.get(ev.get('collector'))
            if (name and component.get('name') == name and component.get('version')
                    and re.fullmatch(r'oci:sha256:[a-f0-9]{64}!/.+', ev.get('inputPath', ''))
                    and re.fullmatch(r'sha256:[a-f0-9]{64}', ev.get('inputDigest', ''))):
                found.add((name, component['version']))
    want = {(row['name'], row['version']) for row in observations}
    missing = sorted(want - found)
    return {'id': '@installed-runtimes', 'status': 'mismatch' if missing else 'passed',
            'metrics': {'installed_runtimes': {'expected': len(want), 'matched': len(want & found), 'missing': missing}}}
