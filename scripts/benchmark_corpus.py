#!/usr/bin/env python3
"""Ravel-owned consumer for the pinned Pirikara/sbom-benchmark data contract."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import unquote, urlsplit
import uuid

import benchmark_installations
import benchmark_purls
import benchmark_runtimes

CORPUS_COMMIT = 'ce1da804bc0c9de6bef38faa6f6a800b47689529'
METRICS = {'embedded_jars', 'containment_edges', 'archive_references', 'artifact_sha256', 'coordinate_recall', 'coordinate_precision', 'dependency_edges',
           'declared_distribution_urls', 'declared_origins', 'recorded_origins', 'forbidden_packages',
           'source_records', 'record_dependencies', 'empty_inventory', 'root_dependencies', 'go_replacements',
           'configuration_memberships'}
FAMILIES = {'apk', 'deb', 'pypi', 'npm', 'gem', 'composer', 'r', 'golang',
            'cargo', 'nuget', 'swift', 'maven', 'conda', 'jsr', 'conan', 'pub', 'julia', 'hex',
            'rpm', 'cocoapods', 'hackage', 'helm', 'shards', 'github-actions', 'wordpress', 'pear'}
INSTALLED = {'apk-installed', 'apk-installed-adb', 'dpkg-status', 'dpkg-status-fragment',
             'python-dist-info', 'python-egg-info', 'node-package-json', 'conda-meta',
             'ruby-installed-gemspec', 'composer-installed', 'composer-installed-phar',
             'r-installed-description', 'rpmdb', 'wordpress-plugin-header', 'pear-registry', 'nuget-cache'}
ARTIFACTS = {'npm-archive', 'ruby-gem', 'java-archive', 'deb-archive', 'rpm-archive', 'python-wheel', 'python-egg', 'python-sdist', 'nuget-archive'}
MAX_JSON = 32 * 1024**2


class CorpusError(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise CorpusError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def read_json(path):
    need(path.is_file() and path.stat().st_size <= MAX_JSON, 'missing or oversized JSON: '+str(path))
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            need(key not in obj, 'duplicate JSON key: '+key)
            obj[key] = value
        return obj
    return json.loads(path.read_text(), object_pairs_hook=unique)


def dump(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix+'.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n')
    temp.replace(path)


def safe_path(root, value):
    need(isinstance(value, str) and value and '\\' not in value, 'invalid relative path')
    p = PurePosixPath(value)
    need(not p.is_absolute() and '..' not in p.parts and str(p) == value and value != '.', 'unsafe path: '+value)
    path = root.joinpath(*p.parts)
    need(path.resolve().is_relative_to(root.resolve()), 'path escapes corpus: '+value)
    current = path
    while current != root:
        need(not current.is_symlink(), 'symlink in corpus path: '+value)
        current = current.parent
    return path


def expected_origin_key(origin):
    need(isinstance(origin, dict) and set(origin) <= {'kind','url','revision','subdirectory'}, 'invalid expected origin')
    need(origin.get('kind') in {'declared_registry','download_url','vcs'}, 'invalid expected origin kind')
    raw = origin.get('url')
    need(isinstance(raw, str) and raw and not re.search(r'\s', raw), 'invalid expected origin URL')
    try:
        parsed = urlsplit(raw)
    except ValueError as error:
        raise CorpusError('invalid expected origin URL') from error
    need(parsed.scheme in {'http','https','git','ssh'} and parsed.hostname and parsed.username is None
         and parsed.password is None and not parsed.query and not parsed.fragment, 'expected origin must be a clean locator')
    need(origin['kind'] == 'vcs' or parsed.scheme in {'http','https'}, 'invalid distribution origin scheme')
    for field in ['revision','subdirectory']:
        if field in origin:
            need(origin['kind'] == 'vcs' and isinstance(origin[field],str) and origin[field], 'invalid expected VCS field')
    revision, subdir = origin.get('revision',''), origin.get('subdirectory','')
    need(not revision or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}', revision) and '..' not in revision, 'invalid expected revision')
    if subdir:
        path = PurePosixPath(subdir)
        need(not path.is_absolute() and '..' not in path.parts and str(path) == subdir and subdir != '.'
             and not re.search(r'[\\\x00\r\n]', subdir), 'invalid expected subdirectory')
    return origin['kind'], raw, revision, subdir


def checked_file(home, ref):
    need(isinstance(ref, dict) and re.fullmatch('[0-9a-f]{64}', ref.get('sha256', '')), 'missing file hash')
    path = safe_path(home, ref.get('path'))
    need(path.is_file() and digest(path) == ref['sha256'], 'file hash mismatch: '+str(path))
    return path


def load_corpus(root):
    """Read data only; do not import corpus tools or execute oracle commands."""
    catalog = read_json(root/'catalog.json')
    need(catalog.get('schema_version') == 1 and isinstance(catalog.get('cases'), list), 'unsupported catalog')
    need(0 < len(catalog['cases']) <= 2000, 'invalid case count')
    cases, seen = [], set()
    for entry in catalog['cases']:
        cid = entry.get('id', '')
        need(re.fullmatch('[a-z0-9]+(?:[.-][a-z0-9]+)*', cid) and cid not in seen, 'invalid/duplicate case id')
        seen.add(cid)
        need(entry.get('path') == 'cases/'+cid+'/case.json', 'case path/id mismatch')
        path = checked_file(root, entry)
        case = read_json(path)
        need(case.get('schema_version') == 1 and case.get('id') == cid, 'case identity mismatch')
        home = path.parent
        expect_file = checked_file(home, case.get('expectations'))
        expected = read_json(expect_file)
        need(expected.get('schema_version') == 1 and isinstance(expected.get('populations'),list)
             and (expected['populations'] or 'runtime_requirements' in expected or 'installed_runtimes' in expected
                  or 'tool_inventories' in expected or 'workload_images' in expected), 'unsupported expectations')
        registered = {path, expect_file}
        evidence = {}
        for ref in case.get('evidence', []):
            ep = checked_file(home, ref)
            need(ref['path'] not in evidence, 'duplicate evidence')
            evidence[ref['path']] = ref
            registered.add(ep)
        target = case.get('target', {})
        if target.get('kind') == 'files':
            need(case.get('category') == 'authored-contract', 'files require an authored contract')
            need(target.get('layout', 'project') in {'project', 'rootfs', 'installed-prefix', 'kubernetes'}, 'unsupported fixture layout')
            directory = safe_path(home, target.get('directory'))
            need(directory.is_dir(), 'missing fixture input')
            declared, size = set(), 0
            binary_input = False
            for ref in target.get('files', []):
                f = checked_file(home, ref)
                need(f.is_relative_to(directory) and f not in declared, 'invalid fixture inventory')
                binary = f.suffix.lower() in {'.jar', '.war', '.whl', '.egg', '.nupkg', '.deb', '.rpm', '.tgz', '.gem'} or f.name == 'rpmdb.sqlite' or f.name.endswith(('.tar.gz', '.tar.bz2'))
                binary_input |= binary
                need(f.stat().st_size <= (65536 if binary else 8192), 'fixture file exceeds its text/binary size limit')
                size += f.stat().st_size
                declared.add(f)
            need(0 < len(declared) <= 16 and size <= (131072 if binary_input else 32768), 'fixture is not minimized')
            need(not any(f.is_symlink() for f in directory.rglob('*')), 'symlink in fixture')
            need(declared == {f for f in directory.rglob('*') if f.is_file()}, 'unregistered fixture input')
            registered.update(declared)
        elif target.get('kind') == 'oci-image':
            need(case.get('category') == 'observed-image', 'image requires an observation')
            need(re.fullmatch(r'[^\s@]+@sha256:[0-9a-f]{64}', target.get('reference', '')), 'mutable image reference')
            need(target.get('platform') in {'linux/arm64', 'linux/amd64'}, 'unsupported image platform')
            need(re.fullmatch('sha256:[0-9a-f]{64}', target.get('config_digest', '')), 'missing image config digest')
            manifest = home/'evidence/image-manifest.json'
            need(manifest in registered and 'sha256:'+digest(manifest) == target['reference'].rsplit('@', 1)[1], 'image manifest hash mismatch')
            need(read_json(manifest).get('config', {}).get('digest') == target['config_digest'], 'image config identity mismatch')
        else:
            raise CorpusError('unsupported target kind')
        need(not any(p.is_symlink() for p in home.rglob('*')), 'symlink in case')
        need(registered == {p for p in home.rglob('*') if p.is_file()}, 'unregistered case file')
        if 'runtime_requirements' in expected:
            benchmark_runtimes.validate_expected(expected['runtime_requirements'], target, evidence)
        if 'installed_runtimes' in expected:
            observations = expected['installed_runtimes']
            need(target['kind'] == 'oci-image' and isinstance(observations, list) and observations,
                 'installed runtime observations require an image')
            for record in observations:
                source = record['evidence']
                method = evidence.get(source, {}).get('method')
                need(isinstance(method, dict) and benchmark_runtimes.matches_observed_version(
                    record['name'], record['version'], method, safe_path(home, source).read_text()),
                     'invalid installed runtime observation')
        if 'tool_inventories' in expected:
            groups = expected['tool_inventories']
            need(target['kind'] == 'oci-image' and groups and len({g['kind'] for g in groups}) == len(groups), 'invalid tool inventory')
            for g in groups:
                need(g['kind'] in {'java-compiler','dotnet-frameworks','dotnet-sdks'} and g['evidence'] in evidence
                     and isinstance(g['members'], list), 'invalid tool inventory scope')
        if target.get('layout') == 'kubernetes' or 'workload_images' in expected:
            need(target.get('layout') == 'kubernetes' and expected.get('workload_images') and
                 {'evidence/manifest.json','evidence/config.json'} <= evidence.keys(), 'missing deployment evidence')
            image = 'localhost:5000/benchmark/empty@sha256:'+evidence['evidence/manifest.json']['sha256']
            need(all(set(r) == set(benchmark_installations.FIELDS) and r['image'] == image for r in expected['workload_images']),
                 'unsupported deployment fixture registry or image')
        pop_ids = set()
        for pop in expected['populations']:
            need(pop.get('id') not in {'@repository-runtimes', '@installed-runtimes', '@cyclonedx-runtimes', '@cyclonedx-installed-runtimes'} and pop.get('id') not in pop_ids and isinstance(pop.get('id'), str), 'duplicate population')
            pop_ids.add(pop['id'])
            need(pop.get('identity_fields') == ['name','version'] and pop.get('comparison') == 'distinct-coordinates', 'unsupported identity contract')
            need(pop.get('evidence') and set(pop['evidence']) <= evidence.keys(), 'unregistered population evidence')
            need(isinstance(pop.get('packages'), list) and (pop['packages'] or
                 pop.get('metrics') == ['empty_inventory'] and pop.get('closed_world') is True),
                 'empty expected population requires empty_inventory')
            need('empty_inventory' not in pop.get('metrics', []) or not pop['packages'], 'empty_inventory with expected packages')
            need(isinstance(pop.get('metrics'),list) and pop['metrics'] and all(isinstance(m,str) for m in pop['metrics']), 'undefined metric contract')
            need(isinstance(pop.get('closed_world'),bool), 'undefined population boundary')
            ids, coords = set(), set()
            for p in pop['packages']:
                need(isinstance(p.get('name'), str) and p['name'] and isinstance(p.get('id'), str), 'invalid package record')
                need('version' in p and (isinstance(p.get('version'), str) and p['version'] or p.get('version') is None and p.get('version_status') == 'unknown'), 'undefined expected version')
                need(('artifact_sha256' in pop['metrics']) == ('artifact_sha256' in p), 'inconsistent artifact digest metric')
                if 'artifact_sha256' in pop['metrics']:
                    files = target.get('files', [])
                    need(pop['lifecycle'] == 'artifact' and len(pop['packages']) == len(files) == 1
                         and files[0]['path'] in pop['evidence']
                         and p['artifact_sha256'] == files[0]['sha256'], 'artifact digest mismatch')
                coord = (p['name'], p['version'])
                need(p['id'] not in ids and coord not in coords, 'duplicate expected identity')
                ids.add(p['id']); coords.add(coord)
                for metric in ['declared_origins', 'recorded_origins']:
                    if metric in pop['metrics']:
                        need(metric != 'recorded_origins' or pop.get('lifecycle') in {'installed','installed-metadata'}, 'recorded origins require installed metadata')
                        need(isinstance(p.get(metric), list) and len(p[metric]) <= 32, 'undefined expected origins')
                        origins = [expected_origin_key(o) for o in p[metric]]
                        need(len(origins) == len(set(origins)), 'duplicate expected origin')
            for edge in pop.get('dependencies', []):
                need(edge.get('from') in ids and edge.get('to') in ids and edge.get('relationship') == 'depends_on', 'invalid expected edge')
            if 'root_dependencies' in pop['metrics']:
                need(pop['closed_world'] and isinstance(pop.get('root_dependencies'),list), 'undefined root dependency set')
                for edge in pop['root_dependencies']:
                    scopes = {'pypi':{'base','extra','group'}, 'maven':{'maven'}, 'nuget':{'nuget'},
                              'golang':{'go'}, 'cargo':{'cargo'}, 'npm':{'node','deno'},
                              'jsr':{'deno'}, 'composer':{'composer'}, 'gem':{'bundler'}}
                    need(edge.get('to') in ids and edge.get('scope') in scopes.get(pop['ecosystem'],set()), 'root scope ecosystem mismatch')
                    need(edge['scope']!='node' or edge.get('name') in {'prod','dev','optional'}, 'invalid Node scope')
                    need(edge['scope']!='deno' or edge.get('name')=='runtime', 'invalid Deno scope')
                    need(edge['scope']!='composer' or edge.get('name') in {'prod','dev'}, 'invalid Composer scope')
                    need(edge['scope']!='bundler' or edge.get('name')=='declared', 'invalid Bundler scope')
                    need(edge['scope']!='go' or edge.get('name')=='direct', 'invalid Go root scope')
                    need(edge['scope']!='maven' or edge.get('name') in {'compile','runtime','test','provided','system'}, 'invalid Maven scope')
                    need(isinstance(edge.get('name'),str) and (not edge['name'] if edge['scope']=='base' else bool(edge['name'])), 'invalid root scope')
            for field in ('containment_edges', 'archive_references', 'embedded_jars'):
                need((field in pop) == (field in pop['metrics']), 'inconsistent archive metric')
                if field not in pop['metrics']:
                    continue
                need(pop['closed_world'] and pop['lifecycle'] == 'artifact' and isinstance(pop.get(field), list),
                     'invalid archive metric scope')
                for entry in pop[field]:
                    if field == 'embedded_jars':
                        need(entry['owner'] in ids and entry['name'] and entry['path'].lower().endswith('.jar')
                             and re.fullmatch('[0-9a-f]{64}', entry['sha256'])
                             and (entry['version'] or entry['version'] is None), 'invalid embedded JAR')
                    elif field == 'containment_edges':
                        need(entry['from'] in ids and entry['to'] in ids and entry['from'] != entry['to'],
                             'invalid containment endpoints')
                    else:
                        need(entry['owner'] in ids and entry['kind'] in {'declared','locked'}
                             and (entry['kind']=='locked') == ('version' in entry)
                             and entry['path'] and entry['name'] and entry['ecosystem'], 'invalid archive reference')
            if 'go_replacements' in pop['metrics']:
                need(pop['ecosystem']=='golang' and pop['closed_world'] and isinstance(pop.get('replacements'),list), 'undefined Go replacements')
                for replacement in pop['replacements']:
                    need(replacement.get('package') in ids, 'dangling Go replacement')
                    replacement_key(replacement)
            need('coordinate_precision' not in pop.get('metrics', []) or pop.get('closed_world') is True, 'precision on open population')
            if 'configuration_memberships' in pop['metrics']:
                memberships = pop.get('configuration_memberships')
                need(pop['ecosystem'] == 'maven' and pop['lifecycle'] == 'resolved-declaration'
                     and pop['closed_world'] and isinstance(memberships, list) and 0 < len(memberships) <= 64,
                     'undefined configuration memberships')
                inputs = {r['path'] for r in case['target'].get('files', [])}
                seen_memberships = set()
                for member in memberships:
                    need(isinstance(member, dict) and set(member) == {'package','input','configurations'},
                         'invalid configuration membership fields')
                    need(member['package'] in ids and member['input'] in inputs
                         and member['input'] in pop['evidence'], 'unregistered configuration membership')
                    source = Path(member['input'])
                    names = member['configurations']
                    if source.parent.parts[-2:] == ('gradle', 'dependency-locks'):
                        need(source.suffix == '.lockfile' and names == [source.stem.removeprefix('buildscript-')],
                             'configuration does not match legacy lock filename')
                    else:
                        need(source.name in {'gradle.lockfile','buildscript-gradle.lockfile'},
                             'unsupported configuration input')
                    need(isinstance(names, list) and 0 < len(names) <= 32
                         and all(isinstance(n,str) and n and not re.search(r'[\s,=]',n) for n in names)
                         and len(names) == len(set(names)), 'invalid configuration names')
                    key = member['package'], member['input']
                    need(key not in seen_memberships, 'duplicate configuration membership')
                    seen_memberships.add(key)
                need({m['package'] for m in memberships} == ids, 'configuration memberships omit packages')
            if 'source_records' in pop['metrics']:
                need(pop['closed_world'] and pop.get('source_records'), 'source records require a closed explicit set')
                seen_records = set()
                inputs = {r['path'] for r in case['target'].get('files', [])}
                packages_by_id = {p['id']: p for p in pop['packages']}
                for record in pop['source_records']:
                    need(record.get('package') in ids and record.get('input') in inputs, 'unregistered source record')
                    need(isinstance(record.get('pointer'), str) and re.fullmatch(r'(?:/(?:[^~]|~[01])*)+', record['pointer']), 'invalid source pointer')
                    selector = record['input'], record['pointer']
                    need(selector not in seen_records, 'duplicate source selector')
                    seen_records.add(selector)
                    need(isinstance(record.get('declared_origins'),list), 'undefined source-record origins')
                    for origin in record['declared_origins']:
                        expected_origin_key(origin)
                        need(origin in packages_by_id[record['package']].get('declared_origins',[]), 'source origin outside coordinate union')
                need({r['package'] for r in pop['source_records']} == ids, 'source records omit expected coordinates')
            if 'record_dependencies' in pop['metrics']:
                need(pop['closed_world'] and 'source_records' in pop['metrics'] and isinstance(pop.get('record_dependencies'),list), 'undefined record dependency set')
                edge_keys=set()
                for edge in pop['record_dependencies']:
                    need(edge.get('relationship')=='depends_on' and set(edge)=={'from','to','relationship'}, 'invalid record relationship')
                    ends=[]
                    for field in ['from','to']:
                        end=edge[field]
                        need(isinstance(end,dict) and set(end)=={'input','pointer'}, 'invalid record endpoint')
                        key=end['input'],end['pointer']
                        need(key in seen_records, 'dangling record endpoint')
                        ends.append(key)
                    need(tuple(ends) not in edge_keys, 'duplicate record edge')
                    edge_keys.add(tuple(ends))
        cases.append({'descriptor': case, 'expected': expected, 'home': home,
                      'descriptor_sha256': digest(path), 'evidence': evidence})
    return cases


def normalize(name, version, family):
    if family == 'pypi':
        name = re.sub('[-_.]+', '-', name).lower()
    elif family == 'nuget':
        name = name.lower()
    elif family == 'swift':
        name = name.rstrip('/').rsplit('/', 1)[-1].removesuffix('.git').lower()
    if family == 'composer' and version:
        version = re.sub(r'^v(?=\d)', '', version)
    return name, version if version else None


def family_of(component):
    purl = component.get('purl') if isinstance(component.get('purl'), str) else ''
    typ = purl.partition(':')[2].partition('/')[0] if purl.startswith('pkg:') else ''
    if typ in FAMILIES:
        return typ
    if typ == 'cran':
        return 'r'
    for e in component.get('evidence', []):
        collector = e.get('collector', '')
        if collector in {'conda-lock', 'pixi-lock'}:
            managers = set(component.get('context', '').split(';'))
            if managers & {'manager=pip', 'manager=pypi'}:
                return 'pypi'
            if 'manager=conda' in managers:
                return 'conda'
        if collector == 'deno-lock':
            if e.get('pointer', '').startswith('/jsr'):
                return 'jsr'
            if e.get('pointer', '').startswith('/npm'):
                return 'npm'
        for family, prefixes in [
            ('npm', ('npm-', 'pnpm-', 'yarn-', 'bun-', 'node-package-')),
            ('pypi', ('python-', 'pip-', 'pipenv-', 'poetry-', 'pdm-', 'uv-', 'pylock')),
            ('golang', ('go-', 'gomod', 'gosum')), ('cargo', ('cargo-',)),
            ('composer', ('composer-',)), ('gem', ('ruby-', 'bundler-', 'gemspec')),
            ('nuget', ('nuget-',)), ('swift', ('swift-', 'swiftpm-')), ('maven', ('maven-', 'sbt-', 'gradle-', 'java-archive')),
            ('shards', ('shards-lock',)), ('github-actions', ('github-actions-workflow',)),
            ('wordpress', ('wordpress-plugin-header',)), ('pear', ('pear-registry',)),
            ('helm', ('helm-chart',)), ('apk', ('apk-',)), ('deb', ('dpkg-',)), ('r', ('renv-', 'r-installed-')),
            ('conda', ('conda-',)),
            ('conan', ('conan-',)), ('pub', ('pub-',)),
            ('julia', ('julia-',)), ('hex', ('mix-',)),
            ('hex', ('rebar-',)), ('hackage', ('cabal-', 'stack-')),
            ('cocoapods', ('cocoapods-',)), ('rpm', ('rpmdb', 'rpm-')),
            ('deb', ('deb-archive',)),
        ]:
            if collector.startswith(prefixes):
                return family
    return None


def coordinate(component, family):
    name = component.get('name', '')
    purl = component.get('purl') if isinstance(component.get('purl'), str) else ''
    if family in {'npm', 'hex'} and purl.startswith('pkg:'+family+'/'):
        name = purl[len('pkg:'+family+'/'):].split('?', 1)[0].split('#', 1)[0]
        if '@' in name[1:]:
            name = name.rsplit('@', 1)[0]
        name = unquote(name)
    return normalize(name, component.get('version'), family)


def evidence_paths(component):
    return [e.get('inputPath', '').split('!/', 1)[-1] for e in component.get('evidence', [])]


def nuget_lifecycles(component):
    # A child project can declare a lower bound alongside a parent's
    # resolved lock record. An exact declaration is still a declaration.
    collectors = {e.get('collector') for e in component.get('evidence', [])}
    stages = set()
    if 'nuget-project' in collectors:
        stages.add('declared')
    if collectors & {'nuget-lock', 'nuget-assets', 'nuget-packages-config'}:
        stages.add('resolved-declaration')
    return stages


def in_population(component, pop, evidence):
    """Use reported ecosystem, lifecycle and locations, never expected names."""
    if family_of(component) != pop['ecosystem']:
        return False
    artifact = any(e.get('collector') in ARTIFACTS for e in component.get('evidence', []))
    if pop['lifecycle'] == 'artifact':
        return artifact
    if artifact:
        return False
    # Control records can document a package without recording installation.
    if any(e.get('collector') == 'dpkg-control-record' or
           (e.get('collector') == 'dpkg-status-fragment' and
            'status=installed' not in component.get('context', '').split(';'))
           for e in component.get('evidence', [])):
        return pop['lifecycle'] == 'installed-metadata'
    installed = any(e.get('collector') in INSTALLED for e in component.get('evidence', []))
    if pop['lifecycle'] not in {'installed', 'installed-metadata'}:
        return not installed
    if not installed:
        return False
    methods = [evidence[path].get('method', {}) for path in pop['evidence']]
    paths = ['/'+p.lstrip('/') for p in evidence_paths(component)]
    for method in methods:
        if not isinstance(method, dict):
            continue
        entry = method.get('entrypoint', '')
        if pop['ecosystem'] == 'pypi' and entry.startswith('/opt/') and '/bin/' in entry:
            prefix = entry.split('/bin/', 1)[0]+'/'
            return any(p.startswith(prefix) for p in paths)
        if pop['ecosystem'] == 'pypi' and entry.startswith('/usr/bin/'):
            return any(p.startswith(('/usr/lib/', '/usr/local/lib/')) for p in paths)
        if pop['ecosystem'] == 'npm' and '--global' in method.get('arguments', []):
            return any(p.startswith('/usr/local/lib/node_modules/') for p in paths)
    return True


def select_population(packages, pop, evidence, *, evidence_only=False):
    selected, unclassified, other_stage = [], [], []
    for p in packages:
        identity = dict(p, purl='') if evidence_only else p
        if family_of(identity) is None:
            unclassified.append(p)
            continue
        if not in_population(identity, pop, evidence):
            continue
        if pop['ecosystem'] == 'nuget' and pop['lifecycle'] in {'declared', 'resolved-declaration'}:
            stages = nuget_lifecycles(p)
            if not stages:
                unclassified.append(p)
                continue
            if pop['lifecycle'] not in stages:
                other_stage.append({'id': p['id'], 'lifecycles': sorted(stages)})
                continue
        selected.append(p)
    unknown = [{'name': p.get('name'), 'version': p.get('version'), 'id': p['id']} for p in unclassified]
    return selected, unknown, other_stage


def sorted_values(values):
    return sorted(values, key=lambda v: json.dumps(v, ensure_ascii=False))


def source_selector(ev, case):
    """Canonical logical records; YAML pointers address a decoded document stream."""
    collector,pointer=ev.get('collector'),ev.get('pointer','')
    if collector == 'bundler-lock':
        line = ev.get('line')
        if type(line) is not int or line < 1:
            return None
        pointer = f'/lines/{line-1}'
    elif collector=='pnpm-lock' and re.fullmatch(r'/documents/[0-9]+/(?:packages|snapshots)/.+',pointer):
        pointer=pointer.removeprefix('/documents')
    elif collector=='yarn-berry' and pointer.startswith('/'):
        # A mapping key is one RFC 6901 token, not a synthetic hash or child path.
        if '/' in pointer[1:]:return None
        pointer='/0'+pointer
    elif not ((collector=='npm-lock' and pointer.startswith('/packages/')) or
              (collector in {'cargo-lock','uv-lock','poetry-lock','pdm-lock'} and re.fullmatch(r'/package/[0-9]+',pointer))):
        return None
    value=ev.get('inputPath','').split('!/',1)[-1].lstrip('/')
    if value.startswith('input/'):value=value[len('input/'):]
    return case['descriptor']['target']['directory']+'/'+value,pointer


def configuration_memberships_metric(selected, pop, case):
    """Gradle lock memberships per input, without interpreting them as graph edges."""
    gold = {p['id']: normalize(p['name'], p['version'], pop['ecosystem']) for p in pop['packages']}
    want = {(gold[m['package']], m['input'], name)
            for m in pop['configuration_memberships'] for name in m['configurations']}
    got, unknown = set(), []
    for component in selected:
        context = component.get('context', '')
        paths = {ev.get('inputPath', '').split('!/', 1)[-1].lstrip('/')
                 for ev in component.get('evidence', []) if ev.get('collector') == 'gradle-lock'}
        names = context.removeprefix('configurations=').split(',') if isinstance(context,str) else []
        if (not isinstance(context,str) or not context.startswith('configurations=') or not paths
                or not names or any(not n or re.search(r'[\s,=]',n) for n in names)
                or len(names) != len(set(names))):
            unknown.append(component['id'])
            continue
        for path in paths:
            if path.startswith('input/'):
                path = path[len('input/'):]
            source = case['descriptor']['target']['directory']+'/'+path
            for name in names:
                got.add((coordinate(component,pop['ecosystem']),source,name))
    result = {'expected':len(want),'matched':len(want & got),'missing':sorted_values(want-got),
              'extra':sorted_values(got-want),'unclassified_memberships':sorted(unknown)}
    return result, want == got and not unknown


def record_dependencies_metric(doc, selected, pop, case):
    want={tuple((e[k]['input'],e[k]['pointer']) for k in ['from','to']) for e in pop['record_dependencies']}
    selectors={c['id']:{s for ev in c.get('evidence',[]) if (s:=source_selector(ev,case)) is not None} for c in selected}
    unknown=sorted(k for k,v in selectors.items() if len(v)!=1)
    got={(next(iter(selectors[e['from']])),next(iter(selectors[e['to']]))) for e in doc['edges']
         if e.get('kind') in {'depends_on','requires'} and e.get('from') in selectors and e.get('to') in selectors
         and len(selectors[e['from']])==len(selectors[e['to']])==1}
    return ({'expected':len(want),'matched':len(want & got),'missing':sorted_values(want-got),
             'extra':sorted_values(got-want),'unclassified_records':unknown},want==got and not unknown)


def bundler_remote_lines(case, pop):
    # Read only registered, hashed inputs. A remote applies within its own GEM
    # section, even when another section declares the same URL.
    result = {}
    for name in {r['input'] for r in pop['source_records']}:
        remotes = []
        gem = specs = False
        for line, text in enumerate(safe_path(case['home'], name).read_text().splitlines(), 1):
            if text and not text.startswith(' '):
                gem, specs, remotes = text == 'GEM', False, []
            elif gem and text.startswith('  remote: '):
                remotes.append(line)
            elif gem and text == '  specs:':
                specs = True
            elif specs and len(remotes) == 1 and re.fullmatch(r'    [^ ()]+ \([^()]+\)', text):
                result[name, f'/lines/{line-1}'] = remotes[0]
    return result


def record_origin_pointer(ev, origin_evidence):
    pointer=ev.get('pointer','');op=origin_evidence.get('pointer','')
    if op==pointer or op.startswith(pointer+'/'):return True
    # pnpm v9 snapshots carry graph context and inherit distribution metadata
    # from the corresponding base package key in this same hashed input.
    match=re.fullmatch(r'(/documents/[0-9]+)/snapshots/([^/]+)',pointer)
    if ev.get('collector')=='pnpm-lock' and match:
        key=match[2].replace('~1','/').replace('~0','~').split('(',1)[0]
        token=key.replace('~','~0').replace('/','~1')
        metadata=match[1]+'/packages/'+token
        return op==metadata or op.startswith(metadata+'/')
    return False


def source_records_metric(doc, selected, pop, case):
    """Compare logical source records and their own origins, never a coordinate-wide URL union."""
    family = pop['ecosystem']
    gold = {p['id']: normalize(p['name'], p['version'], family) for p in pop['packages']}
    want = {(gold[r['package']], r['input'], r['pointer']) for r in pop['source_records']}
    want_origins = {((gold[r['package']], r['input'], r['pointer']), *expected_origin_key(o))
                    for r in pop['source_records'] for o in r['declared_origins']}
    got, got_origins, unlocated = set(), set(), []
    remotes = bundler_remote_lines(case, pop) if family == 'gem' else {}

    for component in selected:
        located = False
        for ev in component.get('evidence', []):
            selector = source_selector(ev, case)
            if selector is None:
                continue
            located = True
            key = coordinate(component, family), *selector
            got.add(key)
            for origin in doc.get('origins', []):
                oe = origin.get('evidence') or {}
                if (origin.get('occurrence') != component['id'] or origin.get('status') != 'declared'
                        or origin.get('kind') not in {'declared_registry','download_url','vcs'}
                        or oe.get('inputPath') != ev.get('inputPath')):
                    continue
                if family == 'gem':
                    if (ev.get('collector') != 'bundler-lock' or oe.get('collector') != 'bundler-lock'
                            or type(oe.get('line')) is not int or oe['line'] != remotes.get(selector)):
                        continue
                elif not record_origin_pointer(ev,oe):
                    continue
                got_origins.add((key, origin['kind'], origin.get('safeUrl',''), origin.get('revision',''),
                                 origin.get('target','').removeprefix('subdirectory=') if origin.get('target','').startswith('subdirectory=') else ''))
        if not located:
            unlocated.append(component['id'])
    result = {'expected': len(want), 'matched': len(want & got),
              'missing': sorted_values(want-got), 'extra': sorted_values(got-want),
              'expected_origins': len(want_origins), 'matched_origins': len(want_origins & got_origins),
              'missing_origins': sorted_values(want_origins-got_origins), 'extra_origins': sorted_values(got_origins-want_origins),
              'unlocated_components': unlocated}
    return result, got == want and got_origins == want_origins and not unlocated


def replacement_key(replacement):
    need(isinstance(replacement,dict) and set(replacement) <= {'package','kind','target','version'} and
         {'kind','target','version'} <= set(replacement), 'invalid Go replacement fields')
    kind,target,version=replacement.get('kind'),replacement.get('target'),replacement.get('version')
    need(isinstance(target,str) and target and not re.search(r'[\\\s]',target), 'invalid Go replacement target')
    if kind=='local':
        need(target.startswith(('./','../')) and version is None, 'invalid local Go replacement')
    else:
        need(kind=='module' and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._~+!/-]*',target) and not target.startswith(('./','../'))
             and isinstance(version,str) and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*',version), 'invalid module Go replacement')
    return kind,target,version


def go_replacements_metric(doc, pairs, pop, gold):
    want={(gold[r['package']],*replacement_key(r)) for r in pop['replacements']}
    got=set();unknown=[]
    for origin in doc.get('origins',[]):
        if origin.get('occurrence') not in pairs or origin.get('status')!='declared':continue
        if origin.get('kind')=='local':
            kind,target,version='local',origin.get('localPath',''),None
        elif origin.get('kind')=='module_replacement':
            target,sep,version=origin.get('target','').rpartition('@');kind='module'
            if not sep:version=None
        else:continue
        try:got.add((pairs[origin['occurrence']],*replacement_key({'kind':kind,'target':target,'version':version})))
        except CorpusError:unknown.append(origin.get('occurrence'))
    return ({'expected':len(want),'matched':len(want & got),'missing':sorted_values(want-got),
             'extra':sorted_values(got-want),'unclassified_replacements':unknown},want==got and not unknown)


def root_dependencies_metric(doc, pairs, pop, gold):
    """Compare potential root targets and named scopes, not marker activation."""
    want = {(gold[e['to']], e['scope'], e['name'] if e['scope'] in {'nuget','cargo','node'} else normalize(e['name'],None,'pypi')[0]) for e in pop['root_dependencies']}
    got, unknown = set(), []
    components={c['id']:c for c in doc['components']}
    projects={c['id'] for c in doc['components'] if c.get('kind')=='application' and any(
        e.get('collector') in {'nuget-lock','nuget-assets','yarn-berry','yarn-workspace-manifest'} for e in c.get('evidence',[]))}
    for edge in doc['edges']:
        project_edge=(pop['ecosystem'] in {'nuget','npm'} and edge.get('kind')=='depends_on' and edge.get('from') in projects)
        deno_edge=(pop['ecosystem'] in {'npm','jsr'} and edge.get('kind')=='depends_on'
                   and edge.get('from')=='root' and edge.get('evidence',{}).get('collector','').startswith('deno-'))
        optional_root=(pop['ecosystem']=='npm' and edge.get('kind')=='optional'
                       and (edge.get('from')=='root' or edge.get('from') in projects))
        if (edge.get('kind') not in {'direct','direct_dev'} and not project_edge and not deno_edge and not optional_root) or edge.get('from') in pairs or edge.get('to') not in pairs:
            continue
        condition = edge.get('condition','')
        if deno_edge:
            if edge.get('evidence',{}).get('collector')=='deno-source':
                got.add((pairs[edge['to']],'deno','runtime'))
            else:
                unknown.append({'from':edge.get('from'),'to':edge.get('to'),'condition':condition})
            continue
        if pop['ecosystem']=='composer':
            tokens=set(condition.split(' && '))
            if any(t and t not in {'group=dev','composer_constraint=unverified'} for t in tokens):
                unknown.append({'from':edge.get('from'),'to':edge.get('to'),'condition':condition})
            else:got.add((pairs[edge['to']],'composer','dev' if 'group=dev' in tokens else 'prod'))
            continue
        if pop['ecosystem']=='gem':
            got.add((pairs[edge['to']],'bundler','declared'))
            continue
        if pop['ecosystem']=='npm':
            tokens=set(condition.split(' && '))
            scopes=({'dev'} if edge['kind']=='direct_dev' or 'group=dev' in tokens else set()) | ({'optional'} if optional_root or 'optional' in tokens else set())
            if len(scopes)>1 or 'manifest_dependency_unmatched' in tokens or any(
                    t.startswith('group=') and t!='group=dev' for t in tokens):
                unknown.append({'from':edge.get('from'),'to':edge.get('to'),'condition':condition})
            else:got.add((pairs[edge['to']],'node',next(iter(scopes),'prod')))
            continue
        if pop['ecosystem']=='golang':
            got.add((pairs[edge['to']],'go','direct'))
            continue
        if pop['ecosystem']=='cargo':
            if condition in {'feature_or_target_unselected','manifest_dependency_unmatched'}:
                unknown.append({'from':edge.get('from'),'to':edge.get('to'),'condition':condition})
            else:got.add((pairs[edge['to']],'cargo',condition or 'normal'))
            continue
        if pop['ecosystem']=='nuget':
            platform=components[edge['to']].get('platform')
            scopes=re.findall(r'(?:^| && )tfm=(.*?)(?=$| && )',condition)
            if not platform and not scopes and edge.get('evidence', {}).get('collector') == 'nuget-project':
                # A single TargetFramework equality names one possible scope.
                match = re.fullmatch(
                    r"msbuild='\$\(TargetFramework\)' == '(net(?:standard|coreapp)?[0-9]+(?:\.[0-9]+)*(?:-[a-zA-Z0-9.]+)?)'",
                    condition)
                if match:
                    platform = match[1]
            if not platform or (scopes and scopes!=[platform]) or (project_edge and components[edge['from']].get('platform')!=platform):
                unknown.append({'from':edge.get('from'),'to':edge.get('to'),'condition':condition})
            else: got.add((pairs[edge['to']],'nuget',platform))
            continue
        if pop['ecosystem'] == 'maven':
            scopes = re.findall(r'(?:^| && )scope=([^& ]+)(?=$| && )',condition)
            saved_tree = edge.get('evidence', {}).get('collector') == 'maven-tree'
            if saved_tree and not scopes:
                # Ordinary saved-tree edges carry compile/runtime on the component.
                match = re.fullmatch(r'scopes=(compile|runtime)', components[edge['to']].get('context', ''))
                if match:
                    scopes = [match[1]]
            if ((saved_tree and not scopes) or len(set(scopes)) > 1 or
                    any(s not in {'compile', 'runtime', 'test', 'provided', 'system'} for s in scopes)):
                unknown.append({'from':edge.get('from'),'to':edge.get('to'),'condition':condition})
                continue
            got.add((pairs[edge['to']],'maven',scopes[0] if scopes else 'compile'))
            continue
        scopes = {(kind, normalize(name,None,'pypi')[0]) for kind,name in re.findall(
            r'(?:^| && )(extra|group)=([A-Za-z0-9._-]+)(?=$| && )', condition)}
        if len(scopes) > 1 or not scopes and re.search(r'\b(?:extra|group)=', condition):
            unknown.append({'from':edge.get('from'),'to':edge.get('to'),'condition':condition})
            continue
        kind,name = next(iter(scopes)) if scopes else ('group','dev') if edge['kind']=='direct_dev' else ('base','')
        got.add((pairs[edge['to']],kind,name))
    result = {'expected':len(want),'matched':len(want & got),'missing':sorted_values(want-got),
              'extra':sorted_values(got-want),'unclassified_scopes':unknown}
    return result, want == got and not unknown


def npm_dependency_applications(doc):
    """Local lock entries can be both projects and explicit dependency targets."""
    targets = {e['to'] for e in doc['edges'] if e.get('kind') in
               {'direct', 'direct_dev', 'optional', 'depends_on', 'requires'}}
    return {c['id'] for c in doc['components'] if c.get('kind') == 'application'
            and c['id'] in targets and any(e.get('collector') in {'npm-lock', 'pnpm-lock', 'bun-lock'}
                                          for e in c.get('evidence', []))}


def purl_input(case, filename):
    target = case['descriptor']['target']
    path = target['directory'] + '/' + filename
    ref, = [f for f in target['files'] if f['path'] == path]
    return checked_file(case['home'], ref).read_text(encoding='utf-8')


def score_document(doc, case, scan_root='/input', *, check_purls=False):
    need(isinstance(doc, dict) and isinstance(doc.get('components'), list) and isinstance(doc.get('edges'), list), 'not a native Ravel document')
    need(doc.get('schemaVersion') == '0.1', 'unsupported native Ravel schema version')
    results = []
    local_dependencies = npm_dependency_applications(doc)
    for pop in case['expected']['populations']:
        unsupported = sorted(set(pop.get('metrics', []))-METRICS)
        if pop.get('ecosystem') not in FAMILIES:
            unsupported.append('ecosystem:'+str(pop.get('ecosystem')))
        if pop.get('lifecycle') not in {'installed','installed-metadata','resolved-declaration','declared','declared-project','artifact'}:
            unsupported.append('lifecycle:'+str(pop.get('lifecycle')))
        if 'root_dependencies' in pop.get('metrics', []) and pop.get('ecosystem') not in {'pypi','maven','nuget','golang','cargo','npm','jsr','composer','gem'}:
            unsupported.append('root_dependencies:ecosystem')
        if 'source_records' in pop.get('metrics', []):
            if pop.get('ecosystem') not in {'npm','cargo','pypi','gem'} or any(
                    not (pop['ecosystem'] == 'npm' and (r['pointer'].startswith('/packages/') or Path(r['input']).name=='pnpm-lock.yaml' and re.fullmatch(r'/[0-9]+/(packages|snapshots)/.+',r['pointer']) or Path(r['input']).name=='yarn.lock' and re.fullmatch(r'/0/[^/]+',r['pointer'])) or
                         pop['ecosystem'] == 'gem' and Path(r['input']).name=='Gemfile.lock' and re.fullmatch(r'/lines/(0|[1-9][0-9]*)', r['pointer']) or
                         pop['ecosystem'] == 'cargo' and re.fullmatch(r'/package/[0-9]+', r['pointer']) or
                         pop['ecosystem'] == 'pypi' and (Path(r['input']).name in {'uv.lock','poetry.lock','pdm.lock'} or r['input'].endswith(('.py.lock','.pyw.lock')))
                         and re.fullmatch(r'/package/[0-9]+', r['pointer']))
                    for r in pop.get('source_records', [])):
                unsupported.append('source_records:record-format')
        if unsupported:
            results.append({'id': pop['id'], 'status': 'unsupported', 'unsupported': unsupported})
            continue
        family = pop['ecosystem']
        # A manifest dependency can lack a distribution version and be emitted
        # as a module. Runtime/application records remain outside this population.
        packages = [p for p in doc['components'] if p.get('kind') in {'package', 'module'}
                    or p['id'] in local_dependencies
                    or pop['lifecycle'] == 'artifact' and p.get('kind') in {'application', 'file'}
                    and any(e.get('collector') in ARTIFACTS for e in p.get('evidence', []))]
        selected, unclassified, other_stage = select_population(packages, pop, case['evidence'])
        if pop['lifecycle'] == 'declared-project':
            root = doc.get('root')
            if root and root.get('evidence', {}).get('method') != 'scope-label':
                selected.append({'id': '@document-root', 'name': root['name'], 'version': root.get('version')})
        pairs = {p['id']: coordinate(p, family) for p in selected}
        actual = set(pairs.values())
        gold_by_id = {p['id']: normalize(p['name'], p['version'], family) for p in pop['packages']}
        gold = set(gold_by_id.values())
        missing, extra = gold-actual, actual-gold
        metrics, passed = {}, True
        if check_purls and case['descriptor']['target']['kind'] == 'files' and pop['packages']:
            # Classify from collector evidence independently of the identifier being tested.
            owners, _, _ = select_population(packages, pop, case['evidence'], evidence_only=True)
            detail = benchmark_purls.score(case, pop, owners, normalize, source_selector,
                                           lambda path: purl_input(case, path))
            metrics['purls'] = detail
            passed &= not detail['differences']
        if 'empty_inventory' in pop['metrics']:
            metrics['empty_inventory'] = {'expected': 0, 'emitted': len(actual), 'extra': sorted_values(actual)}
            passed &= not actual
        if 'coordinate_recall' in pop['metrics']:
            metrics['coordinate_recall'] = {'matched': len(gold & actual), 'expected': len(gold),
                'value': len(gold & actual)/len(gold), 'missing': sorted_values(missing)}
            passed &= not missing
        if 'coordinate_precision' in pop['metrics']:
            metrics['coordinate_precision'] = {'matched': len(gold & actual), 'emitted': len(actual),
                'value': len(gold & actual)/len(actual) if actual else None, 'extra': sorted_values(extra)}
            passed &= bool(actual) and not extra
        if 'containment_edges' in pop['metrics']:
            want = {(gold_by_id[e['from']], gold_by_id[e['to']]) for e in pop['containment_edges']}
            got = {(pairs[e['from']], pairs[e['to']]) for e in doc['edges']
                   if e.get('kind') == 'contains' and not e.get('condition')
                   and e.get('from') in pairs and e.get('to') in pairs}
            metrics['containment_edges'] = {'expected': len(want), 'matched': len(want & got),
                'missing': sorted_values(want-got), 'extra': sorted_values(got-want)}
            passed &= got == want
        if 'embedded_jars' in pop['metrics']:
            want = Counter((gold_by_id[r['owner']], r['path'], r['sha256'], r['name'], r['version'],
                            'package' if r['version'] else 'file') for r in pop['embedded_jars'])
            got = Counter()
            children = {c['id']:c for c in doc['components']}
            for edge in doc['edges']:
                if edge.get('kind') != 'contains' or edge['from'] not in pairs or edge.get('condition'):
                    continue
                proof = edge.get('evidence', {})
                path = proof.get('pointer', '').removeprefix('/')
                if not path.lower().endswith('.jar') and proof.get('collector') != 'java-archive':
                    continue
                child = children.get(edge['to'], {})
                hashes = [h['content'] for h in child.get('hashes', []) if h['alg'] == 'SHA-256']
                got[pairs[edge['from']], path, hashes[0] if len(hashes)==1 else '', child.get('name'),
                    child.get('version') or None, child.get('kind')] += 1
            metrics['embedded_jars'] = {'expected': want.total(), 'matched': (want & got).total(),
                'missing': sorted_values((want-got).elements()), 'extra': sorted_values((got-want).elements())}
            passed &= got == want
        if 'archive_references' in pop['metrics']:
            def reference(owner, record):
                return (owner, record['path'], record['ecosystem'], record['kind'], record['name'],
                        record.get('version',''), record.get('requirement',''), record.get('scope',''))
            want = {reference(gold_by_id[r['owner']], r) for r in pop['archive_references']}
            got = {reference(pairs[c['id']], r) for c in selected for r in c.get('archiveReferences', [])}
            metrics['archive_references'] = {'expected': len(want), 'matched': len(want & got),
                'missing': sorted_values(want-got), 'extra': sorted_values(got-want)}
            passed &= got == want
        if 'dependency_edges' in pop['metrics']:
            want = {(gold_by_id[e['from']], gold_by_id[e['to']]) for e in pop.get('dependencies', [])}
            got = {(pairs[e['from']], pairs[e['to']]) for e in doc['edges']
                   if (e.get('kind') in {'depends_on', 'requires'} or (family == 'npm' and e.get('kind') == 'optional'))
                   and e.get('from') in pairs and e.get('to') in pairs}
            metrics['dependency_edges'] = {'expected': len(want), 'matched': len(want & got),
                'missing': sorted_values(want-got), 'extra': sorted_values(got-want)}
            passed &= got == want
        if 'declared_distribution_urls' in pop['metrics']:
            want = {(gold_by_id[p['id']], p['declared_distribution_url']) for p in pop['packages']}
            got = {(pairs[o['occurrence']], o.get('safeUrl', '')) for o in doc.get('origins', [])
                   if o.get('occurrence') in pairs and o.get('kind') == 'download_url' and o.get('status') == 'declared'}
            metrics['declared_distribution_urls'] = {'expected': len(want), 'matched': len(want & got),
                'missing': sorted_values(want-got), 'extra': sorted_values(got-want)}
            passed &= got == want
        for metric, status in [('declared_origins','declared'), ('recorded_origins','recorded_in_install_metadata')]:
            if metric not in pop['metrics']:
                continue
            want = {(gold_by_id[p['id']], *expected_origin_key(o))
                    for p in pop['packages'] for o in p[metric]}
            got = {(pairs[o['occurrence']], o['kind'], o.get('safeUrl',''), o.get('revision',''),
                    o.get('target','').removeprefix('subdirectory=') if o.get('target','').startswith('subdirectory=') else '')
                   for o in doc.get('origins', []) if o.get('occurrence') in pairs
                   and o.get('status') == status and o.get('kind') in {'declared_registry','download_url','vcs'}}
            metrics[metric] = {'expected': len(want), 'matched': len(want & got),
                'missing': sorted_values(want-got), 'extra': sorted_values(got-want)}
            passed &= got == want
        if 'artifact_sha256' in pop['metrics']:
            want = {(gold_by_id[p['id']], p['artifact_sha256']) for p in pop['packages']}
            got = {(pairs[p['id']], h.get('content', '').lower()) for p in selected
                   for h in p.get('hashes', []) if h.get('alg') == 'SHA-256'}
            metrics['artifact_sha256'] = {'expected': len(want), 'matched': len(want & got),
                'missing': sorted_values(want-got), 'extra': sorted_values(got-want)}
            passed &= got == want
        if 'forbidden_packages' in pop['metrics']:
            forbidden = {normalize(p['name'], p['version'], family) for p in pop.get('forbidden_packages', [])}
            found = actual & forbidden
            metrics['forbidden_packages'] = {'checked': len(forbidden), 'found': sorted_values(found)}
            passed &= not found
        if 'source_records' in pop['metrics']:
            metrics['source_records'], source_passed = source_records_metric(doc, selected, pop, case)
            passed &= source_passed
        if 'configuration_memberships' in pop['metrics']:
            metrics['configuration_memberships'], memberships_passed = configuration_memberships_metric(selected,pop,case)
            passed &= memberships_passed
        if 'record_dependencies' in pop['metrics']:
            metrics['record_dependencies'], record_passed = record_dependencies_metric(doc,selected,pop,case)
            passed &= record_passed
        if 'root_dependencies' in pop['metrics']:
            metrics['root_dependencies'], root_passed = root_dependencies_metric(doc, pairs, pop, gold_by_id)
            passed &= root_passed
        if 'go_replacements' in pop['metrics']:
            metrics['go_replacements'],replacement_passed=go_replacements_metric(doc,pairs,pop,gold_by_id)
            passed &= replacement_passed
        if pop.get('closed_world') and unclassified:
            passed = False
        results.append({'id': pop['id'], 'ecosystem': family, 'lifecycle': pop['lifecycle'],
            'status': 'passed' if passed else 'mismatch', 'closed_world': pop['closed_world'],
            'metrics': metrics, 'unreviewed_extra': sorted_values(extra) if not pop['closed_world'] else [],
            'unclassified_components': unclassified, 'coverage': pop['coverage']})
        if other_stage:
            results[-1]['other_lifecycle_components'] = other_stage
    if 'runtime_requirements' in case['expected']:
        results.append(benchmark_runtimes.score(doc, case, scan_root))
    if 'installed_runtimes' in case['expected']:
        results.append(benchmark_runtimes.score_installed(doc, case['expected']['installed_runtimes']))
    if 'tool_inventories' in case['expected']:
        results.extend(benchmark_installations.score_tools(doc, case['expected']['tool_inventories']))
    if 'workload_images' in case['expected']:
        results.extend(benchmark_installations.score_workloads(doc, case['expected']['workload_images']))
    return results


def tar_bytes(archive, name, data):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), 0o644, 0
    archive.addfile(info, io.BytesIO(data))


def rootfs_archive(source, destination, platform='linux/arm64'):
    """Wrap authored metadata without building or executing a target image."""
    layer = destination.with_suffix('.layer.tar')
    with tarfile.open(layer, 'w', format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(source.rglob('*')):
            need(not path.is_symlink(), 'symlink in materialized fixture')
            if path.is_file():
                tar_bytes(archive, str(path.relative_to(source)), path.read_bytes())
    config = {'architecture': platform.split('/')[1], 'os': 'linux', 'config': {},
              'rootfs': {'type': 'layers', 'diff_ids': ['sha256:'+digest(layer)]}}
    config_bytes = json.dumps(config, sort_keys=True).encode()
    manifest = [{'Config': 'config.json', 'RepoTags': [], 'Layers': ['layer.tar']}]
    with tarfile.open(destination, 'w', format=tarfile.USTAR_FORMAT) as archive:
        tar_bytes(archive, 'config.json', config_bytes)
        tar_bytes(archive, 'manifest.json', json.dumps(manifest).encode())
        tar_bytes(archive, 'layer.tar', layer.read_bytes())
    layer.unlink()


def verify_image_archive(path, target):
    """Verify the exported config, not Docker's version-dependent local ID."""
    with tarfile.open(path, 'r:') as archive:
        manifest_file = archive.extractfile('manifest.json')
        need(manifest_file is not None, 'Docker archive has no manifest')
        manifest = json.loads(manifest_file.read(1024**2))
        need(len(manifest) == 1, 'Docker archive does not select one image')
        config_name = manifest[0]['Config']
        need(archive.getmember(config_name).size <= 1024**2, 'oversized image config')
        raw = archive.extractfile(config_name).read()
        need('sha256:'+hashlib.sha256(raw).hexdigest() == target['config_digest'], 'exported image config mismatch')
        config = json.loads(raw)
        need(config.get('os')+'/'+config.get('architecture') == target['platform'], 'exported image platform mismatch')


def command(argv, stdout, stderr, timeout, container=None):
    start = time.monotonic()
    with stdout.open('wb') as out, stderr.open('wb') as err:
        try:
            code = subprocess.run(argv, stdout=out, stderr=err, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            if container:
                subprocess.run(['docker', 'rm', '-f', container], capture_output=True, timeout=30)
            code = 124
    return {'exit': code, 'seconds': round(time.monotonic()-start, 3), 'argv': argv,
            'stdout_sha256': digest(stdout), 'stderr_sha256': digest(stderr)}


def run_case(case, image, home, timeout, image_policy):
    descriptor = case['descriptor']
    target = descriptor['target']
    row = {'id': descriptor['id'], 'category': descriptor['category'], 'status': 'running',
           'descriptor_sha256': case['descriptor_sha256'], 'target': target, 'populations': []}
    home.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ravel-benchmark-input-') as temp:
        temp = Path(temp)
        try:
            if target['kind'] == 'oci-image':
                reference = target['reference']
                if image_policy == 'pull':
                    pull = command(['docker', 'pull', '--platform', target['platform'], reference],
                                   home/'pull.txt', home/'pull.log', 600)
                    row['pull'] = pull
                    if pull['exit']:
                        row['status'] = 'preparation_error'
                        return row
                archive = temp/'image.tar'
                exported = command(['docker', 'image', 'save', '--output', str(archive), reference],
                                   home/'save.txt', home/'save.log', 600)
                row['export'] = exported
                if exported['exit']:
                    row['status'] = 'preparation_error'
                    return row
                verify_image_archive(archive, target)
                platform = target['platform']
                materialized, is_archive = archive, True
            else:
                source = safe_path(case['home'], target['directory'])
                copied = temp/'input'
                shutil.copytree(source, copied)
                for ref in target['files']:
                    original = safe_path(case['home'], ref['path'])
                    need(digest(copied/original.relative_to(source)) == ref['sha256'], 'materialized input changed')
                if target.get('layout') == 'rootfs':
                    materialized = temp/'image.tar'
                    platform = 'linux/arm64'
                    rootfs_archive(copied, materialized, platform)
                    is_archive = True
                else:
                    materialized, is_archive, platform = copied, False, None
            if is_archive:
                row['materialization'] = {'kind': 'docker-archive', 'platform': platform,
                    'sha256': digest(materialized), 'bytes': materialized.stat().st_size,
                    'authored_rootfs': target['kind'] == 'files'}
            else:
                row['materialization'] = {'kind': 'directory', 'layout': target.get('layout', 'project')}
        except (CorpusError, OSError, subprocess.SubprocessError, tarfile.TarError, ValueError) as error:
            row.update(status='preparation_error', error=str(error))
            return row
        scratch = temp/'scratch'
        scratch.mkdir()
        cname = 'ravel-benchmark-'+uuid.uuid4().hex
        mount_target = '/input/image.tar' if is_archive else '/input'
        argv = ['docker', 'run', '--rm', '--name', cname, '--network', 'none', '--read-only',
                '--memory', '1g', '--memory-swap', '1g', '--cpus', '2', '--pids-limit', '256',
                '--user', f'{os.getuid()}:{os.getgid()}', '-e', 'GOMEMLIMIT=256MiB', '-e', 'GOMAXPROCS=2',
                '-v', str(materialized)+':'+mount_target+':ro', '-v', str(scratch)+':/tmp:rw',
                image, 'scan', mount_target, '--format', 'ravel-json']
        if is_archive:
            argv += ['--manager', 'oci', '--platform', platform, '--no-cache']
        elif target.get('layout') == 'kubernetes':
            index = argv.index(image)
            argv[index:index] = ['--entrypoint', '/benchmark-registry', '-v', str(case['home']/'evidence')+':/fixture-registry:ro']
            argv += ['--manager','kubernetes','--network','allow','--platform','linux/amd64','--no-cache']
        else:
            argv += ['--all', '--recursive', '--include-test-and-vendor', '--include-archives', '--include-binaries']
        scanned = command(argv, home/'ravel.json', home/'scan.log', timeout, container=cname)
        row['scan'] = scanned
        if scanned['exit']:
            row['status'] = 'timeout' if scanned['exit'] == 124 else 'scan_error'
            return row
        try:
            doc = read_json(home/'ravel.json')
            row['populations'] = score_document(doc, case, check_purls=True)
            row['ravel_version'] = doc.get('metadata', {}).get('tool', {}).get('version')
            row['output_components'] = len(doc['components'])
            row['coverage'] = doc.get('coverage')
            if {'runtime_requirements', 'installed_runtimes', 'tool_inventories'} & case['expected'].keys():
                export_args = argv.copy()
                export_args[export_args.index('--format') + 1] = 'cyclonedx-json'
                exported = command(export_args, home/'cyclonedx.json', home/'cyclonedx.log', timeout, container=cname)
                row['cyclonedx_scan'] = exported
                if exported['exit']:
                    row['status'] = 'timeout' if exported['exit'] == 124 else 'scan_error'
                    return row
                cdx = read_json(home/'cyclonedx.json')
                if 'runtime_requirements' in case['expected']:
                    row['populations'].append(benchmark_runtimes.score_cyclonedx(cdx, case))
                if 'installed_runtimes' in case['expected']:
                    row['populations'].append(benchmark_runtimes.score_installed_cyclonedx(cdx, case['expected']['installed_runtimes']))
                if 'tool_inventories' in case['expected']:
                    row['populations'].extend(benchmark_installations.score_tools(cdx, case['expected']['tool_inventories'], cyclonedx=True))
            states = {p['status'] for p in row['populations']}
            row['status'] = 'passed' if states == {'passed'} else 'unsupported' if 'unsupported' in states else 'mismatch'
        except (CorpusError, KeyError, TypeError, ValueError) as error:
            row.update(status='adapter_error', error=str(error))
    return row


def cell(value):
    return str(value).replace('|', '\\|').replace('\n', ' ').replace('`', "'")


def write_reports(output, metadata, rows, setup_error=None):
    counts = dict(Counter(r['status'] for r in rows))
    result = {'metadata': metadata, 'states': counts, 'cases': rows}
    if setup_error:
        result['setup_error'] = setup_error
    dump(output/'results.json', result)
    lines = ['# Ravel SBOM benchmark', '',
             '- Corpus: `Pirikara/sbom-benchmark@'+cell(metadata.get('corpus_commit', 'unknown'))+'`',
             '- Ravel source: `'+cell(metadata.get('ravel_commit', 'unknown'))+'`',
             '- Ravel is the only scanner used. The benchmark does not execute target programs, oracle commands, or corpus code.',
             '- Scan limits: 2 CPUs and 1 GiB of combined RAM and swap. Peak memory use is not measured here.',
             '- The benchmark scores package names and versions per population, specified dependency edges, origins, '
             'source records, empty inventories, negative assertions, and explicit repository runtime declarations.',
             '- Known populations from real images are reported separately from authored fixtures. No overall accuracy score is calculated.', '',
             'Case outcomes: '+', '.join(cell(k)+'='+str(v) for k,v in sorted(counts.items())), '']
    checks = [(r['id'], p['ecosystem'], p['metrics']['purls']) for r in rows
              for p in r.get('populations', []) if 'purls' in p.get('metrics', {})]
    if checks:
        scored = {cid for cid, _, m in checks if m['expected']}
        required = sum(m['required'] for _, _, m in checks)
        forbidden = sum(m['forbidden'] for _, _, m in checks)
        unscored = Counter()
        reasons = Counter()
        for _, family, m in checks:
            if m['unscored']:
                unscored[family] += m['unscored']
            reasons.update(d['reason'] for d in m['differences'])
        matched = sum(m['matched'] for _, _, m in checks)
        lines += ['## PURL checks (authored fixtures, Ravel JSON)', '',
                  f'Matched {matched}/{required + forbidden} PURL assertions across {len(scored)} cases '
                  f'({required} required PURLs and {forbidden} expected absences).',
                  'Checks use individual source records when the fixture defines them, and name/version pairs otherwise.']
        if reasons:
            lines.append('Mismatch reasons: ' + ', '.join(f'{k}={v}' for k, v in sorted(reasons.items())))
        if unscored:
            lines.append(f'Failed for lack of an expectation: {sum(unscored.values())} (' +
                         ', '.join(f'{k}: {v}' for k, v in sorted(unscored.items())) + ').')
        lines.append('')
    for metric, label in [('runtime_requirements', 'Ravel JSON'), ('cyclonedx_runtime_requirements', 'CycloneDX')]:
        scores = [p['metrics'][metric] for r in rows for p in r.get('populations', []) if metric in p.get('metrics', {})]
        if scores:
            matched = sum(m['matched'] for m in scores)
            expected = sum(m['expected'] for m in scores)
            exact = sum(not (m['missing'] or m['extra'] or m['unclassified_records']) for m in scores)
            lines.append(f'{label} runtime declarations: {exact}/{len(scores)} cases matched exactly '
                         f'and {matched}/{expected} expected records matched.')
    for metric, label in [('installed_runtimes', 'Ravel JSON'), ('cyclonedx_installed_runtimes', 'CycloneDX')]:
        installed = [p['metrics'][metric] for row in rows for p in row.get('populations', [])
                     if metric in p.get('metrics', {})]
        if installed:
            matched = sum(m['matched'] for m in installed)
            expected = sum(m['expected'] for m in installed)
            lines.append(f'{label} runtimes and toolchains in real images: {matched}/{expected} matched.')
    tool_metrics = {'java-compiler', 'dotnet-sdks', 'dotnet-frameworks'}
    for prefix, label in [('', 'Ravel JSON'), ('cyclonedx_', 'CycloneDX')]:
        selected = [p for row in rows for p in row.get('populations', [])
                    if set(p.get('metrics', {})) & {prefix + key for key in tool_metrics}]
        if selected:
            exact = sum(p['status'] == 'passed' for p in selected)
            lines.append(f'{label} compiler, SDK, and shared framework inventories: {exact}/{len(selected)} '
                         'matched exactly, including empty inventories.')
    for row in rows:
        for p in row.get('populations', []):
            if 'workload_images' in p.get('metrics', {}):
                m = p['metrics']['workload_images']
                lines.append(f"Kubernetes declarations matched {m['matched']}/{m['expected']} resolved image mappings. "
                             f"Extra mappings: {len(m['extra'])}.")
    if metadata.get('interrupted'):
        lines += ['The scan was interrupted. The table shows the last saved state for each case.', '']
    if setup_error:
        lines += ['Setup failed: '+cell(setup_error), '']
    lines += ['| Case | Category | Status | Name/version matches / Known | Scan time (s) |',
              '| --- | --- | --- | ---: | ---: |']
    for row in rows:
        recall = [p.get('metrics', {}).get('coordinate_recall') for p in row.get('populations', [])]
        recall = [r for r in recall if r]
        matching = str(sum(r['matched'] for r in recall))+' / '+str(sum(r['expected'] for r in recall)) if recall else 'Not scored'
        if not recall and any('empty_inventory' in p.get('metrics', {}) for p in row.get('populations', [])):
            matching = 'Empty inventory check'
        lines.append('| '+' | '.join(map(cell, [row['id'], row['category'], row['status'], matching,
                     row.get('scan', {}).get('seconds', '-')]))+' |')
    for row in rows:
        if row['status'] == 'passed':
            continue
        lines += ['', '## '+cell(row['id']), '']
        if row.get('error'):
            lines.append(cell(row['error']))
        issues = (row.get('coverage') or {}).get('issues', [])
        if issues:
            lines.append('- Ravel coverage issue: '+cell(sorted({issue['code'] for issue in issues})))
        for pop in row.get('populations', []):
            if pop['status'] == 'passed':
                continue
            lines.append('- '+cell(pop['id'])+': '+cell(pop['status']))
            if pop.get('unsupported'):
                lines.append('  - Unsupported: '+cell(pop['unsupported']))
            if pop.get('unclassified_components'):
                lines.append('  - Unclassified records in a closed population: '+cell(pop['unclassified_components']))
            for metric, detail in pop.get('metrics', {}).items():
                for key in ['differences', 'missing', 'extra', 'found', 'missing_origins', 'extra_origins', 'unlocated_components', 'unclassified_scopes', 'unclassified_replacements', 'unclassified_records']:
                    if detail.get(key):
                        lines.append('  - '+cell(metric)+' '+key+': '+cell(detail[key]))
        if row.get('scan', {}).get('exit'):
            lines.append(f"- Scan exit code: {row['scan']['exit']}. See the case's `scan.log` for details.")
    lines += ['', 'Cases that did not run, unsupported cases, setup or scan failures, and mismatches do not count as passes.',
              'Input archives are removed from temporary storage. The artifact retains SBOMs, logs, run settings, and this report.']
    temp = output/'report.md.tmp'
    temp.write_text('\n'.join(lines)+'\n')
    temp.replace(output/'report.md')


def runner_error(case, error):
    descriptor = case['descriptor']
    return {'id': descriptor['id'], 'category': descriptor['category'],
            'status': 'runner_error', 'error': type(error).__name__+': '+str(error)}


def scan_one(case, args, home):
    try:
        return run_case(case, args.ravel_image, home, args.timeout_seconds, args.image_policy)
    except Exception as error:
        return runner_error(case, error)


def run_parallel(selected, args, output, rows):
    # Each worker owns one directory. Only the coordinator updates the ordered
    # result list. A slow pull must not occupy a fixture worker.
    def worker(case):
        desc = case['descriptor']
        home = output/desc['id']
        checkpoint = home/'case-results.json'
        dump(checkpoint, {'id': desc['id'], 'category': desc['category'], 'status': 'running'})
        row = scan_one(case, args, home)
        dump(checkpoint, row)
        print(row['id']+': '+row['status'], flush=True)
        return row

    with ThreadPoolExecutor(max_workers=2) as images, ThreadPoolExecutor(max_workers=2) as fixtures:
        futures = []
        for case in selected:
            pool = images if case['descriptor']['category'] == 'observed-image' else fixtures
            futures.append(pool.submit(worker, case))
        for index, future in enumerate(futures):
            try:
                rows[index] = future.result()
            except Exception as error:
                # A checkpoint write can fail independently of the scan.
                rows[index] = runner_error(selected[index], error)
                print(rows[index]['id']+': runner_error', flush=True)


def recover_parallel(output):
    """Reconstruct an interrupted run from the initial selection and atomic checkpoints."""
    if not (output/'results.json').is_file():
        return
    saved = read_json(output/'results.json')
    if not saved['metadata'].get('parallel'):
        return
    rows = saved['cases']
    if not saved['states'].get('not_run'):
        # The final JSON can reach disk before the Markdown is replaced.
        write_reports(output, saved['metadata'], rows, setup_error=saved.get('setup_error'))
        return
    for index, row in enumerate(rows):
        path = safe_path(output, row['id']+'/case-results.json')
        if path.is_file():
            recorded = read_json(path)
            need(recorded['id'] == row['id'] and recorded['category'] == row['category'],
                 'checkpoint identity mismatch')
            rows[index] = recorded
    write_reports(output, dict(saved['metadata'], interrupted=True), rows, setup_error=saved.get('setup_error'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', required=True, type=Path)
    parser.add_argument('--corpus-commit', default=CORPUS_COMMIT)
    parser.add_argument('--ravel-image', required=True)
    parser.add_argument('--ravel-commit', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--suite', choices=['all', 'contracts', 'images', 'runtimes'], default='all')
    parser.add_argument('--case', dest='case_id', default='')
    parser.add_argument('--timeout-seconds', type=int, default=300)
    parser.add_argument('--parallel', action='store_true',
                        help='run up to two image cases and two authored cases concurrently')
    parser.add_argument('--image-policy', choices=['pull','cached'], default='pull',
                        help='cached is for explicit local replay; CI always pulls the recorded digest')
    args = parser.parse_args()
    corpus, output = args.corpus.resolve(), args.output.resolve()
    if output.is_relative_to(corpus) or corpus.is_relative_to(output):
        parser.error('output and corpus must not contain each other')
    if not 1 <= args.timeout_seconds <= 1800:
        parser.error('timeout must be between 1 and 1800 seconds')
    output.mkdir(parents=True, exist_ok=False)
    metadata = {'corpus_repository': 'Pirikara/sbom-benchmark', 'corpus_commit': args.corpus_commit,
                'ravel_commit': args.ravel_commit, 'ravel_image': args.ravel_image,
                'suite': args.suite, 'case_filter': args.case_id, 'scan_timeout_seconds': args.timeout_seconds,
                'image_policy': args.image_policy, 'parallel': args.parallel,
                'scanner_resources': {'cpus': 2, 'memory_swap_bytes': 1024**3,
                'GOMEMLIMIT': '256MiB', 'network': 'none'}, 'consumer_revision': os.environ.get('GITHUB_SHA')}
    rows = []
    try:
        need(re.fullmatch('[0-9a-f]{40}', args.corpus_commit), 'corpus commit must be a full immutable SHA')
        need(re.fullmatch('[0-9a-f]{40}', args.ravel_commit), 'Ravel source commit must be a full SHA')
        actual_commit = subprocess.check_output(['git','-C',str(corpus),'rev-parse','HEAD'], text=True, timeout=30).strip()
        need(actual_commit == args.corpus_commit, 'corpus checkout is not at the requested commit')
        need(subprocess.run(['git', '-C', str(corpus), 'diff', '--quiet', 'HEAD', '--'],
                            timeout=30).returncode == 0, 'corpus has modified tracked files')
        metadata['catalog_sha256'] = digest(corpus/'catalog.json')
        cases = load_corpus(corpus)
        selected = [c for c in cases if not args.case_id or c['descriptor']['id'] == args.case_id]
        if args.suite == 'runtimes':
            selected = [c for c in selected if 'runtime_requirements' in c['expected']]
        elif args.suite in {'contracts', 'images'}:
            category = 'observed-image' if args.suite == 'images' else 'authored-contract'
            selected = [c for c in selected if c['descriptor']['category'] == category]
        need(selected, 'no cases selected')
        inspect = subprocess.check_output(['docker','image','inspect',args.ravel_image], text=True, timeout=30)
        metadata['ravel_image_id'] = json.loads(inspect)[0]['Id']
        metadata['ravel_version'] = subprocess.check_output(['docker','run','--rm','--network','none','--read-only',
            '--memory','256m','--memory-swap','256m','--cpus','2',args.ravel_image,'version'], text=True, timeout=30).strip()
        rows = [{'id': c['descriptor']['id'], 'category': c['descriptor']['category'], 'status': 'not_run'} for c in selected]
        write_reports(output, metadata, rows)
        if args.parallel:
            run_parallel(selected, args, output, rows)
            write_reports(output, metadata, rows)
        else:
            for index, case in enumerate(selected):
                rows[index]['status'] = 'running'
                write_reports(output, metadata, rows)
                rows[index] = scan_one(case, args, output/rows[index]['id'])
                write_reports(output, metadata, rows)
                print(rows[index]['id']+': '+rows[index]['status'], flush=True)
        return 0 if all(r['status'] == 'passed' for r in rows) else 1
    except Exception as error:
        message = type(error).__name__+': '+str(error)
        write_reports(output, metadata, rows, setup_error=message)
        print(message, flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
