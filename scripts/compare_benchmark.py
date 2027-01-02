#!/usr/bin/env python3
"""Reproduce scoped coordinates, graph facts and source declarations for three producers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
import tempfile
import time
import tomllib
from urllib.parse import parse_qs, unquote
import uuid
import xml.etree.ElementTree as ET

import benchmark_corpus as corpus
from benchmark_origins import compare_origins

PLATFORM = 'linux/arm64'
TOOLS = ('ravel', 'syft', 'trivy')
TOOL_LABELS = dict(zip(TOOLS, ('Ravel', 'Syft', 'Trivy')))
SYFT_IMAGE = 'anchore/syft@sha256:b4f44300227f1b89572cfbf3acef26497085d5928b9604a634db683ab1c5a070'
TRIVY_IMAGE = 'aquasec/trivy@sha256:a4bff869dd4bc1594b33a0ace89c28b6ece891ace12dc150eadea325cbc16f4f'
JAVA_DB_REFERENCE = 'ghcr.io/aquasecurity/trivy-java-db@sha256:2a59c15ad540cf7ae6e0e1852609e12ae91a69fd57dccd638a854d35c2cd140d'
JAVA_DB_SHA256 = 'edcee0a5ddc6a69f398a22a9fc90efa461ddb43644dc60bad5dd7ee92d05db38'
CASES = (
    'conan-v1-host-build-contract', 'conan-v2-candidate-set-contract',
    'gradle-configurations-contract', 'pub-hosted-git-path-contract',
    'pub-legacy-hosted-contract', 'julia-v1-sources-contract',
    'julia-v2-uuid-dependencies-contract', 'mix-hex-git-contract',
    'cocoapods-subspec-sources-contract', 'rebar-v1.1-git-contract',
    'rebar-v1.2-git-subdir-contract', 'cabal-freeze-constraints-contract',
    'stack-completed-hackage-contract', 'jar-bundled-inventory-contract',
    'war-provided-inventory-contract', 'wheel-artifact-identity-contract',
    'nuget-artifact-identity-contract', 'deb-artifact-epoch-contract',
    'rpm-artifact-epoch-contract', 'rpm-sqlite-capability-contract',
)
SYFT_TYPES = {'github-action': 'github-actions', 'github-action-workflow': 'github-actions',
              'wordpress-plugin': 'wordpress', 'java-archive': 'maven', 'npm': 'npm', 'gem': 'gem', 'rust-crate': 'cargo',
              'go-module': 'golang', 'php-composer': 'composer', 'php-pear': 'pear', 'php-pecl': 'pear', 'swift': 'swift',
              'apk': 'apk', 'r-package': 'r', 'conda': 'conda', 'dart-pub': 'pub', 'hex': 'hex',
              'hackage': 'hackage', 'rpm': 'rpm', 'deb': 'deb', 'conan': 'conan',
              'python': 'pypi', 'dotnet': 'nuget', 'cocoapods': 'cocoapods', 'julia': 'julia'}
UNSCORED = ['package_lifecycle', 'source_records', 'record_dependencies', 'root_dependencies', 'configuration_memberships',
            'purls', 'hashes', 'placements', 'runtime_activation', 'runtime_requirements']
COORDINATE_UNSCORED = UNSCORED+['dependency_edges','declared_origins','recorded_origins','go_replacements']


def purl(value):
    if not isinstance(value, str) or not value.startswith('pkg:'):
        return None, None, {}
    main, _, query = value[4:].split('#', 1)[0].partition('?')
    family, slash, name = main.partition('/')
    if not slash or not family or not name:
        return None, None, {}
    if '@' in name[1:]:
        name = name.rsplit('@', 1)[0]
    return family, unquote(name), parse_qs(query)


def identity(family, name, version, locator='', epoch=None, release=None):
    pf, pn, qualifiers = purl(locator)
    if pf == family and pn and family in {'maven', 'npm', 'hex', 'hackage'}:
        name = pn.replace('/', ':', 1) if family == 'maven' else pn
    if family in {'rpm', 'deb'}:
        if release and not (version or '').endswith('-'+release):
            version = (version or '')+'-'+release
        epoch = epoch or (qualifiers.get('epoch') or [None])[0]
        if epoch and str(epoch) != '0' and ':' not in (version or ''):
            version = str(epoch)+':'+(version or '')
    return corpus.normalize(name, version, family)


def record(identifier, family, name, version, role='package', evidence=None):
    return {'id': identifier, 'ecosystem': 'r' if family == 'cran' else family,
            'name': name, 'version': version, 'role': role, 'evidence': evidence or {}}


def uv_project_roots(case):
    """Read explicit local roots from hashed inputs, never expected identities."""
    target = case.get('descriptor', {}).get('target', {})
    if not case.get('home') or target.get('layout') != 'project':
        return set()
    roots = set()
    for ref in target.get('files', []):
        if Path(ref['path']).name != 'uv.lock':
            continue
        path = corpus.checked_file(case['home'], ref)
        relative = Path(ref['path']).relative_to(target['directory']).as_posix()
        for package in tomllib.loads(path.read_text()).get('package', []):
            source = package.get('source', {})
            if source.get('virtual') == '.' or source.get('editable') == '.':
                name, version = corpus.normalize(package['name'], package.get('version'), 'pypi')
                roots.add((relative, name, version))
    return roots


def node_project_roots(case):
    """Hash-verified root/member manifests; no expected identities or glob expansion."""
    target=case.get('descriptor',{}).get('target',{})
    if not case.get('home') or target.get('layout')!='project':return set()
    files={Path(r['path']):r for r in target.get('files',[])};roots=set()
    for lock,ref in files.items():
        if lock.name!='yarn.lock' or 'node_modules' in lock.parts:continue
        corpus.checked_file(case['home'],ref)
        manifest=lock.parent/'package.json'
        if manifest not in files:continue
        root=corpus.read_json(corpus.checked_file(case['home'],files[manifest]))
        projects=[root];patterns=root.get('workspaces',[])
        if isinstance(patterns,dict):patterns=patterns.get('packages',[])
        if isinstance(patterns,list):
            for path,mref in files.items():
                if path.name!='package.json' or path==manifest or not path.is_relative_to(lock.parent) or 'node_modules' in path.parts:continue
                parts=path.parent.relative_to(lock.parent).parts
                # Literal members and segment-local '*' only. Complex membership
                # needs a separate input proof, not a guessed project role.
                if any(isinstance(pattern,str) and '**' not in pattern and
                       len(bits:=pattern.split('/'))==len(parts) and all(
                       re.fullmatch(re.escape(bit).replace(r'\*','[^/]*'),part) for bit,part in zip(bits,parts))
                       for pattern in patterns):
                    projects.append(corpus.read_json(corpus.checked_file(case['home'],mref)))
        relative = lock.relative_to(target['directory']).as_posix()
        for m in projects:
            if not isinstance(m.get('name'), str) or not m['name']:
                continue
            if isinstance(m.get('version'), str) and m['version']:
                roots.add((relative, m['name'], m['version']))
            elif m is root and 'version' not in m:
                roots.add((relative, m['name'], None))
    return roots


def maven_unknown_versions(case):
    """Narrow proof for a native UNKNOWN sentinel, without treating literal UNKNOWN as missing."""
    target=case.get('descriptor',{}).get('target',{})
    if not case.get('home') or target.get('layout')!='project': return set()
    unknown=set();ns={'m':'http://maven.apache.org/POM/4.0.0'}
    for ref in target.get('files',[]):
        if Path(ref['path']).name!='pom.xml': continue
        path=corpus.checked_file(case['home'],ref);root=ET.fromstring(path.read_bytes())
        # Namespace-free POMs are accepted by Maven too.
        prefix='m:' if root.tag.startswith('{'+ns['m']+'}') else ''
        def rows(route):return root.findall('/'.join(prefix+x for x in route.split('/')),ns)
        def value(node,name):return (node.findtext(prefix+name,default='',namespaces=ns) or '').strip()
        managed={(value(d,'groupId'),value(d,'artifactId')) for d in rows('dependencyManagement/dependencies/dependency')}
        relative=Path(ref['path']).relative_to(target['directory']).as_posix()
        for dep in rows('dependencies/dependency'):
            group,artifact=value(dep,'groupId'),value(dep,'artifactId')
            if group and artifact and '$' not in group+artifact and not value(dep,'version') and (group,artifact) not in managed:
                unknown.add((relative,group+':'+artifact))
    return unknown


def versionless_lock_entries(case):
    """Prove a missing release for a unique named pin, independently of expected answers."""
    target = case.get('descriptor', {}).get('target', {})
    if not case.get('home') or target.get('layout') != 'project':
        return set()
    proof = set()
    for ref in target.get('files', []):
        path = Path(ref['path'])
        if path.name not in {'Package.resolved', 'Pipfile.lock'}:
            continue
        lock = corpus.read_json(corpus.checked_file(case['home'], ref))
        relative = path.relative_to(target['directory']).as_posix()
        candidates = {}
        if path.name == 'Package.resolved':
            family = 'swift'
            for pin in lock.get('object', lock).get('pins', []):
                name = pin.get('identity') or pin.get('package')
                state = pin.get('state', {})
                if name:
                    key, _ = corpus.normalize(name, None, family)
                    candidates.setdefault(key, []).append((state.get('version') is None, state.get('revision')))
        else:
            family = 'pypi'
            for group, items in lock.items():
                if group == '_meta' or not isinstance(items, dict):
                    continue
                for name, item in items.items():
                    is_reference = isinstance(item, dict) and any(item.get(k) for k in ('git', 'file', 'path'))
                    key, _ = corpus.normalize(name, None, family)
                    candidates.setdefault(key, []).append((is_reference and item.get('version') is None, None))
        for name, values in candidates.items():
            if name and len(values) == 1:
                omitted, revision = values[0]
                if omitted and (family != 'swift' or revision):
                    proof.add((relative, family, name, revision))
    return proof


def cargo_project_roots(case):
    """Prove local project coordinates from hashed lock + literal member manifests."""
    target=case.get('descriptor',{}).get('target',{})
    if not case.get('home') or target.get('layout')!='project':return set()
    files={ref['path']:ref for ref in target.get('files',[])};roots=set()
    for name,ref in files.items():
        path=Path(name)
        if path.name!='Cargo.lock':continue
        manifest=path.with_name('Cargo.toml')
        if manifest.as_posix() not in files:continue
        root=tomllib.loads(corpus.checked_file(case['home'],files[manifest.as_posix()]).read_text())
        manifests=[root]
        for member in root.get('workspace',{}).get('members',[]):
            if not isinstance(member,str) or Path(member).is_absolute() or '..' in Path(member).parts or any(x in member for x in '*?['):continue
            exclusions=root.get('workspace',{}).get('exclude',[])
            if any(not isinstance(e,str) or any(x in e for x in '*?[') or Path(e)==Path(member) for e in exclusions):continue
            location=(manifest.parent/member/'Cargo.toml').as_posix()
            if location in files:
                manifests.append(tomllib.loads(corpus.checked_file(case['home'],files[location]).read_text()))
        projects={corpus.normalize(m['package']['name'],m['package']['version'],'cargo') for m in manifests
                  if isinstance(m.get('package',{}).get('name'),str) and isinstance(m.get('package',{}).get('version'),str)}
        lock=tomllib.loads(corpus.checked_file(case['home'],ref).read_text())
        relative=path.relative_to(target['directory']).as_posix()
        for package in lock.get('package',[]):
            coordinate=corpus.normalize(package.get('name',''),package.get('version'),'cargo')
            if not package.get('source') and coordinate in projects:roots.add((relative,*coordinate))
    return roots


def cargo_virtual_workspace_paths(case):
    """Identify package-less workspace manifests from hash-checked adjacent inputs."""
    target=case.get('descriptor',{}).get('target',{})
    if not case.get('home') or target.get('layout')!='project':return set()
    files={ref['path']:ref for ref in target.get('files',[])};paths=set()
    for name in files:
        lock=Path(name)
        manifest=lock.with_name('Cargo.toml').as_posix()
        if lock.name!='Cargo.lock' or manifest not in files:continue
        data=tomllib.loads(corpus.checked_file(case['home'],files[manifest]).read_text())
        if 'workspace' in data and not data.get('package',{}).get('name'):
            paths.add(lock.relative_to(target['directory']).as_posix())
    return paths


def classify_trivy_virtual_workspaces(records,graph,project_roots,virtual_paths,notes):
    """Recognize the anonymous Cargo scope only with input and native graph proof.

    Trivy v0.77.0 adds a nameless root, whose PkgID is a manifest hash, for a
    package-less workspace. It is serialized as a library. Neither an empty
    identity nor being the only child is sufficient on its own.
    """
    by_id={r['id']:r for r in records}
    for scope in records:
        if scope['role']!='scope' or scope['name'] not in virtual_paths:continue
        props=scope['evidence'].get('properties',[])
        if not any(p.get('name')=='aquasecurity:trivy:Type' and p.get('value')=='cargo' for p in props):continue
        children=graph.get(scope['id'],[])
        if len(children)!=1:continue
        root=by_id.get(children[0])
        if not root or root['role']!='package' or root['name'] or root['version'] or root['ecosystem'] is not None:continue
        props={p.get('name'):p.get('value') for p in root['evidence'].get('properties',[])}
        if props.get('aquasecurity:trivy:PkgType')!='cargo' or not re.fullmatch('[0-9a-f]{1,16}',props.get('aquasecurity:trivy:PkgID','')):continue
        expected={(n,v) for path,n,v in project_roots if path==scope['name']}
        member_ids=graph.get(root['id'],[]);actual=set()
        for member_id in member_ids:
            member=by_id.get(member_id)
            if not member or member['ecosystem']!='cargo' or scope['name'] not in member['evidence'].get('input_paths',[]):break
            actual.add(corpus.normalize(member['name'],member['version'],'cargo'))
        else:
            if expected and actual==expected and len(member_ids)==len(expected):
                root['role']='scope'
                root['evidence']['role_basis']='Trivy anonymous virtual-workspace root: hashed manifest and complete member links'
                notes.append('Anonymous Cargo workspace node classified as scope from hashed input and native member links')


def bundler_releases(case):
    """Only split a platform suffix proven by the sole input lock and exact spec."""
    files = case.get('descriptor', {}).get('target', {}).get('files', [])
    if len(files) != 1 or Path(files[0]['path']).name != 'Gemfile.lock' or not case.get('home'):
        return {}
    lock = corpus.checked_file(case['home'], files[0]).read_text()
    section = None
    platforms, specs = set(), set()
    for line in lock.splitlines():
        if line and not line.startswith(' '):
            section = line
        elif section == 'PLATFORMS' and re.fullmatch(r'  (?:java|[A-Za-z0-9_]+-[A-Za-z0-9_.-]+)', line):
            platforms.add(line.strip())
        elif section in {'GEM', 'GIT', 'PATH'}:
            match = re.fullmatch(r'    ([\w.-]+) \(([^ ()]+)\)', line)
            if match:
                specs.add(match.groups())
    releases = {}
    for name, version in specs:
        candidates = {version.removesuffix('-'+platform) for platform in platforms
                      if version.endswith('-'+platform)}
        if len(candidates) == 1:
            release = candidates.pop()
            if re.fullmatch(r'\d+(?:\.[A-Za-z0-9]+)*', release):
                releases[name, version] = release
    return releases


def npm_lock_roots(case):
    """Proof for a root also emitted as a package by a lockfile reader."""
    target = case.get('descriptor', {}).get('target', {})
    roots = set()
    for ref in target.get('files', []):
        path = Path(ref['path'])
        if path.name not in {'package-lock.json', 'npm-shrinkwrap.json'} or not case.get('home'):
            continue
        lock = corpus.read_json(corpus.checked_file(case['home'], ref))
        packages = lock.get('packages', {})
        root = packages.get('', {})
        name, version = root.get('name'), root.get('version')
        if not name or not version:
            continue
        # A real dependency with this name must remain visible, including aliases.
        if any(loc and (item.get('name') == name or loc.endswith('node_modules/'+name))
               for loc, item in packages.items()):
            continue
        roots.add((path.relative_to(target['directory']).as_posix(), name, version))
    return roots


def compare_coordinates(records, pop, notes=(), project_roots=(), releases=None):
    """All producers use this projection; expected names never select records.

    Package lifecycle is retained as source evidence but is not filtered here.
    Only a declared-project population selects project identities instead of packages.
    """
    records, notes = copy.deepcopy(records), list(notes)
    for r in list(records):
        if (pop['lifecycle'] == 'declared' and r['ecosystem'] == 'nuget'
                and r['role'] == 'package' and r.get('version')):
            # A producer may preserve the literal exact pin. Never reduce
            # intervals, floating requirements or property expressions to pins.
            pin = re.fullmatch(r'\[\s*([0-9]+(?:\.[0-9]+){0,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*\]', r['version'])
            if pin:
                r['evidence']['reported_version'] = r['version']
                notes.append(f"NuGet exact pin: {r['name']} {r['version']} -> {pin[1]}")
                r['version'] = pin[1]
        if releases and r['ecosystem'] == 'gem' and r['role'] == 'package':
            release = releases.get((r['name'], r['version']))
            if release:
                r['evidence']['reported_version'] = r['version']
                notes.append(f"Gemfile.lock platform suffix: {r['name']} {r['version']} -> {release}")
                r['version'] = release
        if r['ecosystem'] not in {'pypi', 'cargo', 'npm'} or r['role'] != 'package':
            continue
        paths = {p.lstrip('/') for p in r['evidence'].get('input_paths', [])}
        name, version = corpus.normalize(r['name'], r['version'], r['ecosystem'])
        matches = {p for p in paths if (p, name, version) in project_roots}
        if matches:
            root = r if matches == paths else copy.deepcopy(r)
            root['role'] = 'project'
            basis = {'pypi': 'uv editable/virtual dot root',
                     'cargo': 'Cargo source-less lock record and project manifest',
                     'npm': 'npm lock root'}[r['ecosystem']]
            root['evidence']['role_basis'] = 'explicit '+basis+' in hashed input'
            if root is not r:
                records.append(root)
            notes.append('Explicit '+basis+' classified from input path and coordinate: '+name)
    wanted_role = 'project' if pop['lifecycle'] == 'declared-project' else 'package'
    selected, unknown, outside = [], [], []
    for index, record in enumerate(records):
        if record['role'] != wanted_role:
            outside.append(index)
        elif record['ecosystem'] is None or not record['name']:
            unknown.append(record)
        elif record['ecosystem'] != pop['ecosystem']:
            outside.append(index)
        else:
            selected.append(record)
    actual = {corpus.normalize(r['name'], r['version'], pop['ecosystem']) for r in selected}
    expected = {corpus.normalize(p['name'], p['version'], pop['ecosystem']) for p in pop['packages']}
    missing, extra = expected-actual, actual-expected
    state = 'scope_unresolved' if unknown else 'mismatch' if missing or extra else 'exact'
    return {'coordinate_state': state, 'matched': len(actual & expected),
            'expected': len(expected), 'emitted': len(actual),
            'missing': corpus.sorted_values(missing), 'extra': corpus.sorted_values(extra),
            'unclassified': unknown, 'out_of_scope': outside, 'normalization_notes': list(notes),
            'unscored': COORDINATE_UNSCORED, 'records': records,
            'difference_status': 'provisional' if unknown else 'final',
            'projection': 'project identity' if wanted_role == 'project' else 'whole-fixture package coordinates; lifecycle unscored'}


def adapt_syft(doc, pop, project_roots=(), unknown_versions=(), releases=None, versionless=()):
    corpus.need(isinstance(doc, dict) and isinstance(doc.get('artifacts'), list)
                and doc.get('schema', {}).get('version') == '16.1.13', 'unsupported Syft JSON schema')
    records, notes = [], []
    for item in doc['artifacts']:
        family = purl(item.get('purl', ''))[0]
        if family not in corpus.FAMILIES | {'cran'}:
            family = SYFT_TYPES.get(item.get('type'))
        version, meta = item.get('version'), item.get('metadata') or {}
        if (version == 'UNKNOWN' and item.get('foundBy') == 'erlang-rebar-lock-cataloger'
                and meta.get('version') in {'', None, 'UNKNOWN'}):
            version = None
            notes.append('Rebar UNKNOWN sentinel with missing metadata version -> unknown')
        if (version == 'UNKNOWN' and item.get('foundBy') == 'ruby-gemspec-cataloger'
                and meta.get('version') in {'', None}):
            version = None
            notes.append('Gemspec UNKNOWN sentinel with missing metadata version -> unknown')
        name, version = identity(family, item['name'], version, item.get('purl', ''),
                                 meta.get('epoch'), meta.get('release'))
        paths={loc['path'].lstrip('/') for loc in item.get('locations',[]) if loc.get('path')}
        reader = (family, item.get('foundBy'), item.get('metadataType'))
        revision = meta.get('revision') if family == 'swift' else None
        locator = (item.get('purl') or '').split('?', 1)[0].split('#', 1)[0]
        if (version == 'UNKNOWN' and paths and reader in {
                ('swift', 'swift-package-manager-cataloger', 'swift-package-manager-lock-entry'),
                ('pypi', 'python-package-cataloger', 'python-pipfile-lock-entry')}
                and locator.startswith('pkg:'+family+'/') and '@' not in locator
                and all((path, family, name, revision) in versionless for path in paths)):
            version = None
            notes.append('Syft UNKNOWN sentinel: unversioned PURL and verified lock entry: '+name)
        if (version=='UNKNOWN' and item.get('foundBy')=='java-pom-cataloger'
                and isinstance(meta.get('pomProperties'),dict) and not meta['pomProperties'].get('version')
                and paths and all((path,name) in unknown_versions for path in paths)):
            version=None
            notes.append('Syft POM UNKNOWN sentinel: hashed inputs omit a version and matching local management: '+name)
        installed_gemspec = any('/specifications/' in '/'+loc.get('path', '').lstrip('/')
                                for loc in item.get('locations', []))
        role = 'project' if item.get('foundBy') == 'ruby-gemspec-cataloger' and not installed_gemspec else 'package'
        if item.get('foundBy') == 'java-pom-cataloger' and meta.get('pomProject'):
            role = 'project'
        if (item.get('foundBy') == 'javascript-package-cataloger' and any(
                '/node_modules/' not in '/'+loc.get('path', '').lstrip('/') for loc in item.get('locations', []))):
            role = 'project'
        if item.get('metadataType')=='javascript-yarn-lock-entry' and isinstance(meta.get('resolved'),str) and meta['resolved'].startswith(name+'@workspace:'):
            role='project'
        if item.get('metadataType')=='dotnet-packages-lock-entry' and str(meta.get('type','')).lower()=='project':
            role='project'
        records.append(record(item.get('id'), family, name, version, role,
                              {k: item.get(k) for k in ['type', 'foundBy', 'locations', 'metadataType']}))
        if version is None and item.get('version') == 'UNKNOWN':
            records[-1]['evidence']['reported_version'] = 'UNKNOWN'
        records[-1]['evidence']['input_paths'] = [loc['path'] for loc in item.get('locations', []) if loc.get('path')]
    projects = {(r['ecosystem'], r['name'], r['version'], str(Path(loc['path']).parent))
                for r in records if r['role'] == 'project'
                for loc in (r['evidence'].get('locations') or [])}
    for item, r in zip(doc['artifacts'], records):
        if (item.get('metadataType') == 'javascript-npm-package-lock-entry'
                and not (item.get('metadata') or {}).get('resolved')
                and any((r['ecosystem'], r['name'], r['version'], str(Path(loc['path']).parent)) in projects
                        for loc in item.get('locations', []))):
            r['role'] = 'project'
    return compare_coordinates(records, pop, notes, project_roots, releases)


def adapt_trivy(doc, pop, project_roots=(),virtual_workspaces=(),node_roots=(), releases=None):
    corpus.need(isinstance(doc, dict) and doc.get('bomFormat') == 'CycloneDX'
                and doc.get('specVersion') == '1.7', 'unsupported Trivy CycloneDX schema')
    corpus.need(isinstance(doc.get('components', []), list), 'invalid CycloneDX components')
    records, notes = [], []

    def visit(items, depth=0):
        corpus.need(isinstance(items, list) and depth <= 32 and len(items) <= 100000,
                    'invalid component hierarchy')
        for item in items:
            corpus.need(isinstance(item, dict), 'invalid component record')
            props = {p['name']: p.get('value') for p in item.get('properties', [])}
            scope_node = (item.get('type') == 'application' and not item.get('purl')
                          and not item.get('version') and props.get('aquasecurity:trivy:Class') == 'lang-pkgs'
                          and props.get('aquasecurity:trivy:Type')
                          and not props.get('aquasecurity:trivy:PkgID')
                          and not props.get('aquasecurity:trivy:PkgType'))
            role = 'scope' if scope_node or item.get('type') in {'operating-system', 'file', 'device'} else 'package'
            if scope_node:
                notes.append('Trivy language-result scope node excluded: '+item.get('name', ''))
            family = None
            if role == 'package':
                family = purl(item.get('purl', ''))[0]
                if family not in corpus.FAMILIES | {'cran'}:
                    family = None
                if family is None and props.get('aquasecurity:trivy:PkgType') == 'swift':
                    family = 'swift'
                if family is None and any(p.get('name') == 'aquasecurity:trivy:SourcedDigest'
                                          and re.fullmatch(r'rpm-sigmd5:md5:[0-9a-f]{32}', p.get('value', ''))
                                          for p in item.get('properties', [])):
                    family = 'rpm'
                    notes.append('RPM classification from explicit Trivy rpm-sigmd5 source: '+item['name'])
            name, version = identity(family, item.get('name', ''), item.get('version'), item.get('purl', ''))
            records.append(record(item.get('bom-ref'), family, name, version, role,
                                  {'type': item.get('type'), 'properties': item.get('properties', [])}))
            visit(item.get('components', []), depth+1)

    visit(doc.get('components', []))
    # Trivy POM/go.mod result scopes point to the project node, not directly to dependencies.
    # This follows emitted graph structure; it never compares names to an expectation.
    graph = {d['ref']: d.get('dependsOn', []) for d in doc.get('dependencies', [])}
    # uv CycloneDX does not distinguish local roots from external libraries.
    # Preserve each result path so the common input-based rule can do so.
    for scope in [r for r in records if r['role'] == 'scope' and any(
            p.get('name') == 'aquasecurity:trivy:Type' and p.get('value') in {'uv', 'cargo', 'npm'}
            for p in r['evidence'].get('properties', []))]:
        seen, pending = set(), [scope['id']]
        while pending:
            node = pending.pop()
            if node in seen:
                continue
            seen.add(node)
            pending.extend(graph.get(node, []))
        for r in records:
            if r['id'] in seen and r['role'] == 'package':
                r['evidence'].setdefault('input_paths', []).append(scope['name'])
    classify_trivy_virtual_workspaces(records,graph,project_roots,virtual_workspaces,notes)
    by_id={r['id']:r for r in records}
    for scope in [r for r in records if r['role']=='scope' and any(
            p.get('name')=='aquasecurity:trivy:Type' and p.get('value')=='yarn'
            for p in r['evidence'].get('properties',[]))]:
        pending=list(graph.get(scope['id'],[]));seen=set()
        while pending:
            child=pending.pop()
            if child in seen:continue
            seen.add(child);r=by_id.get(child)
            lock_path = scope['name'].lstrip('/')
            if r and r['ecosystem']=='npm' and (lock_path,r['name'],r['version']) in node_roots:
                if r['version'] is None:
                    # A name alone cannot distinguish a versionless package
                    # from the project. Require a single direct scope child
                    # explicitly identified as the adjacent root manifest.
                    props = {p['name']: p.get('value') for p in r['evidence']['properties']}
                    if (graph.get(scope['id']) != [child]
                            or props.get('aquasecurity:trivy:PkgType') != 'yarn'
                            or props.get('aquasecurity:trivy:PkgID') != str(Path(lock_path).with_name('package.json'))):
                        continue
                r['role']='project'
                r['evidence']['role_basis']='Yarn scope/local-project path and hash-verified root/workspace manifest'
                notes.append('Yarn project classified from local-project graph and hashed manifest: '+r['name'])
                pending.extend(graph.get(child,[]))
    project_ids = {child for r in records if r['role'] == 'scope'
                   and any(p.get('name') == 'aquasecurity:trivy:Type' and p.get('value') in {'pom', 'gomod'}
                           for p in r['evidence'].get('properties', []))
                   and len(graph.get(r['id'], [])) == 1
                   for child in graph.get(r['id'], [])}
    for r in records:
        if r['id'] in project_ids:
            r['role'] = 'project'
        if r['ecosystem'] == 'golang' and r['name'] == 'stdlib':
            r['role'] = 'runtime'
    return compare_coordinates(records, pop, notes, project_roots, releases)


def adapt_ravel(doc, case, project_roots=(), releases=None):
    corpus.need(isinstance(doc, dict) and doc.get('schemaVersion') == '0.1'
                and isinstance(doc.get('components'), list) and isinstance(doc.get('edges'), list),
                'unsupported Ravel schema')
    pop = case['expected']['populations'][0]
    records = []
    local_dependencies = corpus.npm_dependency_applications(doc)
    project_ids={e.get('to') for e in doc['edges'] if e.get('kind') in {'project','module'}}
    for item in doc['components']:
        artifact = any(e.get('collector') in corpus.ARTIFACTS for e in item.get('evidence', []))
        kind = item.get('kind')
        role = ('package' if kind in {'package', 'module'} or artifact and kind in {'application', 'file'}
                else 'runtime' if kind == 'runtime' else 'scope')
        if kind=='application' and not artifact and item.get('id') in project_ids:
            role='project'
        if kind=='application' and any(e.get('collector') in {'nuget-lock','nuget-assets','yarn-workspace-manifest','yarn-berry'} for e in item.get('evidence',[])):
            role='project'
        if any(e.get('collector') == 'ruby-gemspec' for e in item.get('evidence', [])):
            role = 'project'
        elif kind == 'application' and not artifact and any(
                e.get('method') in {'manifest-analysis', 'source-analysis','manifest-declaration'} for e in item.get('evidence', [])):
            role = 'project'
        if pop['lifecycle'] != 'declared-project' and item.get('id') in local_dependencies:
            role = 'package'
        family = corpus.family_of(item)
        name, version = identity(family, item.get('name', ''), item.get('version'), item.get('purl', ''))
        records.append(record(item.get('id'), family, name, version, role,
                              {'kind': kind, 'evidence': item.get('evidence', [])}))
        records[-1]['evidence']['input_paths'] = [e['inputPath'].lstrip('/').removeprefix('input/')
                                                 for e in item.get('evidence', []) if e.get('inputPath')]
    root = doc.get('root')
    if root and root.get('evidence', {}).get('method') in {'declared','manifest-declaration'}:
        # The native root carries a manager rather than a PURL; collector evidence identifies its ecosystem.
        family = corpus.family_of({'evidence': [root.get('evidence', {})]})
        records.append(record('@document-root', family, root['name'], root.get('version'), 'project', root.get('evidence')))
    result = compare_coordinates(records, pop, project_roots=project_roots, releases=releases)
    # This is an audit only. It cannot replace the common primary projection.
    scoped = copy.deepcopy(case)
    scoped['expected'].pop('runtime_requirements', None)
    empty = not pop['packages']
    scoped['expected']['populations'][0]['metrics'] = ['empty_inventory'] if empty else ['coordinate_recall', 'coordinate_precision']
    native = corpus.score_document(doc, scoped)[0]
    missing = [] if empty else native['metrics']['coordinate_recall']['missing']
    extra = native['metrics']['empty_inventory']['extra'] if empty else native['metrics']['coordinate_precision']['extra']
    result['native_lifecycle_audit'] = {
        'status': native['status'], 'missing': missing, 'extra': extra,
        'differs': missing != result['missing'] or extra != result['extra']}
    return result


def compare_relations(tool, doc, records, pop):
    """Secondary coordinate-level relations; activation and named scopes are unscored."""
    requested = []
    if 'dependency_edges' in pop['metrics']: requested.append('dependency_edges')
    if 'root_dependencies' in pop['metrics']: requested.append('root_targets')
    if not requested: return {}
    field = {'ravel':'edges','syft':'artifactRelationships','trivy':'dependencies'}[tool]
    if field not in doc:
        return {m:{'state':'unsupported','reason':'native relationship field absent'} for m in requested}
    by_id, ambiguous = {}, set()
    for r in records:
        if r['id'] in by_id and r['role'] != by_id[r['id']]['role']: ambiguous.add(r['id'])
        by_id[r['id']] = r
    if tool == 'ravel': by_id.setdefault('root', {'role':'project','ecosystem':pop['ecosystem']})
    graph = []
    if tool == 'ravel':
        graph = [(e.get('from'),e.get('to')) for e in doc[field] if e.get('kind') in {'depends_on','requires','direct','direct_dev'}]
        graph += [(e.get('from'),e.get('to')) for e in doc[field] if e.get('kind')=='optional'
                  and (pop['ecosystem']=='npm' or by_id.get(e.get('from'),{}).get('role')=='project')]
    elif tool == 'syft':
        graph = [(e.get('child'),e.get('parent')) for e in doc[field] if e.get('type')=='dependency-of']
        # NuGet lock records explicitly retain Direct even without an emitted
        # outer project artifact. Preserve that potential target information.
        by_id['@nuget-lock-root']={'role':'project','ecosystem':'nuget'}
        graph += [('@nuget-lock-root',a.get('id')) for a in doc.get('artifacts',[])
                  if a.get('metadataType')=='dotnet-packages-lock-entry'
                  and str((a.get('metadata') or {}).get('type','')).lower()=='direct']
    else:
        graph = [(e.get('ref'),target) for e in doc[field] for target in e.get('dependsOn',[])]
        # Trivy serializes both file containment and dependency links in
        # dependsOn. A language-result scope alone cannot prove directness.
    scope_links = set()
    actual, targets, unresolved = set(), set(), []
    family=pop['ecosystem']
    def package(r):return r and r['role']=='package' and r['ecosystem']==family and r.get('name')
    def coord(r):return corpus.normalize(r['name'],r['version'],family)
    for source,target in graph:
        a,b=by_id.get(source),by_id.get(target)
        if source in ambiguous or target in ambiguous or (not a and package(b)) or (not b and package(a)):
            unresolved.append({'from':source,'to':target});continue
        if a and a['role'] == 'scope' and package(b):
            scope_links.add(coord(b))
        if package(a) and package(b):actual.add((coord(a),coord(b)))
        if a and a['role']=='project' and package(b):targets.add(coord(b))
    gold={p['id']:corpus.normalize(p['name'],p['version'],family) for p in pop['packages']}
    expected={'dependency_edges':{(gold[e['from']],gold[e['to']]) for e in pop.get('dependencies',[])},
              'root_targets':{gold[e['to']] for e in pop.get('root_dependencies',[])}}
    observed={'dependency_edges':actual,'root_targets':targets}
    result={}
    unknown=[r for r in records if r['role']=='package' and (r['ecosystem'] is None or not r.get('name'))]
    for metric in requested:
        want,got=expected[metric],observed[metric]
        result[metric]={'state':'scope_unresolved' if unresolved or unknown else 'mismatch' if want!=got else 'exact',
            'expected':len(want),'matched':len(want & got),'missing':corpus.sorted_values(want-got),
            'extra':corpus.sorted_values(got-want),'unresolved_edges':unresolved,
            'unscored':['named_root_scopes','condition_equivalence','runtime_activation','occurrence_graph']}
        if metric == 'root_targets' and scope_links:
            result[metric]['scope_links'] = corpus.sorted_values(scope_links)
            if scope_links - targets:
                result[metric].update(state='scope_unresolved',
                                      reason='file containment does not establish direct dependencies')
    return result


def adapt_output(tool, doc, case):
    """Score every population independently; preserve one-population output compatibility."""
    populations = []
    project_roots = uv_project_roots(case) | cargo_project_roots(case) | npm_lock_roots(case)
    releases = bundler_releases(case)
    virtual_workspaces=cargo_virtual_workspace_paths(case)
    unknown_versions=maven_unknown_versions(case)
    versionless = versionless_lock_entries(case) if tool == 'syft' else set()
    node_roots=node_project_roots(case)
    for pop in case['expected']['populations']:
        scoped = {**case, 'expected': {**case['expected'], 'populations': [pop]}}
        coordinates = (adapt_ravel(doc, scoped, project_roots, releases) if tool == 'ravel' else
                       adapt_syft(doc, pop, project_roots, unknown_versions, releases, versionless) if tool == 'syft' else adapt_trivy(doc, pop, project_roots, virtual_workspaces, node_roots, releases))
        relations = compare_relations(tool, doc, coordinates['records'], pop)
        origins = compare_origins(tool, doc, coordinates['records'], pop)
        # An absent component cannot demonstrate that it has no edges or origins.
        if coordinates['missing']:
            for detail in [*relations.values(), *origins.values()]:
                if detail['state'] == 'exact' and detail.get('expected') == 0:
                    detail.update(state='scope_unresolved',
                                  reason='empty assertion with missing package coordinates')
        populations.append({'id': pop['id'], 'ecosystem': pop['ecosystem'], 'lifecycle': pop['lifecycle'],
                            'coordinates': coordinates, 'relations': relations, 'origins': origins})
    if len(populations) == 1:
        return populations[0]['coordinates'], populations
    details = [p['coordinates'] for p in populations]
    def qualified(field):
        return [{'population': p['id'], 'ecosystem': p['ecosystem'], 'value': value}
                for p in populations for value in p['coordinates'][field]]
    unknown = qualified('unclassified')
    missing, extra = qualified('missing'), qualified('extra')
    summary = {'coordinate_state': 'scope_unresolved' if unknown else 'mismatch' if missing or extra else 'exact',
               'expected': sum(c['expected'] for c in details), 'matched': sum(c['matched'] for c in details),
               'emitted': sum(c['emitted'] for c in details), 'missing': missing, 'extra': extra,
               'unclassified': unknown, 'unscored': COORDINATE_UNSCORED, 'difference_status': 'provisional' if unknown else 'final',
               'records': details[0]['records'], 'projection': 'sum of separately scoped population coordinates',
               'normalization_notes': [n for c in details for n in c['normalization_notes']]}
    if tool == 'ravel':
        summary['native_lifecycle_audit'] = {'differs': any(c['native_lifecycle_audit']['differs'] for c in details)}
    return summary, populations


def audit_projection(tool, doc, case, coordinates, populations):
    """Run scorer controls on copies, keeping the observed scores and files intact."""
    def signature(scopes):
        return [(p['id'], [(m.get('coordinate_state', m.get('state')), m.get('matched'),
                            m.get('missing'), m.get('extra'))
                           for m in [p['coordinates'], *p['relations'].values(), *p['origins'].values()]])
                for p in scopes]

    reordered = copy.deepcopy(doc)
    for key in ('components', 'edges', 'artifacts', 'artifactRelationships', 'dependencies'):
        if isinstance(reordered.get(key), list):
            reordered[key].reverse()
    for edge in reordered.get('dependencies', []):
        if isinstance(edge.get('dependsOn'), list):
            edge['dependsOn'].reverse()
    checks = []
    if reordered != doc:
        _, replay = adapt_output(tool, reordered, case)
        corpus.need(signature(replay) == signature(populations), 'order-dependent benchmark score')
        checks.append('order_invariance')
    if coordinates['coordinate_state'] == 'exact' and coordinates['expected']:
        altered = copy.deepcopy(case)
        packages = [item for pop in altered['expected']['populations'] for item in pop['packages']]
        versions = {item['version'] for item in packages}
        probe = '9012345.999.1234'
        while probe in versions:
            probe += '.1'
        packages[0]['version'] = probe
        result, _ = adapt_output(tool, doc, altered)
        corpus.need(result['coordinate_state'] == 'mismatch', 'incorrect reference version went undetected')
        checks.append('wrong_version')
    return checks


def profile(case):
    descriptor = case['descriptor']
    corpus.need(descriptor['category'] == 'authored-contract'
                and descriptor['target']['kind'] == 'files', 'comparison requires authored files')
    pops = case['expected']['populations']
    corpus.need(pops and all(p['closed_world'] for p in pops), 'comparison requires closed populations')
    corpus.need(all(p['lifecycle'] in {'declared', 'declared-project', 'resolved-declaration', 'artifact', 'installed-metadata'} for p in pops),
                'unsupported comparison lifecycle')
    suffixes = {Path(ref['path']).suffix.lower() for ref in descriptor['target']['files']}
    return {'rootfs': descriptor['target'].get('layout') == 'rootfs',
            'artifact': any(p['lifecycle'] == 'artifact' for p in pops),
            'syft_nested': bool(suffixes & {'.whl', '.egg', '.nupkg', '.tgz', '.gem', '.gz', '.bz2'}), 'rpm_archive': '.rpm' in suffixes}


def scan_arguments(tool, image, mount, options, platform=PLATFORM):
    if tool == 'ravel':
        args = [image, 'scan', mount, '--format', 'ravel-json']
        return args + (['--manager', 'oci', '--platform', platform, '--no-cache'] if options['rootfs'] else
                       ['--all', '--recursive', '--include-test-and-vendor', '--include-archives', '--include-binaries'])
    if tool == 'syft':
        env = ['-e', 'SYFT_CHECK_FOR_APP_UPDATE=false', '-e', 'SYFT_JAVA_USE_NETWORK=false',
               '-e', 'SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true']
        if options['syft_nested']:
            env += ['-e', 'SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DEPTH=2',
                    '-e', 'SYFT_PACKAGE_NESTED_ARCHIVE_MAX_MEMORY_BYTES=33554432',
                    '-e', 'SYFT_PACKAGE_NESTED_ARCHIVE_MAX_DISK_BYTES=67108864']
        args = env+[image, 'scan', ('docker-archive:' if options['rootfs'] else 'dir:')+mount,
                    '-o', 'syft-json', '--parallelism', '2', '--override-default-catalogers', 'all']
        return args+(['--platform', platform] if options['rootfs'] else [])
    corpus.need(tool == 'trivy', 'unknown producer')
    args = ['-e', 'TRIVY_EXPERIMENTAL_RPM_ARCHIVE=true'] if options['rpm_archive'] else []
    args += [image]
    if options['rootfs']:
        args += ['image', '--input', mount, '--platform', platform]
    else:
        args += ['rootfs' if options['artifact'] and not options['rpm_archive'] else 'fs', mount]
    args += ['--format', 'cyclonedx', '--offline-scan', '--skip-db-update', '--skip-java-db-update',
             '--skip-version-check', '--disable-telemetry', '--parallel', '1', '--cache-dir', '/tmp/trivy',
             '--no-progress', '--detection-priority', 'comprehensive']
    if not options['rootfs'] and not options['artifact']:
        args += ['--include-dev-deps']
    return args


def verify_java_cache(cache, expected=JAVA_DB_SHA256):
    db = cache/'java-db/trivy-java.db'
    corpus.need(db.is_file() and 0 < db.stat().st_size <= 3*1024**3, 'missing or oversized Java DB')
    corpus.need(corpus.digest(db) == expected, 'Java DB snapshot hash mismatch')
    metadata = cache/'java-db/metadata.json'
    corpus.need(corpus.read_json(metadata).get('Version') == 1, 'unsupported Java DB version')
    return {'reference': JAVA_DB_REFERENCE, 'database_sha256': expected,
            'bytes': db.stat().st_size, 'metadata_sha256': corpus.digest(metadata)}


def scan_container(tool, image, materialized, scratch, cache, output, options, timeout, platform=PLATFORM):
    scratch.mkdir()
    if tool == 'trivy':
        (scratch/'trivy/java-db').mkdir(parents=True)
    cname = 'ravel-compare-'+uuid.uuid4().hex
    mount = '/input/image.tar' if options['rootfs'] else '/input'
    args = ['docker', 'run', '--rm', '--name', cname, '--network', 'none', '--read-only',
            '--memory', '1g', '--memory-swap', '1g', '--cpus', '2', '--pids-limit', '256',
            '--user', f'{os.getuid()}:{os.getgid()}', '-e', 'GOMEMLIMIT=256MiB', '-e', 'GOMAXPROCS=2',
            '-v', str(materialized)+':'+mount+':ro', '-v', str(scratch)+':/tmp:rw']
    if tool == 'trivy':
        args += ['-v', str(cache/'java-db')+':/tmp/trivy/java-db:ro']
    args += scan_arguments(tool, image, mount, options, platform)
    return corpus.command(args, output/(tool+'.json'), output/(tool+'.log'), timeout, container=cname)


def run_case(case, images, cache, output, timeout, checkpoint=None, row=None):
    options = profile(case)
    if row is None:
        row = {}
    if checkpoint is None:
        checkpoint = lambda: corpus.dump(output/'case-results.json', row)
    row.update(id=case['descriptor']['id'], descriptor_sha256=case['descriptor_sha256'],
               input_files=case['descriptor']['target']['files'], profile=options,
               state='running', tools={t: {'execution_state': 'not_run'} for t in images})
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ravel-compare-') as td:
        td = Path(td)
        source = corpus.safe_path(case['home'], case['descriptor']['target']['directory'])
        copied = td/'input'
        shutil.copytree(source, copied)
        for ref in row['input_files']:
            original = corpus.safe_path(case['home'], ref['path'])
            corpus.need(corpus.digest(copied/original.relative_to(source)) == ref['sha256'], 'materialized input changed')
        materialized = td/'image.tar' if options['rootfs'] else copied
        if options['rootfs']:
            corpus.rootfs_archive(copied, materialized, PLATFORM)
        row['materialization'] = {'kind': 'docker-archive' if options['rootfs'] else 'directory',
                                  'sha256': corpus.digest(materialized) if options['rootfs'] else None}
        for tool, image in images.items():
            row['tools'][tool] = {'execution_state': 'running'}
            checkpoint()
            result = scan_container(tool, image, materialized, td/tool, cache, output, options, timeout)
            state = 'timeout' if result['exit'] == 124 else 'scan_error' if result['exit'] else 'completed'
            record = {'execution_state': state, 'scan': result}
            if not result['exit']:
                try:
                    doc = corpus.read_json(output/(tool+'.json'))
                    record['coordinates'], record['populations'] = adapt_output(tool, doc, case)
                    record['scoring_checks'] = audit_projection(
                        tool, doc, case, record['coordinates'], record['populations'])
                except (corpus.CorpusError, KeyError, TypeError, ValueError) as error:
                    record.update(execution_state='adapter_error', error=str(error))
            row['tools'][tool] = record
            print(row['id'], tool, record['execution_state'], record.get('coordinates', {}).get('coordinate_state', ''), flush=True)
            checkpoint()
    row['state'] = 'completed'
    checkpoint()
    return row


def aggregate(rows, tool):
    records = [r.get('tools', {}).get(tool, {'execution_state': 'not_run'}) for r in rows]
    completed = [r['coordinates'] for r in records if r['execution_state'] == 'completed']
    unresolved = sum(c['coordinate_state'] == 'scope_unresolved' for c in completed)
    scopes = [p['coordinates'] for r in records if r['execution_state'] == 'completed'
              for p in r.get('populations') or [{'coordinates': r['coordinates']}]]
    totals = {'selected': len(rows), 'completed': len(completed),
              'out_of_scope_records': sum(len(c.get('out_of_scope', [])) for c in scopes),
              'unclassified_records': sum(len(c.get('unclassified', [])) for c in scopes),
              'exact': sum(c['coordinate_state'] == 'exact' for c in completed),
              'mismatch': sum(c['coordinate_state'] == 'mismatch' for c in completed),
              'scope_unresolved': unresolved,
              'micro_state': 'available' if rows and len(completed) == len(rows) and not unresolved else 'incomplete'}
    # Never drop unresolved/error cases and present the remainder as a full-suite micro average.
    if totals['micro_state'] == 'available':
        tp = sum(c['matched'] for c in completed)
        fn = sum(len(c['missing']) for c in completed)
        fp = sum(len(c['extra']) for c in completed)
        totals.update(expected=tp+fn, matched=tp, missing=fn, extra=fp,
                      precision=tp/(tp+fp) if tp+fp else None,
                      recall=tp/(tp+fn) if tp+fn else None,
                      f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None)
    return totals


def aggregate_relations(rows, tool,field='relations'):
    totals={}
    for row in rows:
        for pop in row.get('tools',{}).get(tool,{}).get('populations',[]):
            for metric,result in pop.get(field,{}).items():
                states=totals.setdefault(metric,{'exact':0,'mismatch':0,'scope_unresolved':0,'unsupported':0})
                states[result['state']]+=1
    return totals


def common_accuracy(rows):
    common = [r for r in rows if all(
        r.get('tools', {}).get(t, {}).get('execution_state') == 'completed'
        and r['tools'][t]['coordinates']['coordinate_state'] in {'exact', 'mismatch'}
        for t in TOOLS)]
    return {'case_ids': [r['id'] for r in common],
            'totals': {t: aggregate(common, t) for t in TOOLS}}


def common_timing(rows):
    common = [r for r in rows if all(
        r.get('tools', {}).get(t, {}).get('execution_state') == 'completed'
        and 'seconds' in r['tools'][t]['scan'] for t in TOOLS)]
    totals = {}
    if common:
        for tool in TOOLS:
            seconds = [r['tools'][tool]['scan']['seconds'] for r in common]
            totals[tool] = {'median_seconds': median(seconds), 'sum_seconds': sum(seconds)}
    return {'case_ids': [r['id'] for r in common], 'totals': totals}


def fraction(matched, total):
    return f'{matched:,} / {total:,} ({matched / total:.1%})' if total else '—'


def scoring_coverage(totals):
    lines = ['### Scoring coverage', '',
             '| Tool | Completed / Selected | Cases with unclassified output | Unclassified records | Out-of-scope records |',
             '| --- | ---: | ---: | ---: | ---: |']
    for tool, total in totals.items():
        lines.append(f"| {TOOL_LABELS[tool]} | {total['completed']:,} / {total['selected']:,} | "
                     f"{total['scope_unresolved']:,} | {total['unclassified_records']:,} | "
                     f"{total['out_of_scope_records']:,} |")
    return [*lines, '', 'Record counts are per population. The same record may be scored in one population '
            'and out of scope in another. See the population records in `results.json`.']


def write_summary(output, metadata, rows, totals, accuracy, timing, error):
    n = len(accuracy['case_ids'])
    lines = ['# SBOM tool comparison', '',
             '## Package detection', '',
             f'**{n:,} of {len(rows):,} cases scored for all three tools.** Matches require the same package name and version.', '',
             '| Tool | Found / Expected | Matches / Reported | Exact cases | Missed | Extra |',
             '| --- | ---: | ---: | ---: | ---: | ---: |']
    for tool, total in accuracy['totals'].items():
        if total['micro_state'] == 'available':
            matched = total['matched']
            found = fraction(matched, total['expected'])
            reported = fraction(matched, matched+total['extra'])
            lines.append(f"| {TOOL_LABELS[tool]} | {found} | {reported} | "
                         f"{total['exact']:,} / {n:,} | {total['missing']:,} | {total['extra']:,} |")
        else:
            lines.append(f'| {TOOL_LABELS[tool]} | — | — | — | — | — |')
    lines += ['', *scoring_coverage(totals)]
    if exit_code(rows, error):
        lines += ['', '**Comparison incomplete.** The table shows cases scored for every tool so far.']
        if error:
            lines += ['', f'**Setup failed** · {corpus.cell(error)}']

    lines += ['', '## Scan time', '']
    if timing is not None:
        measured = len(timing['case_ids'])
        lines += [f'{measured:,} of {len(rows):,} cases timed for all three tools. '
                  'Scans ran one at a time on the same runner. Times include container startup and shutdown.', '',
                  '| Tool | Median per case | Total scan time |',
                  '| --- | ---: | ---: |']
        for tool, sample in timing['totals'].items():
            lines.append(f"| {TOOL_LABELS[tool]} | {sample['median_seconds']:.3f} s | {sample['sum_seconds']:.3f} s |")
    else:
        lines.append('Enable `measure_time` when starting a run to compare tool timings.')
    if 'scan_phase_seconds' in metadata:
        lines += ['', f"Scanning and scoring took {metadata['scan_phase_seconds']:.1f} s "
                  f"with up to {metadata['scan_jobs']} concurrent cases."]

    lines += ['', '## Run details', '',
              f"- Corpus `{metadata.get('corpus_commit', '—')}`",
              f"- Ravel `{metadata.get('ravel_commit', '—')}`",
              '- Artifacts include the per-case report, raw outputs, tool versions and timing data.']
    (output/'summary.md').write_text('\n'.join(lines)+'\n')


def write_reports(output, metadata, rows, error=None):
    totals = {t: aggregate(rows, t) for t in TOOLS}
    relations={t:aggregate_relations(rows,t) for t in TOOLS}
    origins={t:aggregate_relations(rows,t,'origins') for t in TOOLS}
    data = {'schema_version': 1, 'scope': 'whole-fixture coordinates; authored contracts only; lifecycle unscored',
            'metadata': metadata, 'unscored': UNSCORED, 'cases': rows, 'totals': totals,'relation_totals':relations,'origin_totals':origins}
    accuracy = common_accuracy(rows)
    timing = common_timing(rows) if metadata.get('measure_time') else None
    data['common_accuracy'] = accuracy
    if timing is not None:
        data['common_timing'] = timing
    if error:
        data['setup_error'] = error
    corpus.dump(output/'results.json', data)
    lines = ['# SBOM comparison details', '',
             '- Corpus `'+metadata.get('corpus_commit', 'unknown')+'`',
             '- Ravel source `'+metadata.get('ravel_commit', 'unknown')+'`',
             '- Offline scans with 2 CPUs and a 1 GiB combined RAM and swap limit.', '',
             '## Per-tool coverage and package totals', '',
             'Rates are available for a tool when it completed and could be scored on every selected case. '
             'See `summary.md` for the comparison on the cases all tools could be scored on.', '',
             '| Tool | Completed / Selected | Exact cases | Unclassified cases | Found / Expected | Matches / Reported | Missed | Extra | F1 |',
             '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
    for tool, total in totals.items():
        found = reported = missed = extra = f1 = '—'
        if total['micro_state'] == 'available':
            matched = total['matched']
            missed, extra = total['missing'], total['extra']
            found = fraction(matched, total['expected'])
            reported = fraction(matched, matched+extra)
            if total['f1'] is not None:
                f1 = f"{total['f1']:.1%}"
        lines.append(f"| {TOOL_LABELS[tool]} | {total['completed']:,} / {total['selected']:,} | {total['exact']:,} | "
                     f"{total['scope_unresolved']:,} | {found} | {reported} | {missed} | {extra} | {f1} |")
    lines += ['', *scoring_coverage(totals), '', '## Dependency relations', '',
              '| Tool | Metric | Exact populations | Mismatches | Unresolved | Unsupported |',
              '| --- | --- | ---: | ---: | ---: | ---: |']
    for tool,metrics in relations.items():
        for metric,counts in metrics.items():
            lines.append(f"| {tool} | {metric} | {counts['exact']} | {counts['mismatch']} | {counts['scope_unresolved']} | {counts['unsupported']} |")
    lines += ['', '## Package origins', '',
              '| Tool | Metric | Exact populations | Mismatches | Unresolved | Unsupported |',
              '| --- | --- | ---: | ---: | ---: | ---: |']
    for tool,metrics in origins.items():
        for metric,counts in metrics.items():
            lines.append(f"| {tool} | {metric} | {counts['exact']} | {counts['mismatch']} | {counts['scope_unresolved']} | {counts['unsupported']} |")
    lines += ['', '## Per-case results', '',
              '| Case | Ravel | Syft | Trivy |', '| --- | --- | --- | --- |']
    for row in rows:
        cells = []
        for tool in ['ravel', 'syft', 'trivy']:
            r = row.get('tools', {}).get(tool, {'execution_state': 'not_run'})
            if r['execution_state'] != 'completed':
                cells.append(r['execution_state'])
            else:
                c = r['coordinates']
                cells.append(f"Unscored ({len(c['unclassified'])} unclassified)"
                             if c['coordinate_state'] == 'scope_unresolved' else
                             f"{c['matched']} / {c['expected']} found, {len(c['extra'])} extra")
        lines.append('| '+row['id']+' | '+' | '.join(cells)+' |')
    lines += ['', '## Scoring notes', '',
              '- The comparison counts distinct package names and versions within each case and population. '
              'The same package in different cases counts separately.',
              '- The adapters score the full fixture inventory across lifecycles. Project populations score explicit project identities.',
              '- An unscored case can have provisional differences from its classified records. '
              'The report distinguishes unclassified output, scan failures and unsupported metrics.',
              '- Dependency scoring covers package edges and root targets at the name/version level. '
              'File containment alone leaves a root target unresolved. Empty relation or origin results are unresolved when package names or versions are missing.',
              '- Origin scoring uses formats that preserve the evidence for declared and installation-recorded sources.',
              '- The Ravel lifecycle-specific audit is available in `results.json`.',
              '- Scores describe authored fixtures. Conan 2 cases inventory all candidates, Julia cases use standalone manifests, and artifact cases inventory bundled packages.',
              '- See the [comparison methodology](https://github.com/Pirikara/Ravel/blob/main/docs/benchmarks/comparison.md) for tool settings and scoring scope.']
    if error:
        lines += ['', '**Setup failed** · '+corpus.cell(error)]
    lines += ['', '## Differences', '']
    for row in rows:
        if row.get('error'):
            lines.append(f"- {row['id']} / input preparation · {corpus.cell(row['error'])}")
        for tool, record in row.get('tools', {}).items():
            if record.get('error'):
                lines.append(f"- {row['id']} / {tool} · {corpus.cell(record['error'])}")
            c = record.get('coordinates')
            if c and c['coordinate_state'] != 'exact':
                lines += [f"- {row['id']} / {tool} · Missing `{json.dumps(c['missing'], ensure_ascii=False)}`, "
                          f"extra `{json.dumps(c['extra'], ensure_ascii=False)}`, unclassified `{json.dumps(c['unclassified'], ensure_ascii=False)}`"]
            if c and c.get('native_lifecycle_audit', {}).get('differs'):
                lines.append(f"- {row['id']} / {tool} · Lifecycle-specific scores differ from the shared projection. See `native_lifecycle_audit` in `results.json`.")
            for pop in record.get('populations',[]):
                for metric,result in {**pop.get('relations',{}),**pop.get('origins',{})}.items():
                    if result['state']!='exact':
                        lines.append(f"- {row['id']} / {tool} / {pop['id']} / {metric} · `{json.dumps(result,ensure_ascii=False)}`")
    (output/'report.md').write_text('\n'.join(lines)+'\n')
    write_summary(output, metadata, rows, totals, accuracy, timing, error)


def recover_reports(output):
    plan = corpus.read_json(output/'run-plan.json')
    rows = plan['cases']
    for i, row in enumerate(rows):
        checkpoint = output/row['id']/'case-results.json'
        if checkpoint.is_file():
            rows[i] = corpus.read_json(checkpoint)
    write_reports(output, plan['metadata'], rows)


def exit_code(rows, setup_error=None):
    if setup_error or not rows or any(row['state'] != 'completed' or any(
            row.get('tools', {}).get(t, {}).get('execution_state') != 'completed'
            for t in TOOLS) for row in rows):
        return 2
    return 0


def select_cases(cases, suite, case_id=''):
    allowed = list(CASES) if suite == 'reviewed20' else [cid for cid, c in cases.items()
              if c['descriptor']['category'] == 'authored-contract' and c['expected']['populations']]
    wanted = [case_id] if case_id else allowed
    corpus.need(bool(wanted) and all(cid in allowed and cid in cases for cid in wanted),
                'comparison case missing or outside selected suite')
    for cid in wanted:
        profile(cases[cid])
    return wanted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path, required=True)
    parser.add_argument('--corpus-commit', default=corpus.CORPUS_COMMIT)
    parser.add_argument('--ravel-image', required=True)
    parser.add_argument('--ravel-commit', required=True)
    parser.add_argument('--java-cache', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--case', default='')
    parser.add_argument('--suite', choices=['all-contracts', 'reviewed20'], default='all-contracts')
    parser.add_argument('--timeout-seconds', type=int, default=300)
    parser.add_argument('--jobs', type=int, choices=range(1, 5), default=1,
                        help='number of cases to scan concurrently')
    parser.add_argument('--measure-time', action='store_true',
                        help='compare elapsed time under serial execution')
    args = parser.parse_args()
    if args.measure_time and args.jobs != 1:
        parser.error('--measure-time requires --jobs 1')
    output, root, cache = args.output.resolve(), args.corpus.resolve(), args.java_cache.resolve()
    if output.is_relative_to(root) or root.is_relative_to(output):
        parser.error('output and corpus must not contain each other')
    output.mkdir(parents=True, exist_ok=False)
    metadata = {'corpus_commit': args.corpus_commit, 'ravel_commit': args.ravel_commit,
                'platform': PLATFORM, 'adapter_sha256': corpus.digest(Path(__file__)),
                'origin_adapter_sha256':corpus.digest(Path(__file__).with_name('benchmark_origins.py')),
                'corpus_consumer_sha256': corpus.digest(Path(corpus.__file__)),
                'scan_timeout_seconds': args.timeout_seconds, 'scan_jobs': args.jobs,
                'measure_time': args.measure_time}
    rows, setup_error = [], None
    try:
        corpus.need(1 <= args.timeout_seconds <= 1800, 'invalid timeout')
        for value in [args.corpus_commit, args.ravel_commit]:
            corpus.need(re.fullmatch('[0-9a-f]{40}', value), 'full source commits required')
        actual = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True, timeout=30).strip()
        corpus.need(actual == args.corpus_commit, 'corpus checkout is not at requested commit')
        corpus.need(subprocess.run(['git', '-C', str(root), 'diff', '--quiet', 'HEAD', '--'], timeout=30).returncode == 0,
                    'corpus has modified tracked data')
        cases = {c['descriptor']['id']: c for c in corpus.load_corpus(root)}
        wanted = select_cases(cases, args.suite, args.case)
        metadata['suite'] = args.suite
        rows = [{'id': cid, 'state': 'not_run', 'tools': {t: {'execution_state': 'not_run'} for t in TOOLS}}
                for cid in wanted]
        metadata['catalog_sha256'] = corpus.digest(root/'catalog.json')
        metadata['java_db'] = verify_java_cache(cache)
        images, metadata['tools'] = {}, {}
        for tool, image in [('ravel', args.ravel_image), ('syft', SYFT_IMAGE), ('trivy', TRIVY_IMAGE)]:
            info = json.loads(subprocess.check_output(['docker', 'image', 'inspect', image], text=True, timeout=30))[0]
            corpus.need(info.get('Architecture') == 'arm64' and info.get('Os') == 'linux', 'native Linux arm64 images required')
            images[tool] = info['Id']
            version = subprocess.check_output(['docker', 'run', '--rm', '--network', 'none', '--read-only',
                                              '--memory', '256m', '--memory-swap', '256m', '--cpus', '2',
                                              '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false', info['Id'], 'version'],
                                             text=True, timeout=30).strip()
            if tool == 'ravel':
                corpus.need(args.ravel_commit in version, 'Ravel version does not match source commit')
            metadata['tools'][tool] = {'reference': image, 'image_id': info['Id'], 'version': version}
        # Preserve selection and versions for reporting if the scan step stops.
        corpus.dump(output/'run-plan.json', {'metadata': metadata, 'cases': rows})

        def scan(item):
            index, row = item
            cid = row['id']
            try:
                case_images = images
                if args.measure_time:
                    # Balance which producer gets the first, second and third scan per case.
                    offset = index % len(TOOLS)
                    case_images = {tool: images[tool] for tool in TOOLS[offset:] + TOOLS[:offset]}
                run_case(cases[cid], case_images, cache, output/cid, args.timeout_seconds, row=row)
            except (corpus.CorpusError, OSError, ValueError, subprocess.SubprocessError) as error:
                row.update(state='preparation_error', error=str(error))
                corpus.dump(output/cid/'case-results.json', row)

        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            list(pool.map(scan, enumerate(rows)))
        metadata['scan_phase_seconds'] = round(time.monotonic()-start, 3)
    except (corpus.CorpusError, OSError, ValueError, subprocess.SubprocessError) as error:
        setup_error = str(error)
    write_reports(output, metadata, rows, setup_error)
    return exit_code(rows, setup_error)


if __name__ == '__main__':
    raise SystemExit(main())
