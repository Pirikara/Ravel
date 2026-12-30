"""Independent PURL expectations for Ravel's pinned, authored file fixtures.

Only the fixture and its declared gold records enter expected(). No scanner
output, package URL parser from Ravel, registry lookup or public-feed guess.
"""
from collections import defaultdict
import json
import re
import tomllib
from urllib.parse import quote, urlsplit


# These selectors refer to local links or private feeds in the pinned inputs.
# Package IDs are scoped to one case. An empty expected value requires absence.
NO_REGISTRY = {
    'npm-v2-local-link-contract': {'p1'},
    'pnpm-linked-members-contract': {'p1', 'p2'},
    'bun-workspace-nested-contract': {'core'},
    'mix-hex-git-contract': {'p4'},
    'shards-v2-git-contract': {'p2'},  # ../bench_local
    'swift-v3-registry-origin-boundary-contract': {'p1'},
    'cocoapods-subspec-sources-contract': {'p4'},
}
TYPES = {'npm', 'pypi', 'maven', 'nuget', 'golang', 'cargo', 'hackage', 'pub',
         'gem', 'composer', 'hex', 'jsr', 'wordpress', 'pear', 'swift', 'github-actions',
         'conda', 'r', 'apk', 'deb', 'cocoapods', 'helm', 'conan', 'julia', 'shards'}


def encode(value):
    return quote(value, safe=':')


def qualifiers(record):
    sources = record.get('declared_origins', record.get('recorded_origins', []))
    if record.get('declared_distribution_url'):
        return {'download_url': record['declared_distribution_url']}
    if not sources:
        return {}
    if len(sources) != 1:
        raise ValueError('ambiguous PURL source without individual source records')
    src = sources[0]
    if src['kind'] == 'vcs':
        url = 'git+' + src['url']
        if src.get('revision'):
            url += '@' + src['revision']
        if src.get('subdirectory'):
            url += '#' + src['subdirectory']
        return {'vcs_url': url}
    return {'repository_url' if src['kind'] == 'declared_registry' else 'download_url': src['url']}


def conan_qualifiers(raw, name, version):
    lock = json.loads(raw)
    if 'graph_lock' in lock:
        refs = [node['ref'] for node in lock['graph_lock']['nodes'].values() if 'ref' in node]
    else:
        refs = [ref for section in ('requires', 'build_requires', 'python_requires')
                for ref in lock.get(section, [])]
    pattern = re.escape(name + '/' + version) + r'(?:@([^/]+)/([^#]+))?#([^%]+)(?:%.*)?'
    matches = [m for ref in refs if (m := re.fullmatch(pattern, ref))]
    if len(matches) != 1:
        raise ValueError('ambiguous Conan reference ' + name)
    user, channel, rev = matches[0].groups()
    return {'user': user, 'channel': channel, 'rrev': rev} if user else {'rrev': rev}


def installed_linux_identity(case, family, name, version, read_input):
    """Require a vendor, release and unique architecture from the authored rootfs."""
    vendor, database, fields = {
        'deb': ('debian', 'var/lib/dpkg/status', ('package', 'version', 'architecture')),
        'apk': ('alpine', 'lib/apk/db/installed', ('P', 'V', 'A')),
    }[family]
    target = case['descriptor']['target']
    if target.get('layout') != 'rootfs':
        return None
    paths = {f['path'].removeprefix(target['directory'] + '/') for f in target.get('files', [])}
    if not {database, 'etc/os-release'} <= paths:
        return None

    release = defaultdict(list)
    for line in read_input('etc/os-release').splitlines():
        key, sep, value = line.partition('=')
        if sep and key in {'ID', 'VERSION_ID'}:
            if len(value) >= 2 and value[0] in "'\"" and value[-1] == value[0]:
                value = value[1:-1]
            release[key].append(value)
    releases = release['VERSION_ID']
    if release['ID'] != [vendor] or len(releases) != 1 or not re.fullmatch(r'[0-9]+(?:\.[0-9]+)*', releases[0]):
        return None

    architectures = []
    name_field, version_field, arch_field = fields
    for stanza in re.split(r'\n[ \t]*\n', read_input(database)):
        record = defaultdict(list)
        for line in stanza.splitlines():
            key, sep, value = line.partition(':')
            if family == 'deb':
                key = key.lower()
            if sep and key in fields:
                record[key].append(value.strip())
        if name not in record[name_field] or version not in record[version_field]:
            continue
        arch = record[arch_field]
        if (record[name_field] != [name] or record[version_field] != [version] or
                len(arch) != 1 or not re.fullmatch(r'[a-z0-9_-]+', arch[0])):
            return None
        architectures.extend(arch)
    if len(architectures) != 1:
        return None
    return vendor, releases[0], architectures[0]


def expected(case, pop, package, record, read_input):
    """Return the identifier, '' for required absence, or None for a missing rule."""
    cid, family = case['descriptor']['id'], pop['ecosystem']
    key, name, version = package['id'], package['name'], package['version']
    # The pinned spec/control records have no vendor and no accompanying
    # distribution identity. DEB and RPM both require a vendor namespace.
    if (family, cid) in {('rpm', 'rpm-artifact-epoch-contract'),
                         ('rpm', 'rpm-sqlite-capability-contract'),
                         ('deb', 'deb-artifact-epoch-contract')}:
        return ''
    if family == 'gem' and cid == 'gemspec-unknown-root-version-contract' and not version:
        return ''  # A project name does not establish a published gem.
    if family not in TYPES or pop['lifecycle'] == 'declared-project':
        return None
    if (family in {'jsr', 'wordpress'} or key in NO_REGISTRY.get(cid, ()) or
            (family == 'golang' and any(r['package'] == key for r in pop.get('replacements', []))) or
            (family == 'npm' and '@patch:' in record.get('pointer', ''))):
        return ''
    q = qualifiers(record)
    if family in {'r', 'julia', 'cocoapods', 'shards'} and 'vcs_url' in q:
        if not re.search(r'@(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$', q['vcs_url']):
            return ''
    elif family == 'shards':
        return None
    if not version and family not in {'maven', 'swift', 'shards', 'julia'}:
        return ''
    subpath = ''
    if family == 'cargo' and q.get('repository_url') == 'https://github.com/rust-lang/crates.io-index':
        q = {}
    if family == 'conan':
        q = conan_qualifiers(read_input('conan.lock'), name, version)
    elif family == 'julia':
        manifest = tomllib.loads(read_input('Manifest.toml'))
        entries = [r for r in manifest.get('deps', manifest)[name] if r.get('version') == version]
        if len(entries) != 1 or ('repo-url' in entries[0]) != ('vcs_url' in q):
            return None
        if 'path' in entries[0]:
            return ''
        q['uuid'] = entries[0]['uuid'].lower()
    elif family == 'github-actions':
        family = 'github'
        owner, repo, *parts = name.split('/')
        name, subpath = owner+'/'+repo, '/'.join(parts)
    elif family == 'swift':
        if cid == 'swift-v3-pins-contract':
            # Package.resolved has a remote URL and revision for each pin.
            pins = json.loads(read_input('Package.resolved'))['pins']
            pin, = [pin for pin in pins if pin['identity'] == name]
            q['vcs_url'] = 'git+' + pin['location'] + '@' + pin['state']['revision']
        source = urlsplit(q['vcs_url'].removeprefix('git+').rsplit('@', 1)[0])
        name = source.netloc + source.path.rstrip('/').removesuffix('.git')
    elif family == 'cocoapods':
        if not (q.get('repository_url') or q.get('vcs_url')):
            return None
        name, _, subpath = name.partition('/')
    elif family == 'conda' and pop['lifecycle'] == 'installed-metadata':
        if cid != 'conda-installed-prefix-contract':
            return None
        channel, subdir, archive = q['download_url'].rsplit('/', 2)
        build = archive.removeprefix(f'{name}-{version}-').removesuffix('.conda')
        q = {'build': build, 'subdir': subdir, 'channel': channel}
    elif family == 'pear':
        # The authored arrays start with the name and channel. Bind the
        # expectation to those bytes and verify the registry directory too.
        target = case['descriptor']['target']
        paths = [entry['path'] for entry in target['files']
                 if entry['path'].endswith('/' + name.lower() + '.reg')]
        if len(paths) != 1:
            return None
        raw = read_input(paths[0].removeprefix(target['directory'] + '/'))
        prefix = f's:4:"name";s:{len(name.encode())}:"{name}";s:7:"channel";'
        match = re.match(r'a:[0-9]+:\{' + re.escape(prefix) + r's:([0-9]+):"([^"]+)";', raw)
        if not match or match[1] != str(len(match[2].encode())):
            return None
        channel = match[2].lower()
        parent = '.registry/' if channel == 'pear.php.net' else '.registry/.channel.' + channel.replace('/', '_') + '/'
        if not paths[0].endswith('/' + parent + name.lower() + '.reg'):
            return None
        family, name = 'generic', 'pear/' + channel + '/' + name
    elif family == 'helm':
        if cid != 'helm-chart-lock-contract':
            return None
        family, name, q = 'generic', 'helm/' + name, {}
    elif family in {'deb', 'apk'}:
        distro = installed_linux_identity(case, family, name, version, read_input)
        if not distro:
            return None
        vendor, release, arch = distro
        q = {'arch': arch, 'distro': vendor+'-'+release}
        name = vendor + '/' + name
    elif family in {'r', 'shards'} and 'vcs_url' in q:
        family, name = 'generic', family + '/' + name
    elif family == 'r':
        if 'repository_url' not in q:
            return None
        family = 'cran'
    elif family == 'pypi':
        # PyPI is the type's default repository. Check the declared source
        # independently, and require a qualifier only for other indexes.
        if re.fullmatch(r'https://(?:pypi\.org|pypi\.python\.org)(?::443)?(?:/simple)?/?',
                        q.get('repository_url', '')):
            del q['repository_url']
        name = re.sub('[-_.]+', '-', name).lower()
    elif family == 'maven':
        name = name.replace(':', '/', 1)
        if cid in {'maven-managed-precedence-contract', 'maven-managed-reordered-contract'} and key == 'p1':
            q['classifier'] = 'tests'
    elif family == 'nuget':
        name = name.lower()
    elif family == 'pub' and cid == 'pub-hosted-git-path-contract' and key == 'p3':
        family, name = 'generic', 'pub/' + name
    elif family == 'composer':
        if cid.startswith('composer-interactions-') and not q:
            return ''  # path distributions
    elif family == 'gem':
        if cid.startswith('bundler-interactions-') and not q:
            return ''  # PATH section
        if pop['lifecycle'] in {'installed', 'installed-metadata'}:
            prefix = case['descriptor']['target']['directory'] + '/'
            stubs = [line.split() for path in pop['evidence'] if path.endswith('.gemspec')
                     for line in read_input(path.removeprefix(prefix)).splitlines()
                     if line.startswith('# stub: ')]
            platforms = [s[4] for s in stubs if len(s) >= 5 and s[2:4] == [name, version]]
            if len(platforms) != 1:
                return None
            if platforms[0] != 'ruby':
                q['platform'] = platforms[0]
        elif cid == 'gem-archive-embedded-jars-contract':
            q['platform'] = 'java'
        elif pop['lifecycle'] != 'artifact':
            # Use the source line for platform variants when the contract
            # identifies it. A coordinate alone cannot pick between variants.
            lines = read_input('Gemfile.lock').splitlines()
            if 'pointer' in record:
                lines = lines[int(record['pointer'].split('/')[-1]):][:1]
            prefix = f'    {name} ({version}'
            specs = [line.removeprefix(prefix).removesuffix(')') for line in lines
                     if line.startswith(prefix) and line.endswith(')')]
            if len(specs) != 1:
                raise ValueError('expected one locked gem spec for ' + name)
            if specs[0]:
                q['platform'] = specs[0].removeprefix('-')
    # Older fixtures omit these qualifiers in expected.json. Each literal
    # below comes from the versioned input file, not a tool's generated SBOM.
    if cid == 'cargo-v4-git-contract' and key == 'p2':
        q['vcs_url'] = 'git+https://git.example.invalid/benchmark-leaf@0123456789abcdef0123456789abcdef01234567'
    if cid == 'pipenv-default-develop-contract':
        q['repository_url'] = 'https://packages.example.invalid/simple'
    if cid == 'yarn-classic-selector-union-contract':
        q['download_url'] = f'https://packages.example.invalid/{name}-{version}.tgz'
    if cid == 'runtime-pnpm-runtime-protocol-contract':
        q['download_url'] = 'https://registry.example.invalid/node/-/node-18.19.1.tgz'
    value = 'pkg:' + family + '/' + '/'.join(map(encode, name.split('/')))
    if version:
        value += '@' + encode(version)
    if q:
        value += '?' + '&'.join(k+'='+encode(q[k]) for k in sorted(q))
    if subpath:
        value += '#' + '/'.join(map(encode, subpath.split('/')))
    return value


def comparable(value, family):
    if not isinstance(value, str):
        return None
    if family == 'nuget' and value.startswith('pkg:nuget/'):
        name, sep, version = value[10:].partition('@')
        return 'pkg:nuget/' + name.lower() + sep + version
    if family == 'composer':
        return re.sub(r'@v(?=\d)', '@', value, count=1)
    return value


def score(case, pop, components, normalize, source_selector, read_input):
    family = pop['ecosystem']
    by_id = {p['id']: p for p in pop['packages']}
    records = pop.get('source_records')
    # This older contract collapses two locked platforms into one coordinate.
    # The pinned Gemfile.lock gives both the GEM remote and the spec lines.
    if records is None and case['descriptor']['id'] == 'bundler-platform-variants-contract':
        records = [{'package': 'p1', 'input': 'input/Gemfile.lock', 'pointer': f'/lines/{line}',
                    'declared_origins': [{'kind': 'declared_registry', 'url': 'https://gems.example.invalid/'}]}
                   for line in (3, 4)]
    located = records is not None
    actual = defaultdict(list)
    for c in components:
        # Never use the PURL under test to identify its owner.
        name = c['name']
        if family == 'hex':
            match = re.search(r'(?:^|;)hex-package=([^;]+)', c.get('context', ''))
            if match:
                name = match[1]
        coord = normalize(name, c.get('version'), family)
        if located:
            for key in {source_selector(ev, case) for ev in c.get('evidence', [])} - {None}:
                actual[coord, key].append(c)
        else:
            actual[coord, None].append(c)
    result = {'required': 0, 'forbidden': 0, 'matched': 0, 'unscored': 0, 'differences': []}
    for record in records if located else pop['packages']:
        package = by_id[record['package']] if located else record
        where = (record['input'], record['pointer']) if located else None
        want = expected(case, pop, package, record, read_input)
        if want is None:
            result['unscored'] += 1
            result['differences'].append({'package': package['id'], 'record': where,
                                          'reason': 'undefined_expectation'})
            continue
        result['required' if want else 'forbidden'] += 1
        coord = normalize(package['name'], package['version'], family)
        found = actual[coord, where]
        values = [c.get('purl', '') for c in found]
        if not found:
            reason = 'missing_component'
        elif located and len(found) != 1:
            reason = 'duplicate_record'
        elif all(comparable(v, family) == want for v in values):
            result['matched'] += 1
            continue
        elif not want:
            reason = 'unexpected_purl'
        elif any(not v for v in values):
            reason = 'missing_purl'
        else:
            reason = 'wrong_purl'
        result['differences'].append({'package': package['id'], 'record': where, 'reason': reason,
                                      'expected': want, 'actual': values})
    result['expected'] = result['required'] + result['forbidden']
    return result
