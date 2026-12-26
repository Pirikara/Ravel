"""Independent routing oracle for tracked repository inputs. No worktree traversal."""
from collections import Counter, defaultdict
import hashlib
import json
import os
import re
import subprocess
import time

ENTRIES = 500_000
BYTES = 128 << 20
DEPTH = 128
ROUTES = 4096
SECONDS = 120
LIMITS = dict(gitEntries=ENTRIES, gitBytes=BYTES, gitDepth=DEPTH, gitRoutes=ROUTES, gitSeconds=SECONDS)

# The contract is deliberately separate from the scanner's directory probes.
SKIP = set('.git .hg .svn node_modules .pnpm-store .yarn .gradle target build dist Pods '
           '.venv venv __pycache__ .cache testdata fixtures tmp vendor obj'.split())
DIRECT = {
    'bun.lock': 'bun', 'deno.lock': 'deno', 'pnpm-lock.yaml': 'pnpm', 'yarn.lock': 'yarn',
    'Package.resolved': 'swiftpm', 'Cargo.lock': 'cargo', 'composer.lock': 'composer',
    'poetry.lock': 'poetry', 'Pipfile.lock': 'pipenv', 'pdm.lock': 'pdm', 'pubspec.lock': 'pub',
    'conan.lock': 'conan', 'mix.lock': 'mix', 'rebar.lock': 'rebar', 'shard.lock': 'shards',
    'renv.lock': 'renv', 'pixi.lock': 'pixi', 'Podfile.lock': 'cocoapods',
    'gradle.lockfile': 'gradle', 'buildscript-gradle.lockfile': 'gradle',
}
PRIORITY = {
    'npm': ('npm-shrinkwrap.json', 'package-lock.json'),
    'go': ('vendor/modules.txt', 'go.mod'),
    'maven': ('dependency-tree.json', 'pom.xml'),
    'helm': ('Chart.lock', 'Chart.yaml'),
    'nuget': ('packages.lock.json', 'project.assets.json', 'obj/project.assets.json'),
}
JS = {'npm', 'yarn', 'pnpm', 'bun'}


class Rejected(Exception):
    def __init__(self, status, code, path=None, manager=None):
        self.status, self.code = status, code
        self.path, self.manager = path, manager


def require(ok, code, status='mismatch'):
    if not ok:
        raise Rejected(status, code)


class Objects:
    """Read a bounded DAG rooted in a caller-supplied full commit ID."""
    def __init__(self, repo, commit):
        require(re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', commit), 'commit_pin', 'invalid_input')
        self.repo = os.path.abspath(repo)
        self.width = len(commit)//2
        self.deadline = time.monotonic() + SECONDS
        self.remaining = BYTES

    def batch(self, ids, flag):
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        env.update(GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='', GIT_CONFIG_NOSYSTEM='1',
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0')
        time_left = self.deadline - time.monotonic()
        require(time_left > 0, 'git_time', 'inconclusive')
        proc = subprocess.run(['git', '--no-replace-objects', '-C', self.repo, 'cat-file', flag],
                              env=env, input=('\n'.join(ids)+'\n').encode(), capture_output=True,
                              timeout=time_left)
        require(proc.returncode == 0, 'git_read', 'inconclusive')
        return proc.stdout

    def read(self, ids, kind):
        ids = sorted(set(ids))
        if not ids:
            return {}
        headers = self.batch(ids, '--batch-check').splitlines()
        require(len(headers) == len(ids), 'git_read', 'inconclusive')
        sizes = []
        for oid, header in zip(ids, headers):
            fields = header.split()
            require(len(fields) == 3 and fields[0] == oid.encode() and fields[2].isdigit(),
                    'git_object_missing', 'inconclusive')
            require(fields[1] == kind.encode(), 'git_object_kind', 'invalid_input')
            sizes.append(int(fields[2]))
        self.remaining -= sum(sizes)
        require(self.remaining >= 0, 'git_bytes', 'inconclusive')
        raw = self.batch(ids, '--batch')
        pos, objects = 0, {}
        for oid, header, size in zip(ids, headers, sizes):
            require(raw.startswith(header+b'\n', pos), 'git_read', 'inconclusive')
            pos += len(header)+1
            body = raw[pos:pos+size]
            pos += size
            require(raw[pos:pos+1] == b'\n', 'git_read', 'inconclusive')
            pos += 1
            digest = hashlib.new('sha1' if self.width == 20 else 'sha256', usedforsecurity=False)
            digest.update(f'{kind} {size}\0'.encode())
            digest.update(body)
            require(digest.hexdigest() == oid, 'git_object_id', 'invalid_input')
            objects[oid] = body
        require(pos == len(raw), 'git_read', 'inconclusive')
        return objects

    def children(self, tree):
        pos, names = 0, set()
        while pos < len(tree):
            end = tree.find(b'\0', pos)
            require(end >= 0 and end+1+self.width <= len(tree), 'git_tree', 'invalid_input')
            mode, sep, raw = tree[pos:end].partition(b' ')
            require(sep and raw not in (b'', b'.', b'..') and b'/' not in raw and raw not in names,
                    'git_tree', 'invalid_input')
            names.add(raw)
            try:
                name = raw.decode()
            except UnicodeDecodeError:
                raise Rejected('unsupported', 'git_path_encoding') from None
            pos = end+1+self.width
            yield mode, name, tree[end+1:pos].hex()

    def walk(self, source):
        pin = source['commit']
        commit = self.read([pin], 'commit')[pin]
        first = commit.partition(b'\n')[0]
        require(re.fullmatch(b'tree [0-9a-f]+', first) and len(first) == 5+2*self.width, 'git_commit', 'invalid_input')
        root = first[5:].decode()
        source.update(tree=root, sha256=hashlib.sha256(commit).hexdigest())
        pending = [('', root)]
        files, entries, path_bytes = {}, 0, 0
        for depth in range(DEPTH+1):
            if not pending:
                break
            trees = self.read((oid for _, oid in pending), 'tree')
            current, pending = pending, []
            for prefix, oid in current:
                for mode, name, child in self.children(trees[oid]):
                    path = prefix+name
                    entries += 1
                    path_bytes += len(path.encode())
                    require(entries <= ENTRIES and path_bytes <= BYTES, 'git_entries', 'inconclusive')
                    if mode == b'40000':
                        pending.append((path+'/', child))
                    elif mode in (b'100644', b'100755', b'120000', b'160000'):
                        files[path] = (mode, child)
                    else:
                        raise Rejected('unsupported', 'git_mode')
        require(not pending, 'git_depth', 'inconclusive')
        return files, entries


def direct(name):
    if name.startswith('Gemfile.'):
        if name == 'Gemfile.lock' or re.fullmatch(r'Gemfile\.[a-zA-Z0-9_-](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9_-])?\.lock', name):
            return 'bundler'
    elif name == 'uv.lock' or name.endswith(('.py.lock', '.pyw.lock')):
        return 'uv'
    if name.endswith('.txt') and (name.startswith('requirements') or name.endswith('-requirements.txt')):
        return 'requirements'
    if name.lower().endswith(('.csproj', '.vbproj', '.fsproj')) or name == 'packages.config':
        return 'nuget'
    return DIRECT.get(name)


def included(directory, paths):
    prefix = ''
    for name in directory.split('/'):
        if name in SKIP or (name == 'blobs' and prefix+'oci-layout' in paths):
            return False
        prefix += name+'/'
    return True


def plan(files, store, decode):
    """Resolve names and priorities locally for each tracked project directory."""
    groups = defaultdict(dict)
    for path, (mode, _) in files.items():
        directory, _, name = path.rpartition('/')
        if name in ('modules.txt', 'project.assets.json') and directory.split('/')[-1] in ('vendor', 'obj'):
            directory, _, parent = directory.rpartition('/')
            name = parent+'/'+name
        if not included(directory, files):
            continue
        if mode == b'160000':
            continue  # gitlink pins a separate repository
        if not (direct(name) or any(name in names for names in PRIORITY.values()) or name == 'package.json'):
            continue
        require(mode != b'120000', 'git_link_input', 'unsupported')
        groups[directory][name] = path
    selected, ignored, companions = {}, {}, set()
    manifests = []
    for names in groups.values():
        for manager, options in PRIORITY.items():
            winner = next((names[n] for n in options if n in names), None)
            if winner:
                selected[winner] = manager
        requirements = []
        for name, path in names.items():
            manager = direct(name)
            if manager == 'requirements':
                requirements.append(path)
            elif manager == 'nuget' and any(n in names for n in PRIORITY['nuget']):
                continue
            elif manager:
                selected[path] = manager
        if requirements:
            primary, *rest = sorted(requirements)
            selected[primary] = 'requirements'
            companions.update(rest)
        choices = {selected[p]: p for p in names.values() if selected.get(p) in JS}
        if len(choices) > 1:
            require('package.json' in names, 'git_js_selection', 'unsupported')
            manifests.append((names['package.json'], choices))
    require(len(selected)+len(companions)+len(manifests) <= ROUTES, 'git_routes', 'inconclusive')
    blobs = store.read((files[p][1] for p in [*selected, *companions, *(m for m, _ in manifests)]), 'blob')
    for manifest, choices in manifests:
        data = decode(blobs[files[manifest][1]])
        manager = data.get('packageManager') if isinstance(data, dict) else None
        require(isinstance(manager, str) and '@' in manager and manager.split('@')[0] in choices,
                'git_js_selection', 'unsupported')
        for m, path in choices.items():
            if m != manager.split('@')[0]:
                ignored[path] = selected.pop(path)
    require(selected, 'git_no_targets', 'unsupported')
    return selected, ignored, companions, blobs


def records(doc, field):
    rows = doc.get(field, [])
    require(isinstance(rows, list) and all(isinstance(x, dict) for x in rows), 'invalid_candidate', 'invalid_input')
    return rows


def string(obj, key):
    value = obj.get(key)
    require(isinstance(value, str) and value, 'invalid_candidate', 'invalid_input')
    return value


def listed(path):
    # Consider the filename even in excluded directories and shadowed slots.
    # Other formats served by the same manager are outside this contract.
    name = path.rsplit('/', 1)[-1]
    return direct(name) is not None or any(
        path == entry or path.endswith('/'+entry)
        for options in PRIORITY.values() for entry in options)


def routes(doc, expected, ignored, companions):
    coverage = doc.get('coverage')
    require(isinstance(coverage, dict), 'invalid_candidate', 'invalid_input')
    scopes = records(coverage, 'inputs')
    manager = string(coverage, 'manager')
    source = string(doc, 'source')
    if manager == 'multi':
        require(source == 'merged' and scopes, 'git_scope')
    else:
        require(not scopes, 'git_scope')
        scopes = [dict(coverage, source=source)]
    actual = Counter()
    for row in scopes:
        path, manager = string(row, 'source'), string(row, 'manager')
        if listed(path):
            actual[path, manager] += 1
    wanted = Counter(expected.items())
    for difference, code in ((wanted-actual, 'git_missing_route'), (actual-wanted, 'git_unexpected_route')):
        if difference:
            path, manager = min(difference)
            raise Rejected('mismatch', code, path, manager)
    issues = records(coverage, 'issues')
    unselected = Counter((string(x, 'scope'), string(x, 'name')) for x in issues
                         if x.get('code') == 'manager_lockfile_not_selected')
    require(unselected == Counter(ignored.items()), 'git_js_selection')
    for issue in issues:
        if issue.get('code') == 'collector_skipped_invalid_input':
            raise Rejected('mismatch', 'git_skipped')
    sources = doc.get('sources', [])
    require(isinstance(sources, list) and all(isinstance(s, str) for s in sources), 'invalid_candidate', 'invalid_input')
    require(companions <= set(sources), 'git_requirements')


def check_packages(doc, expected, files, blobs, work, execute, deadline):
    npm = {p: [] for p, m in expected.items() if m == 'npm'}
    snapshots = {}
    for item in records(doc, 'inputSnapshots'):
        if item.get('kind') == 'npm-lock-file':
            path = string(item, 'path')
            require(path in npm and path not in snapshots, 'git_npm_snapshots')
            snapshots[path] = item
    ids = {'root'}
    require('components' in doc, 'invalid_candidate', 'invalid_input')
    for c in records(doc, 'components'):
        ident = string(c, 'id')
        require(ident not in ids, 'component_ids')
        ids.add(ident)
        evidence = records(c, 'evidence')
        for e in evidence:
            path = string(e, 'inputPath')
            if path not in npm:
                require(e.get('collector') != 'npm-lock', 'git_npm_scope')
                continue
            if c.get('kind') == 'application' and e.get('pointer') == '/packages' and e.get('collector') == 'npm-lock':
                continue
            # Keep the entire original evidence array. The child checks lock
            # support first, then the collector name and evidence cardinality.
            npm[path].append(c)
            break
    placements = 0
    for path, components in npm.items():
        require(time.monotonic() < deadline, 'git_time', 'inconclusive')
        data = blobs[files[path][1]]
        raw, subject = work/'lock', work/'projection'
        raw.write_bytes(data)
        # Let the child check lock support before checking the snapshot.
        # Legacy locks omit snapshots and must remain distinguishable from lost evidence.
        child = dict(schemaVersion=doc['schemaVersion'], source=path,
                     inputSnapshots=[snapshots[path]] if path in snapshots else [],
                     coverage=dict(manager='npm'), components=components)
        subject.write_text(json.dumps(child, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
        result = execute(raw, subject, path, hashlib.sha256(data).hexdigest())
        placements += result['placements']
    return len(npm), placements


def check(repo, source, doc, work, decode, execute):
    store = Objects(repo, source['commit'])
    files, entries = store.walk(source)
    selected, ignored, companions, blobs = plan(files, store, decode)
    require(isinstance(doc, dict) and doc.get('schemaVersion') == '0.1', 'invalid_candidate', 'invalid_input')
    git = records(doc, 'git')
    require(len(git) == 1 and git[0].get('commit') == source['commit'] and git[0].get('scope') == '.',
            'git_binding')
    require(git[0].get('dirty') is False, 'git_dirty', 'unsupported')
    routes(doc, selected, ignored, companions)
    locks, placements = check_packages(doc, selected, files, blobs, work, execute, store.deadline)
    return dict(treeEntries=entries, selectedInputs=len(selected), requirementCompanions=len(companions),
                npmLocks=locks, placements=placements)
