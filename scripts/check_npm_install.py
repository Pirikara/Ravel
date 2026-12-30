"""Check npm's fresh resolution, clean installs and Ravel's installed OCI graph."""
import argparse
import base64
from collections import Counter
from contextlib import contextmanager
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

from applicability_inputs import require, sha, unique
from benchmark_npm_graphs import LOCK, MANIFEST, PILOT, compare_graph
from verification.oci.filesystem_cases import layer

ONE = '1.0.0'
ROOT = dict(name='demo', version=ONE, dependencies=dict(left=ONE, right=ONE, shared='2.0.0', plugin=ONE),
            devDependencies=dict(tool=ONE))
PACKAGES = [
    dict(name='left', version=ONE, dependencies=dict(shared='^1.0.0', common='^1.0.0')),
    dict(name='right', version=ONE, dependencies=dict(shared='^1.0.0', common=ONE)),
    dict(name='plugin', version=ONE, peerDependencies=dict(host=ONE), optionalDependencies=dict(extra=ONE)),
    dict(name='tool', version=ONE, dependencies=dict(common=ONE)),
    *[dict(name=name, version=ONE) for name in ('host', 'common', 'extra')],
    *[dict(name='shared', version=v) for v in (ONE, '1.1.0', '2.0.0')],
]
# Both parents need a private 1.x copy. The root has 2.x. The hoisted common
# package remains necessary even when npm omits its development-only requester.
PLACEMENTS = {
    **{'node_modules/'+name: ONE for name in ('left', 'right', 'plugin', 'tool', 'common', 'extra', 'host')},
    'node_modules/shared': '2.0.0',
    'node_modules/left/node_modules/shared': '1.1.0',
    'node_modules/right/node_modules/shared': '1.1.0',
}
OMIT = {'dev': 'tool', 'optional': 'extra', 'peer': 'host'}
MODES = [(), ('dev',), ('optional',), ('peer',), tuple(OMIT)]


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode()


@contextmanager
def registry():
    """Serve only the in-memory manifests and archives on a temporary loopback port."""
    routes = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path not in routes:
                self.send_error(404)
                return
            data = routes[self.path]
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream' if self.path.endswith('.tgz')
                             else 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(('127.0.0.1', 0), Handler) as server:
        url = f'http://127.0.0.1:{server.server_port}'
        metadata = {}
        for item in PACKAGES:
            name, version = item['name'], item['version']
            path = f'/{name}/-/{name}-{version}.tgz'
            archive = gzip.compress(layer(('package/package.json', encode(item))), mtime=0)
            routes[path] = archive
            integrity = 'sha512-'+base64.b64encode(hashlib.sha512(archive).digest()).decode()
            package = metadata.setdefault(name, dict(name=name, versions={}))
            package['dist-tags'] = {'latest': version}
            package['versions'][version] = dict(item, dist=dict(tarball=url+path, integrity=integrity))
        routes.update({'/'+name: encode(value) for name, value in metadata.items()})
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield url
        finally:
            server.shutdown()
            thread.join()


def run(argv, cwd, home):
    env = dict(HOME=str(home), PATH=os.environ['PATH'], SOURCE_DATE_EPOCH='0')
    return subprocess.check_output(argv, cwd=cwd, env=env, timeout=60)


def observe(npm_root, folder, home, mode):
    data = run(['node', PILOT/'observe.cjs', npm_root, mode], folder, home)
    return json.loads(data, object_pairs_hook=unique)


def layout(path, files):
    """One layer with the installed manifests only. No application manifest or lock."""
    blobs = path/'blobs/sha256'
    blobs.mkdir(parents=True)

    def blob(kind, data):
        digest = sha(data)
        (blobs/digest).write_bytes(data)
        return dict(mediaType='application/vnd.oci.image.'+kind, size=len(data), digest='sha256:'+digest)

    content = blob('layer.v1.tar', layer(*[('app/'+p+'/package.json', data) for p, data in sorted(files.items())]))
    config = dict(os='linux', architecture='amd64', rootfs=dict(type='layers', diff_ids=[content['digest']]))
    manifest = dict(schemaVersion=2, config=blob('config.v1+json', encode(config)), layers=[content])
    descriptor = blob('manifest.v1+json', encode(manifest))
    (path/'oci-layout').write_bytes(encode(dict(imageLayoutVersion='1.0.0')))
    (path/'index.json').write_bytes(encode(dict(schemaVersion=2, manifests=[descriptor])))
    return content['digest']


def expected_install(omitted):
    absent = {'node_modules/'+OMIT[group] for group in omitted}
    return {path: version for path, version in PLACEMENTS.items() if path not in absent}


def check_virtual(virtual):
    # This is the selected graph, before any omissions. A count would miss
    # a request redirected to the other parent's identical shared package.
    expected = [('', 'prod', 'node_modules/'+name) for name in ROOT['dependencies']]
    expected += [('', 'dev', 'node_modules/tool'),
                 ('node_modules/plugin', 'peer', 'node_modules/host'),
                 ('node_modules/plugin', 'optional', 'node_modules/extra')]
    for parent in ('left', 'right', 'tool'):
        path = 'node_modules/'+parent
        expected.append((path, 'prod', 'node_modules/common'))
        if parent != 'tool':
            expected.append((path, 'prod', path+'/node_modules/shared'))
    rows = Counter((p, p.split('/')[-1], v) for p, v in PLACEMENTS.items())
    require(Counter(map(tuple, virtual['rows'])) == rows, 'unexpected npm virtual inventory')
    require(not virtual['unmatched'] and Counter(map(tuple, virtual['edges'])) == Counter(expected),
            'unexpected npm virtual requests')


def check_actual(actual, virtual, files, omitted):
    expected = expected_install(omitted)
    require(files.keys() == expected.keys(), f'unexpected installed paths: {files.keys() ^ expected.keys()}')
    rows = Counter((p, p.split('/')[-1], v) for p, v in expected.items())
    require(Counter(map(tuple, actual['rows'])) == rows, 'unexpected npm installed inventory')
    packages = {(item['name'], item['version']): item for item in PACKAGES}
    for path, name, version in rows:
        require(json.loads(files[path], object_pairs_hook=unique) == packages[name, version],
                f'installed manifest differs at {path}')
    # This equivalence applies only to this fixture with independent omissions.
    edges = Counter((a, kind, b) for a, kind, b in virtual['edges'] if (not a or a in files) and b in files)
    require(Counter(map(tuple, actual['edges'])) == edges, 'unexpected npm installed dependencies')
    unmatched = Counter(('' if k == 'dev' else 'node_modules/plugin', k, OMIT[k]) for k in omitted)
    require(Counter((a, kind, name) for a, kind, name, _ in actual['unmatched']) == unmatched,
            'unexpected npm unmatched requests')


def installed_edges(actual):
    """Map the fixture's non-root npm requests to Ravel's installed metadata claims."""
    for owner, kind, target in actual['edges']:
        if not owner:
            continue
        field = {'prod': 'dependencies', 'peer': 'peerDependencies', 'optional': 'optionalDependencies'}[kind]
        name = target.split('/')[-1]
        # The fixture has matching private and hoisted caret requests and
        # exact hoisted requests. Its other hoisted requests retain their roles.
        conditions = [] if kind == 'prod' else [kind]
        if kind != 'prod' and target != f'{owner}/node_modules/{name}':
            conditions.append('resolution=ancestor_lookup')
        yield owner, target, 'depends_on', ' && '.join(conditions), f'/{field}/{name}'


def check_image(doc, actual, files, digest, omitted):
    paths = {f'oci:{digest}!/app/{p}/package.json': p for p in files}
    ids = {'root': ''}

    def source(evidence):
        path = paths[evidence['inputPath']]
        require(evidence['collector'] == 'node-package-json' and evidence['method'] == 'installed-metadata'
                and evidence['inputDigest'] == 'sha256:'+sha(files[path]), 'wrong installed evidence')
        return path

    rows = Counter()
    for item in doc['components']:
        require(item['id'] and item['id'] not in ids, 'duplicate or empty installed ID')
        evidence, = item['evidence']
        path = source(evidence)
        ids[item['id']] = path
        rows[path, item['name'], item['version']] += 1
    require(rows == Counter(map(tuple, actual['rows'])), 'installed occurrence mismatch')
    expected = Counter(installed_edges(actual))
    expected.update(('', p, 'installed', '', '') for p in files)
    reported = Counter()
    for edge in doc['edges']:
        owner, target = ids[edge['from']], ids[edge['to']]
        evidence = edge['evidence']
        require(source(evidence) == (owner or target), 'wrong installed edge evidence')
        reported[owner, target, edge['kind'], edge.get('condition', ''), evidence.get('pointer', '')] += 1
    require(reported == expected, f'installed edges missing {expected-reported}, extra {reported-expected}')
    missing = Counter((issue['scope'], issue['name']) for issue in doc['coverage']['issues']
                      if issue['code'] == 'conditional_dependency_unresolved')
    require(missing == Counter(('plugin', OMIT[k]) for k in omitted if k != 'dev'), 'wrong omitted diagnostics')


def measure(cli, npm_root, home, version):
    manifest = encode(ROOT)

    def install(name, url, flags, lock=None):
        folder = home/name
        folder.mkdir()
        (folder/MANIFEST).write_bytes(manifest)
        if lock is not None:
            (folder/LOCK).write_bytes(lock)
        run(['node', npm_root/'bin/npm-cli.js', *flags, '--registry', url, '--cache', home/'cache',
             '--lockfile-version', str(version), '--install-strategy=hoisted', '--ignore-scripts',
             '--no-audit', '--no-fund', '--no-update-notifier', '--fetch-retries=0'], folder, home)
        require((folder/MANIFEST).read_bytes() == manifest, 'npm changed the root manifest')
        if lock is not None:
            require((folder/LOCK).read_bytes() == lock, 'npm ci changed the lock')
        return folder

    with registry() as url:
        fresh = install('fresh', url, ['install'])
    locked = home/'locked'
    locked.mkdir()
    lock = (fresh/LOCK).read_bytes()
    require(json.loads(lock)['lockfileVersion'] == version, 'wrong npm lock generation')
    (locked/LOCK).write_bytes(lock)
    (locked/MANIFEST).write_bytes(manifest)
    virtual = observe(npm_root, locked, home, '--graph')
    check_virtual(virtual)
    subject = run([cli, 'scan', LOCK, '--format', 'ravel-json'], locked, home)
    diff = compare_graph(virtual, subject, lock, manifest)
    require(not any(d['missing'] or d['extra'] for d in (diff, diff['placements'])), f'lock mismatch: {diff}')
    print(f"### npm {virtual['npm']} / Arborist {virtual['arborist']} / Node {virtual['node']} / lock v{version}\n")
    print(f"Selected {len(virtual['rows'])} placements and {len(virtual['edges'])} requests including the root.\n")
    print('| Install | Packages | Installed dependencies |')
    print('| --- | ---: | ---: |')

    def check(folder, omitted):
        # Remove both npm indexes from the observation, keeping the actual tree intact.
        (folder/LOCK).rename(home/(folder.name+'-lock.json'))
        (folder/'node_modules/.package-lock.json').rename(home/(folder.name+'-hidden.json'))
        files = {p.parent.relative_to(folder).as_posix(): p.read_bytes()
                 for p in (folder/'node_modules').rglob(MANIFEST)}
        actual = observe(npm_root, folder, home, '--actual')
        check_actual(actual, virtual, files, omitted)
        image = home/(folder.name+'-image')
        digest = layout(image, files)
        raw = run([cli, 'scan', image.name, '--manager', 'oci', '--format', 'ravel-json',
                   '--platform', 'linux/amd64', '--no-cache'], home, home)
        check_image(json.loads(raw, object_pairs_hook=unique), actual, files, digest, omitted)
        print(f'| {folder.name} | {len(files)} | {len(list(installed_edges(actual)))} |')

    check(fresh, ())
    for omitted in MODES:
        options = ['ci', '--offline', *('--omit='+group for group in omitted)]
        check(install(' '.join(options), url, options, lock), omitted)
    print()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('--npm-root', type=Path, required=True)
    args = parser.parse_args()
    for version in (2, 3):
        with tempfile.TemporaryDirectory() as tmp:
            measure(args.ravel.resolve(strict=True), args.npm_root.resolve(strict=True),
                    Path(tmp).resolve(), version)


if __name__ == '__main__':
    main()
