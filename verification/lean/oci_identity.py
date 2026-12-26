"""Measure one immutable OCI layout without consulting the scan or a registry."""
from contextlib import nullcontext
import gzip
import hashlib
import os
from pathlib import Path
import re
import stat
import zlib

METADATA = 8 << 20
BUDGET = 4 << 30
LAYERS = 128
MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
CONFIG = 'application/vnd.oci.image.config.v1+json'
INDEX = 'application/vnd.oci.image.index.v1+json'
TAR = 'application/vnd.oci.image.layer.v1.tar'
GZIP = TAR + '+gzip'
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


class Rejected(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def require(condition, code, status='invalid_input'):
    if not condition:
        raise Rejected(status, code)


def metadata_number(token):
    # Only schema versions and byte counts are inspected. Keep other JSON
    # numbers opaque without rounding or exceeding Python's conversion limits.
    # A tuple cannot be mistaken for a JSON string, array or integer.
    if re.fullmatch(r'0|[1-9][0-9]{0,19}', token):
        return int(token)
    return (token,)


def descriptor(item, supported):
    require(isinstance(item, dict), 'descriptor')
    require(item.get('mediaType') in supported, 'media_type', 'unsupported')
    # Layout writers can mirror the config media type on a manifest descriptor.
    if 'artifactType' in item:
        require(item['mediaType'] == MANIFEST and item['artifactType'] == CONFIG,
                'artifact_type', 'unsupported')
    digest = item.get('digest')
    require(isinstance(digest, str) and DIGEST.fullmatch(digest), 'descriptor_digest')
    require(type(item.get('size')) is int and item['size'] >= 0, 'descriptor_size')
    return digest


def select(index, platform):
    require(index.get('schemaVersion') == 2 and type(index['schemaVersion']) is int, 'index_schema')
    require(index.get('mediaType', INDEX) == INDEX, 'index_type', 'unsupported')
    items = index.get('manifests')
    require(isinstance(items, list) and items, 'index_manifests')
    matching = []
    for item in items:
        descriptor(item, (MANIFEST,))
        if 'platform' not in item:
            require(len(items) == 1, 'unlabelled_platform', 'unsupported')
            matching.append(item)
            continue
        p = item['platform']
        require(isinstance(p, dict) and all(isinstance(p.get(k), str) and p[k] for k in
                                           ('os', 'architecture')) and isinstance(p.get('variant', ''), str),
                'index_platform')
        if (p['os'], p['architecture'], p.get('variant', '')) == platform:
            matching.append(item)
    require(matching, 'platform_missing', 'mismatch')
    require(len(matching) == 1, 'ambiguous_platform', 'unsupported')
    return matching[0]


class Stored:
    """Hash exactly the compressed bytes consumed by the decoder."""
    def __init__(self, stream, size):
        self.stream, self.remaining = stream, size
        self.digest = hashlib.sha256()

    def read(self, n=-1):
        data = self.stream.read(min(self.remaining + 1, n if n >= 0 else self.remaining + 1))
        self.remaining -= len(data)
        require(self.remaining >= 0, 'blob_grew', 'inconclusive')
        self.digest.update(data)
        return data


def measure(path, item, remaining, sink=None):
    expanded, count = hashlib.sha256(), 0
    with path.open('rb') as f:
        stored = Stored(f, item['size'])
        compressed = item['mediaType'] == GZIP
        if compressed:
            require(item['size'] > 0, 'empty_gzip')
        reader = gzip.GzipFile(fileobj=stored, mode='rb') if compressed else stored
        try:
            while chunk := reader.read(1 << 20):
                count += len(chunk)
                require(count <= remaining, 'expanded_limit', 'inconclusive')
                expanded.update(chunk)
                if sink is not None:
                    sink.write(chunk)
        except (gzip.BadGzipFile, EOFError, zlib.error) as error:
            raise Rejected('invalid_input', 'gzip_stream') from error
        finally:
            if compressed:
                reader.close()
        require(stored.remaining == 0 and not stored.read(1), 'incomplete_blob')
        digest = 'sha256:' + stored.digest.hexdigest()
        require(digest == item['digest'], 'blob_digest')
        return count, [item['mediaType'], digest, str(os.fstat(f.fileno()).st_size),
                       'sha256:' + expanded.hexdigest()]


TAR_BYTES = 128 << 20
MEMBERS = 16384
NAMES = 2 << 20


class Inventory:
    def __init__(self):
        self.layers = []
        self.count = self.names = 0

    def add(self, diff, size, rows):
        self.count += len(rows)
        require(self.count <= MEMBERS, 'tar_limit', 'inconclusive')
        # Conflicts are local to a layer. A later layer may reuse any path.
        paths = {}
        start = 0
        for row in rows:
            # Reject a broken reader/launcher interface before publishing any rows.
            offsets = ('start', 'header', 'data', 'size', 'next')
            require(isinstance(row, dict) and row.keys() == {*offsets, 'name', 'kind', 'link'}
                    and all(type(row[k]) is int and row[k] >= 0 for k in offsets)
                    and isinstance(row['name'], str) and row['name'] and isinstance(row['link'], str)
                    and row['kind'] in ('file', 'directory', 'hardlink', 'symlink')
                    and start == row['start'] <= row['header'] and row['header'] % 512 == 0
                    and row['data'] == row['header'] + 512
                    and row['next'] == row['data'] + ((row['size'] + 511) // 512) * 512,
                    'reader_failure', 'inconclusive')
            start = row['next']
            self.names += len(row['name'].encode()) + len(row['link'].encode())
            path = row['name'].removesuffix('/')
            require(self.names <= NAMES and path.count('/') < 256 and len(path.encode()) <= 4096,
                    'tar_limit', 'inconclusive')
            require(path not in paths, 'tar_duplicate', 'unsupported')
            paths[path] = row['kind']
        require(start + 1024 <= size and size % 512 == 0, 'reader_failure', 'inconclusive')
        for path in paths:
            parent = path.rpartition('/')[0]
            while parent:
                require(paths.get(parent, 'directory') == 'directory', 'tar_parent', 'unsupported')
                parent = parent.rpartition('/')[0]
        self.layers.append(dict(diffID=diff, bytes=size, members=rows))


FS_BYTES = 512 << 20
FS_PATHS = 32768


class Filesystem:
    """Retain the measured streams privately. No archive path is opened."""
    def __init__(self):
        self.files = []
        self.total = 0
        self.sources = {}
        self.blobs = []

    def keep(self, spool, size, rows, blob):
        self.total += size
        require(self.total <= FS_BYTES, 'fs_limit', 'inconclusive')
        layer = len(self.files)
        path = spool.with_name(f'layer-{layer}.tar')
        spool.rename(path)
        self.files.append(path)
        self.blobs.append(blob)
        with path.open('rb') as stream:
            for row in rows:
                if row['kind'] != 'file':
                    continue
                stream.seek(row['data'])
                digest = hashlib.sha256()
                left = row['size']
                while left:
                    part = stream.read(min(1 << 20, left))
                    require(part, 'fs_short_read', 'inconclusive')
                    digest.update(part)
                    left -= len(part)
                self.sources[layer, row['header']] = dict(
                    data=row['data'], size=row['size'], sha256=digest.hexdigest())

    def database(self, entries, inventories):
        target = '/var/lib/dpkg/status'
        row = next((e for e in entries if e['path'] == target), None)
        if any((e['path'].startswith(target+'.d/') and not e['path'].endswith('.md5sums'))
               or (e['path'] == target+'.d' and e['kind'] != 'directory') for e in entries):
            raise Rejected('unsupported', 'dpkg_mixed' if row else 'dpkg_fragments')
        if row is None:
            # A lexical miss below a directory alias says nothing about
            # whether dpkg could reach the database at runtime.
            if any(e['kind'] == 'symlink' and target.startswith(e['path']+'/') for e in entries):
                raise Rejected('unsupported', 'dpkg_indirect')
            existed = any(m['name'] == target[1:] and m['kind'] == 'file'
                          for layer in inventories for m in layer['members'])
            raise Rejected('unsupported', 'dpkg_removed' if existed else 'dpkg_missing')
        require(row['kind'] == 'file', 'dpkg_not_regular', 'unsupported')
        return dict(row, blob=self.blobs[row['layer']])

    def project(self, entries):
        require(isinstance(entries, list) and len(entries) <= FS_PATHS, 'reader_failure', 'inconclusive')
        paths = {}
        for e in entries:
            require(isinstance(e, dict) and isinstance(e.get('path'), str) and e['path'].startswith('/')
                    and e['path'] != '/' and e['path'] not in paths, 'reader_failure', 'inconclusive')
            kind = e.get('kind')
            fields = {'path', 'kind'}
            if kind in ('file', 'hardlink'):
                fields.update(('layer', 'header'))
                require(type(e.get('layer')) is int and type(e.get('header')) is int
                        and (e['layer'], e['header']) in self.sources, 'reader_failure', 'inconclusive')
            if kind in ('symlink', 'hardlink'):
                fields.add('link')
                require(isinstance(e.get('link'), str) and e['link'], 'reader_failure', 'inconclusive')
            if kind == 'symlink':
                fields.add('resolved')
            require(kind in ('file', 'directory', 'symlink', 'hardlink') and e.keys() == fields,
                    'reader_failure', 'inconclusive')
            if kind in ('file', 'hardlink'):
                e.update(self.sources[e['layer'], e['header']])
            paths[e['path']] = e
        for e in entries:
            if e.get('resolved') is not None:
                dest = e['resolved']
                require(isinstance(dest, str) and (dest == '/' or (dest in paths and
                        paths[dest]['kind'] != 'symlink')), 'reader_failure', 'inconclusive')
        return [paths[p] for p in sorted(paths)]


def prepare(args, source, work, decode, stamp, inspect=None):
    layout = Path(args.input)
    pin = args.manifest_digest
    require(DIGEST.fullmatch(pin), 'manifest_pin')
    match = re.fullmatch(r'linux/([a-z0-9]+)(?:/([a-z0-9._-]+))?', args.platform)
    require(match, 'platform', 'unsupported')
    arch, variant = match.groups('')
    files = {}
    blobs = layout/'blobs'/'sha256'
    for directory in (layout, layout/'blobs', blobs):
        require(stat.S_ISDIR(directory.lstat().st_mode), 'layout_directory', 'unsupported')

    def track(path, limit, item=None):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode), 'layout_file', 'unsupported')
        require(info.st_size <= limit, 'layout_limit', 'inconclusive')
        if item is not None:
            require(info.st_size == item['size'], 'blob_size')
        require(files.setdefault(path, stamp(info)) == stamp(info), 'snapshot_changed', 'inconclusive')
        return info.st_size

    def metadata(name, path, item=None):
        size = track(path, METADATA, item)
        with path.open('rb') as stream:
            data = stream.read(size+1)
        require(len(data) == size, 'snapshot_changed', 'inconclusive')
        digest = hashlib.sha256(data).hexdigest()
        if item is not None:
            require('sha256:' + digest == item['digest'], 'blob_digest')
        source['sha256' if name == 'manifest' else name+'Sha256'] = digest
        obj = decode(data, parse_int=metadata_number, parse_float=metadata_number)
        require(isinstance(obj, dict), 'metadata_object')
        (work/name).write_bytes(data)
        return obj

    marker = metadata('layout', layout/'oci-layout')
    require(marker.get('imageLayoutVersion') == '1.0.0', 'layout_version', 'unsupported')
    index = metadata('index', layout/'index.json')
    selected = select(index, ('linux', arch, variant))
    require(selected['digest'] == pin, 'manifest_pin', 'mismatch')
    manifest = metadata('manifest', blobs/pin[7:], selected)
    require(manifest.get('schemaVersion') == 2 and type(manifest['schemaVersion']) is int, 'manifest_schema')
    require(manifest.get('mediaType', MANIFEST) == MANIFEST and 'artifactType' not in manifest,
            'manifest_type', 'unsupported')
    config = manifest.get('config')
    digest = descriptor(config, (CONFIG,))
    cfg = metadata('config', blobs/digest[7:], config)
    require((cfg.get('os'), cfg.get('architecture'), cfg.get('variant', '')) ==
            ('linux', arch, variant), 'config_platform', 'mismatch')
    root = cfg.get('rootfs')
    layers = manifest.get('layers')
    require(isinstance(root, dict) and root.get('type') == 'layers' and
            isinstance(root.get('diff_ids'), list) and isinstance(layers, list) and
            len(root['diff_ids']) == len(layers), 'layer_count')
    require(len(layers) <= LAYERS, 'layer_limit', 'inconclusive')
    args_lean = [work/'index', work/'manifest', work/'config', work/'subject', pin, arch,
                 variant, 'sha256:'+source['sha256'], 'sha256:'+source['configSha256']]
    raw = expanded = BUDGET
    for item, diff in zip(layers, root['diff_ids'], strict=True):
        path = blobs/descriptor(item, (TAR, GZIP))[7:]
        raw -= track(path, raw, item)
        # Reuse one private file, never a path from an archive header.
        spool = work/'layer.tar'
        with (spool.open('wb') if inspect else nullcontext()) as sink:
            limit = min(expanded, TAR_BYTES) if inspect else expanded
            size, observation = measure(path, item, limit, sink)
        expanded -= size
        require(observation[-1] == diff, 'diff_id')
        if inspect:
            inspect(spool, diff, size, item['digest'])
        args_lean.extend(observation)
    return args_lean, len(layers), files
