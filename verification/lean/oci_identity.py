"""Measure one immutable OCI layout without consulting the scan or a registry."""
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


def measure(path, item, remaining):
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


def prepare(args, source, work, decode, stamp):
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
        size, observation = measure(path, item, expanded)
        expanded -= size
        require(observation[-1] == diff, 'diff_id')
        args_lean.extend(observation)
    return args_lean, len(layers), files
