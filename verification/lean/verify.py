#!/usr/bin/env python3
"""Check a native Ravel document against a dpkg database, npm, pnpm, Yarn Berry, uv or Poetry lockfile, pinned OCI layout or tracked Git tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

GIT = 'git-tree-discovery-v1'
GIT_REVISION = '@GIT_SHA256@'
GRAPH = 'dpkg-dependency-graph-v1'
GRAPH_REVISION = '@GRAPH_SHA256@'
DEPENDENCIES = 'dependency-edges'
PROFILE = 'dpkg-status-inventory-v1'
REVISION = '@SPEC_SHA256@'
NPM = 'npm-lock-v2v3-inventory-v1'
NPM_REVISION = '@NPM_SHA256@'
NPM_GRAPH = 'npm-lock-v2v3-graph-v1'
NPM_GRAPH_REVISION = '@NPM_GRAPH_SHA256@'
PNPM_GRAPH = 'pnpm-lock-v9-graph-v1'
PNPM_GRAPH_REVISION = '@PNPM_GRAPH_SHA256@'
YARN_GRAPH = 'yarn-berry-graph-v1'
YARN_GRAPH_REVISION = '@YARN_GRAPH_SHA256@'
UV_GRAPH = 'uv-lock-graph-v1'
POETRY_GRAPH = 'poetry-lock-graph-v1'
PYTHON_GRAPH_REVISION = '@PYTHON_GRAPH_SHA256@'
LOCK_MANAGERS = {NPM: 'npm', NPM_GRAPH: 'npm', PNPM_GRAPH: 'pnpm', YARN_GRAPH: 'yarn',
                 UV_GRAPH: 'uv', POETRY_GRAPH: 'poetry'}
GRAPH_PROFILES = (GRAPH, NPM_GRAPH, PNPM_GRAPH, YARN_GRAPH, UV_GRAPH, POETRY_GRAPH)
OCI = 'oci-layout-identity-v1'
OCI_REVISION = '@OCI_SHA256@'
TAR = 'oci-tar-inventory-v1'
TAR_REVISION = '@TAR_SHA256@'
FS = 'oci-final-filesystem-v1'
FS_REVISION = '@FS_SHA256@'
IMAGE_DPKG = 'oci-dpkg-status-inventory-v1'
IMAGE_DPKG_REVISION = '@IMAGE_DPKG_SHA256@'
IMAGE_CLAIMS = ['oci-dpkg-occurrences', 'oci-dpkg-evidence', 'oci-dpkg-membership']
LOCK = 'oci-lock-correlation-v1'
LOCK_REVISION = '@LOCK_SHA256@'
OCI_PROFILES = (OCI, TAR, FS, IMAGE_DPKG, LOCK)
PLACEMENTS = 'locked-package-placements'
READER = Path(__file__).resolve().with_name('dpkg-reader')
LIMIT = 128 * 1024 * 1024
TIMEOUT = 30
INVENTORY = 'recorded-installed-occurrences'
EVIDENCE = 'occurrence-evidence'
MEMBERSHIP = 'installed-membership'
CLAIMS = [INVENTORY, EVIDENCE, MEMBERSHIP]
EXCLUDED = ['dependency-edges', 'origin', 'actual-installed-file-presence',
            'purl', 'licenses', 'image-layers', 'exported-documents']
INVALID = {'malformed_json', 'invalid_candidate', 'status_grammar', 'duplicate_key',
           'non_json_number', 'invalid_line', 'invalid_evidence', 'evidence_count',
           'invalid_source', 'invalid_component', 'invalid_components', 'invalid_edge',
           'invalid_edges', 'invalid_manager', 'invalid_schemaVersion'}
MISMATCH = {'source': EVIDENCE, 'input_snapshot': EVIDENCE, 'component_ids': INVENTORY,
            'component_or_evidence': EVIDENCE, 'occurrence_or_line': INVENTORY,
            'installed_membership': MEMBERSHIP, 'edge_endpoints': MEMBERSHIP}


def mismatch_codes(profile):
    if profile not in LOCK_MANAGERS:
        return MISMATCH
    manager = LOCK_MANAGERS[profile]
    return {manager + '_source': EVIDENCE, manager + '_components': PLACEMENTS,
            'component_ids': PLACEMENTS, manager + '_placements': PLACEMENTS,
            manager + '_component_or_evidence': None}


class Failure(Exception):
    def __init__(self, status, code, line=0):
        self.status, self.code, self.line = status, code, line


def invalid(code):
    raise Failure('invalid_input', code)


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            invalid('duplicate_key')
        obj[key] = value
    return obj


def decode(data, *, parse_int=int, parse_float=float):
    try:
        doc = json.loads(data.decode('utf-8'), object_pairs_hook=unique,
                         parse_int=parse_int, parse_float=parse_float,
                         parse_constant=lambda _: invalid('non_json_number'))
        # Reject unpaired surrogate escapes even in unscored fields.
        json.dumps(doc, ensure_ascii=False, allow_nan=False).encode('utf-8')
        return doc
    except ValueError:
        invalid('malformed_json')


def stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def snapshot(path, record):
    before = os.stat(path)
    if not stat.S_ISREG(before.st_mode):
        raise Failure('unsupported', 'not_regular_file')
    if before.st_size > LIMIT:
        raise Failure('inconclusive', 'byte_limit')
    with open(path, 'rb') as stream:
        data = stream.read(before.st_size + 1)
        if stamp(before) != stamp(os.fstat(stream.fileno())) or len(data) != before.st_size:
            raise Failure('inconclusive', 'snapshot_changed')
    record['sha256'] = hashlib.sha256(data).hexdigest()
    return data, stamp(before)


def file_hash(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def copy_snapshot(path, record, dest):
    data, original = snapshot(path, record)
    dest.write_bytes(data)
    return original


def execute(raw, doc, path, sha, profile):
    mode = {NPM: '--check-npm', NPM_GRAPH: '--check-npm-graph', PNPM_GRAPH: '--check-pnpm-graph',
            YARN_GRAPH: '--check-yarn-graph',
            UV_GRAPH: '--check-uv-graph',
            POETRY_GRAPH: '--check-poetry-graph',
            GRAPH: '--check-dependencies', PROFILE: '--check'}[profile]
    result = subprocess.run([READER, mode, raw, doc, path, 'sha256:'+sha],
                            capture_output=True, timeout=TIMEOUT)
    return inventory_result(result, profile)


def inventory_result(result, profile, image=False):
    is_lock = profile in LOCK_MANAGERS
    graph = profile in GRAPH_PROFILES
    invalid_codes = ({'malformed_json', 'non_json_number', 'duplicate_key', 'lock_structure', 'invalid_candidate'}
                     if is_lock else INVALID)
    unsupported = (('lockfile_version', 'lock_feature', 'lock_placement', 'lock_record')
                   if is_lock else ('schema_version', 'manager', 'version_syntax'))
    if image:
        invalid_codes = invalid_codes | {'status_binding'}
    mismatch = mismatch_codes(profile)
    if graph:
        if not is_lock:
            unsupported += ('dependency_syntax',)
        mismatch = {*mismatch, 'dependency_edges'}
    if image:
        mismatch = {*mismatch, 'dpkg_projection'}
    try:
        reply = decode(result.stdout)
    except Failure as exc:
        raise Failure('inconclusive', 'reader_failure') from exc
    if isinstance(reply, dict):
        status = reply.pop('status', None)
        if (is_lock and result.returncode == 0 and status == 'accepted'
                and set(reply) == ({'placements', 'edges'} if graph else {'placements'})
                and all(type(n) is int and n >= 0 for n in reply.values())):
            return reply
        if (not is_lock and result.returncode == 0 and status == 'accepted'
                and set(reply) == {'installed', 'components', 'edges'}
                and all(type(n) is int and n >= 0 for n in reply.values())
                and reply['installed'] == reply['components'] <= reply['edges']):
            return reply
        line = reply.get('line')
        if result.returncode == 1 and type(line) is int and line >= 0:
            code = reply.get('code')
            if status == 'mismatch' and isinstance(code, str) and code in mismatch:
                raise Failure(status, code, line)
            if status == 'invalid_input' and isinstance(code, str) and code in invalid_codes:
                raise Failure(status, code, line)
            if status == 'unsupported' and code in unsupported:
                raise Failure(status, code, line)
            if status == 'inconclusive':
                raise Failure(status, 'reader_limit_or_io', line)
    raise Failure('inconclusive', 'reader_failure')


def read_archive(mode, files, field):
    proc = subprocess.run([READER, mode, *files], capture_output=True, timeout=TIMEOUT)
    try:
        reply = decode(proc.stdout)
    except Failure as error:
        raise Failure('inconclusive', 'reader_failure') from error
    if proc.returncode == 1:
        for status, code in [('inconclusive', 'tar_limit'), ('unsupported', 'tar_feature'),
                             ('invalid_input', 'tar_structure'), ('unsupported', 'fs_feature'),
                             ('invalid_input', 'fs_marker'), ('inconclusive', 'fs_limit')]:
            if reply == dict(status=status, code=code, line=0):
                raise Failure(status, code)
    if (proc.returncode != 0 or not isinstance(reply, dict) or reply.get('status') != 'accepted'
            or not isinstance(reply.get(field), list)):
        raise Failure('inconclusive', 'reader_failure')
    return reply[field]


def verify_git(args):
    import git_discovery as discovery
    source = dict(kind='git-commit', path=args.input, commit=args.commit, sha256=None)
    subject = dict(format='ravel-json', path=args.sbom, sha256=None)
    report = dict(schemaVersion='2', profile=GIT, stage='draft', input=source, subject=subject,
                  specRevision=GIT_REVISION, verifierBuild=None, counts={}, diagnostics=[],
                  limits=dict(bytesPerFile=LIMIT, readerSeconds=TIMEOUT, **discovery.LIMITS),
                  assumptions=['The caller supplies the tracked commit. Untracked files and submodule contents are out of scope.',
                               'Git access, object hashing, tree enumeration, routing and child projection are trusted.',
                               'Only selected npm locks receive a package content check.'])

    def check_child(raw, doc, path, sha):
        try:
            return execute(raw, doc, path, sha, NPM)
        except Failure as exc:
            exc.path, exc.manager = path, 'npm'
            raise

    try:
        report['verifierBuild'] = dict(launcherSha256=file_hash(__file__), readerSha256=file_hash(READER),
                                       discoverySha256=file_hash(discovery.__file__))
        raw, original = snapshot(args.sbom, subject)
        with tempfile.TemporaryDirectory() as tmp:
            counts = discovery.check(args.input, source, decode(raw), Path(tmp), decode, check_child)
        if original != stamp(os.stat(args.sbom)):
            raise Failure('inconclusive', 'snapshot_changed')
    except (Failure, discovery.Rejected) as exc:
        report['status'] = exc.status
        diagnosis = dict(code=exc.code, line=getattr(exc, 'line', 0))
        if getattr(exc, 'path', None):
            diagnosis.update(path=exc.path, manager=exc.manager)
        report['diagnostics'].append(diagnosis)
    except (OSError, RecursionError, MemoryError, subprocess.TimeoutExpired) as exc:
        report['status'] = 'inconclusive'
        report['diagnostics'].append(dict(code=type(exc).__name__, line=0))
    else:
        report.update(status='verified', counts=counts)
    verified = report['status'] == 'verified'
    report['claims'] = [
        dict(dimension='tracked-input-routing', status='verified' if verified else 'not_checked'),
        dict(dimension='tracked-npm-placements',
             status='verified' if report['counts'].get('npmLocks') else 'not_checked'),
        *(dict(dimension=k, status='not_checked') for k in (INVENTORY, EVIDENCE, MEMBERSHIP, *EXCLUDED))]
    return report


def verify_oci(args):
    import oci_identity as oci
    dpkg = args.profile == IMAGE_DPKG
    lock = args.profile == LOCK
    tar = args.profile != OCI
    fs = oci.Filesystem() if args.profile in (FS, IMAGE_DPKG, LOCK) else None
    inventory = oci.Inventory()

    def inspect(path, diff, size, blob):
        rows = read_archive('--tar-inventory', [path], 'members')
        inventory.add(diff, size, rows)
        if fs:
            fs.keep(path, size, rows, blob)

    source = dict(kind='oci-image-layout', path=args.input, sha256=None,
                  manifestDigest=args.manifest_digest, platform=args.platform)
    subject = dict(format='ravel-json', path=args.sbom, sha256=None)
    report = dict(schemaVersion='2', profile=args.profile, stage='draft', input=source, subject=subject,
                  specRevision={OCI: OCI_REVISION, TAR: TAR_REVISION, FS: FS_REVISION,
                                IMAGE_DPKG: IMAGE_DPKG_REVISION, LOCK: LOCK_REVISION}[args.profile],
                  verifierBuild=None, counts={}, diagnostics=[],
                  limits=dict(bytesPerFile=LIMIT, readerSeconds=TIMEOUT, metadataBytes=oci.METADATA,
                              layers=oci.LAYERS, storedBytes=oci.BUDGET, expandedBytes=oci.BUDGET),
                  assumptions=['Caller supplies an immutable layout, platform and independent manifest pin.',
                               'I/O, hashing, decompression, measurement arguments and runtime are trusted.'])
    if tar:
        report['limits'].update(tarBytesPerLayer=oci.TAR_BYTES, members=oci.MEMBERS, nameBytes=oci.NAMES)
        report['assumptions'].append('Layer-local conflict checks and report serialization are trusted.')
    if fs:
        report['limits'].update(filesystemBytes=oci.FS_BYTES, filesystemPaths=oci.FS_PATHS,
                                plannedPaths=65536, filesystemRowBytes=8 << 20)
        report['assumptions'].append('Private layer storage and per-file byte hashing are trusted.')
    if lock:
        import oci_correlation as correlation
        report['limits'].update(lockMetadataBytes=correlation.METADATA_BYTES,
                                lockRowsPerKind=correlation.LIMIT, lockDocumentBytes=correlation.DOCUMENT_BYTES)
        report['assumptions'].append('Lock and install readers, SBOM projection and the normalized JSON bridge '
                                     'are trusted. Correlation does not prove installation from the lock.')
    if dpkg:
        report['limits'].update(stanzas=200000, exclusiveLineBytes=2097152)
        report['assumptions'].append('Only the main dpkg status file is in scope. Fragment exclusion is trusted.')
    line = 0
    try:
        report['verifierBuild'] = dict(launcherSha256=file_hash(__file__), readerSha256=file_hash(READER),
                                       ociSha256=file_hash(oci.__file__))
        if lock:
            report['verifierBuild']['correlationSha256'] = file_hash(correlation.__file__)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            original = copy_snapshot(args.sbom, subject, work/'subject')
            params, count, files = oci.prepare(args, source, work, decode, stamp, inspect if tar else None)

            def check_snapshot():
                if original != stamp(os.stat(args.sbom)) or any(stamp(p.lstat()) != s for p, s in files.items()):
                    raise Failure('inconclusive', 'snapshot_changed')

            result = subprocess.run([READER, '--check-oci', *params], capture_output=True, timeout=TIMEOUT)
            check_snapshot()
            try:
                reply = decode(result.stdout)
            except Failure as error:
                raise Failure('inconclusive', 'reader_failure') from error
            if result.returncode == 1 and reply == dict(status='mismatch', code='oci_identity', line=0):
                raise Failure('mismatch', 'oci_identity')
            if result.returncode == 1:
                for code in ('duplicate_key', 'non_json_number', 'malformed_json'):
                    if reply == dict(status='invalid_input', code=code, line=0):
                        invalid(code)
            if (result.returncode != 0 or reply != dict(status='accepted', layers=count)
                    or type(reply['layers']) is not int):
                raise Failure('inconclusive', 'reader_failure')
            if fs:
                entries = fs.project(read_archive('--filesystem', fs.files, 'entries'))
                check_snapshot()
            if lock:
                seen, pins = correlation.prepare(fs, entries, work, decode)
                result = subprocess.run([READER, '--check-correlation', work/'facts'],
                                        capture_output=True, timeout=TIMEOUT)
                check_snapshot()
                try:
                    reply = decode(result.stdout)
                except Failure as error:
                    raise Failure('inconclusive', 'reader_failure') from error
                if result.returncode == 1 and reply == dict(status='mismatch', code='lock_correlation', line=0):
                    raise Failure('mismatch', 'lock_correlation')
                if (result.returncode or not isinstance(reply, dict) or reply.get('status') != 'accepted'
                        or set(reply) != {'status', 'observations', 'declarations', 'correlations'}
                        or any(type(reply[k]) is not int for k in reply if k != 'status')
                        or reply['observations'] != seen or reply['declarations'] != pins
                        or not 0 <= reply['correlations'] <= seen):
                    raise Failure('inconclusive', 'reader_failure')
                counts = dict(observations=seen, declarations=pins, correlations=reply['correlations'])
            if dpkg:
                db = fs.database(entries, inventory.layers)
                result = subprocess.run(
                    [READER, '--filesystem-dpkg', work/'subject', args.platform, db['blob'],
                     'sha256:'+db['sha256'], str(db['layer']), str(db['header']), str(db['size']), *fs.files],
                    capture_output=True, timeout=TIMEOUT)
                check_snapshot()
                counts = inventory_result(result, PROFILE, image=True)
                if counts['installed'] != counts['edges']:
                    raise Failure('inconclusive', 'reader_failure')
    except (Failure, oci.Rejected) as exc:
        status, code = exc.status, exc.code
        line = getattr(exc, 'line', 0)
    except (OSError, RecursionError, MemoryError, subprocess.TimeoutExpired) as exc:
        status, code = 'inconclusive', type(exc).__name__
    else:
        status, code = 'verified', ''
        report['counts'] = dict(layers=count)
        if tar:
            report['counts']['members'] = inventory.count
            report['tarInventory'] = inventory.layers
        if fs:
            report['counts']['paths'] = len(entries)
            report['finalFilesystem'] = entries
        if dpkg:
            report['dpkgStatus'] = db
        if dpkg or lock:
            report['counts'].update(counts)
    if code:
        report['diagnostics'].append(dict(code=code, line=line))
    report['status'] = status
    report['claims'] = [dict(dimension=k, status='verified' if status == 'verified' else 'not_checked')
                        for k in ('selected-manifest', 'ordered-layer-identity')]
    report['claims'].append(dict(dimension='tar-inventory',
                                 status='verified' if tar and status == 'verified' else 'not_checked'))
    report['claims'].append(dict(dimension='final-filesystem',
                                 status='verified' if fs and status == 'verified' else 'not_checked'))
    if lock:
        report['claims'].append(dict(dimension='lock-correlation',
                                     status='verified' if status == 'verified' else 'not_checked'))
    if dpkg:
        report['claims'].extend(dict(dimension=k, status='verified' if status == 'verified' else 'not_checked')
                                for k in IMAGE_CLAIMS)
    report['claims'].extend(dict(dimension=k, status='not_checked') for k in
                            (INVENTORY, EVIDENCE, MEMBERSHIP, *EXCLUDED))
    return report


def verify(args):
    path = args.input if args.source_path is None else args.source_path
    is_lock = args.profile in LOCK_MANAGERS
    claims = [PLACEMENTS, EVIDENCE] if is_lock else CLAIMS
    excluded = EXCLUDED + ([MEMBERSHIP, 'project-root'] if is_lock else [])
    mismatch = mismatch_codes(args.profile)
    graph = args.profile in GRAPH_PROFILES
    if graph:
        claims = claims + [DEPENDENCIES]
        excluded = [key for key in excluded if key != DEPENDENCIES]
        mismatch = dict(mismatch, dependency_edges=DEPENDENCIES)
    limits = dict(bytesPerFile=LIMIT, readerSeconds=TIMEOUT)
    if not is_lock:
        limits.update(stanzas=200000, exclusiveLineBytes=2097152)
    kind = LOCK_MANAGERS[args.profile] + '-lock-file' if is_lock else 'dpkg-status-file'
    source = dict(kind=kind, path=path, sha256=None)
    subject = dict(format='ravel-json', path=args.sbom, sha256=None)
    revisions = {PROFILE: REVISION, GRAPH: GRAPH_REVISION, NPM: NPM_REVISION, NPM_GRAPH: NPM_GRAPH_REVISION,
                 PNPM_GRAPH: PNPM_GRAPH_REVISION, YARN_GRAPH: YARN_GRAPH_REVISION,
                 UV_GRAPH: PYTHON_GRAPH_REVISION, POETRY_GRAPH: PYTHON_GRAPH_REVISION}
    report = dict(schemaVersion='2', profile=args.profile, stage='draft' if graph else 'formal', input=source,
                  subject=subject, specRevision=revisions.get(args.profile, REVISION),
                  verifierBuild=None,
                  counts={}, limits=limits,
                  assumptions=['Caller supplies the intended immutable input file and logical path.',
                               'File I/O, SHA-256, reader invocation, report encoding and runtime are trusted.'],
                  diagnostics=[])
    try:
        report['verifierBuild'] = dict(launcherSha256=file_hash(__file__), readerSha256=file_hash(READER))
        if args.profile not in revisions:
            raise Failure('unsupported', 'profile')
        with tempfile.TemporaryDirectory() as work:
            raw, doc = Path(work)/'status', Path(work)/'subject.json'
            before = copy_snapshot(args.input, source, raw)
            original = copy_snapshot(args.sbom, subject, doc)
            counts = execute(raw, doc, path, source['sha256'], args.profile)
        if before != stamp(os.stat(args.input)) or original != stamp(os.stat(args.sbom)):
            raise Failure('inconclusive', 'snapshot_changed')
        report['counts'] = counts
    except Failure as exc:
        status, code, line = exc.status, exc.code, exc.line
    except (OSError, RecursionError, MemoryError, subprocess.TimeoutExpired) as exc:
        status, code, line = 'inconclusive', type(exc).__name__, 0
    else:
        status, code, line = 'verified', '', 0
    if code:
        report['diagnostics'].append(dict(code=code, line=line))
    report['status'] = status
    report['claims'] = [
        dict(dimension=k, status=status if k in claims and
             (status == 'verified' or k == mismatch.get(code)) else 'not_checked')
        for k in claims + excluded]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--input', required=True)
    parser.add_argument('--source-path', help='Exact logical path used when scanning the snapshot')
    parser.add_argument('--commit', help='Independent full Git commit ID for tracked discovery')
    parser.add_argument('--manifest-digest', help='Independent OCI manifest pin (sha256:...)')
    parser.add_argument('--platform', help='Exact Linux platform for the OCI profile')
    parser.add_argument('--sbom', required=True)
    parser.add_argument('--report', help='Write JSON atomically to this file (default stdout)')
    args = parser.parse_args()
    if not args.input or args.source_path == '':
        parser.error('a source path is required')
    if args.profile == GIT:
        if not args.commit or args.source_path is not None:
            parser.error('Git discovery requires --commit and excludes --source-path')
    elif args.commit is not None:
        parser.error('--commit requires the Git discovery profile')
    if args.profile in OCI_PROFILES:
        if not args.manifest_digest or not args.platform or args.source_path is not None:
            parser.error('OCI requires --manifest-digest and --platform and excludes --source-path')
    elif args.manifest_digest is not None or args.platform is not None:
        parser.error('image options require the OCI profile')
    try:
        if args.report:
            dest = Path(args.report)
            if args.profile == GIT and dest.resolve().is_relative_to(Path(args.input).resolve()):
                parser.error('report must be outside the input repository')
            if args.profile in OCI_PROFILES and dest.resolve().is_relative_to(Path(args.input).resolve()):
                parser.error('report must be outside the input layout')
            for path in [args.input, args.sbom, __file__, READER, READER.with_name('oci_identity.py'),
                         READER.with_name('oci_correlation.py'), READER.with_name('git_discovery.py')]:
                if dest.resolve() == Path(path).resolve() or (dest.exists() and Path(path).exists()
                                                             and dest.samefile(path)):
                    parser.error('report must be separate from the inputs and verifier')
        if args.profile == GIT:
            report = verify_git(args)
        else:
            report = verify_oci(args) if args.profile in OCI_PROFILES else verify(args)
        text = json.dumps(report, indent=2)+'\n'
        if args.report:
            with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
                output = Path(temp)/'report.json'
                output.write_text(text, encoding='utf-8')
                os.replace(output, dest)
            print(f"{report['status']} ({args.profile})  {dest}")
        else:
            sys.stdout.write(text)
    except OSError as exc:
        print(f'Cannot write report ({type(exc).__name__})', file=sys.stderr)
        return 1
    return 0 if report['status'] == 'verified' else 3


if __name__ == '__main__':
    raise SystemExit(main())
