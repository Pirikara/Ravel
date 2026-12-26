#!/usr/bin/env python3
"""Offline verifier for a single dpkg database or npm lockfile and native Ravel document."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

PROFILE = 'dpkg-status-inventory-v1'
REVISION = '@SPEC_SHA256@'
NPM = 'npm-lock-v2v3-inventory-v1'
NPM_REVISION = '@NPM_SHA256@'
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

NPM_MISMATCH = {'npm_source': EVIDENCE, 'npm_components': PLACEMENTS,
                'component_ids': PLACEMENTS, 'npm_placements': PLACEMENTS,
                'npm_component_or_evidence': None}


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


def decode(data):
    try:
        doc = json.loads(data.decode('utf-8'), object_pairs_hook=unique,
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


def execute(raw, doc, path, sha, npm):
    mode = '--check-npm' if npm else '--check'
    invalid_codes = ({'malformed_json', 'non_json_number', 'duplicate_key', 'lock_structure', 'invalid_candidate'}
                     if npm else INVALID)
    unsupported = (('lockfile_version', 'lock_feature', 'lock_placement', 'lock_record')
                   if npm else ('schema_version', 'manager', 'version_syntax'))
    result = subprocess.run([READER, mode, raw, doc, path, 'sha256:'+sha],
                            capture_output=True, timeout=TIMEOUT)
    try:
        reply = decode(result.stdout)
    except Failure as exc:
        raise Failure('inconclusive', 'reader_failure') from exc
    if isinstance(reply, dict):
        status = reply.pop('status', None)
        if (npm and result.returncode == 0 and status == 'accepted'
                and set(reply) == {'placements'} and type(reply['placements']) is int
                and reply['placements'] >= 0):
            return reply
        if (not npm and result.returncode == 0 and status == 'accepted'
                and set(reply) == {'installed', 'components', 'edges'}
                and all(type(n) is int and n >= 0 for n in reply.values())
                and reply['installed'] == reply['components'] <= reply['edges']):
            return reply
        line = reply.get('line')
        if result.returncode == 1 and type(line) is int and line >= 0:
            code = reply.get('code')
            if status == 'mismatch' and isinstance(code, str) and code in (NPM_MISMATCH if npm else MISMATCH):
                raise Failure(status, code, line)
            if status == 'invalid_input' and isinstance(code, str) and code in invalid_codes:
                raise Failure(status, code, line)
            if status == 'unsupported' and code in unsupported:
                raise Failure(status, code, line)
            if status == 'inconclusive':
                raise Failure(status, 'reader_limit_or_io', line)
    raise Failure('inconclusive', 'reader_failure')


def verify(args):
    path = args.input if args.source_path is None else args.source_path
    npm = args.profile == NPM
    claims = [PLACEMENTS, EVIDENCE] if npm else CLAIMS
    excluded = EXCLUDED + ([MEMBERSHIP, 'project-root'] if npm else [])
    mismatch = NPM_MISMATCH if npm else MISMATCH
    limits = dict(bytesPerFile=LIMIT, readerSeconds=TIMEOUT)
    if not npm:
        limits.update(stanzas=200000, exclusiveLineBytes=2097152)
    source = dict(kind='npm-lock-file' if npm else 'dpkg-status-file', path=path, sha256=None)
    subject = dict(format='ravel-json', path=args.sbom, sha256=None)
    report = dict(schemaVersion='2', profile=args.profile, stage='draft' if npm else 'formal', input=source,
                  subject=subject, specRevision=NPM_REVISION if npm else REVISION, verifierBuild=None,
                  counts={}, limits=limits,
                  assumptions=['Caller supplies the intended immutable input file and logical path.',
                               'File I/O, SHA-256, reader invocation, report encoding and runtime are trusted.'],
                  diagnostics=[])
    try:
        report['verifierBuild'] = dict(launcherSha256=file_hash(__file__), readerSha256=file_hash(READER))
        if args.profile not in (PROFILE, NPM):
            raise Failure('unsupported', 'profile')
        with tempfile.TemporaryDirectory() as work:
            raw, doc = Path(work)/'status', Path(work)/'subject.json'
            before = copy_snapshot(args.input, source, raw)
            original = copy_snapshot(args.sbom, subject, doc)
            counts = execute(raw, doc, path, source['sha256'], npm)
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
    parser.add_argument('--sbom', required=True)
    parser.add_argument('--report', help='Write JSON atomically to this file (default stdout)')
    args = parser.parse_args()
    if not args.input or args.source_path == '':
        parser.error('a source path is required')
    try:
        if args.report:
            dest = Path(args.report)
            for path in [args.input, args.sbom, __file__, READER]:
                if dest.resolve() == Path(path).resolve() or (dest.exists() and Path(path).exists()
                                                             and dest.samefile(path)):
                    parser.error('report must be separate from the inputs and verifier')
        report = verify(args)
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
