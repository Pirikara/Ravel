#!/usr/bin/env python3
"""Pilot verifier for a single dpkg database and native Ravel document."""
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
READER = Path(__file__).resolve().with_name('dpkg-reader')
LIMIT = 128 * 1024 * 1024
TIMEOUT = 30
INVENTORY = 'recorded-installed-occurrences'
EVIDENCE = 'occurrence-evidence'
MEMBERSHIP = 'installed-membership'
CLAIMS = [INVENTORY, EVIDENCE, MEMBERSHIP]
EXCLUDED = ['dependency-edges', 'origin', 'actual-installed-file-presence',
            'purl', 'licenses', 'image-layers', 'exported-documents']
MISMATCH = {'source': EVIDENCE, 'component_ids': INVENTORY,
            'component_or_evidence': EVIDENCE, 'occurrence_or_line': INVENTORY,
            'installed_membership': MEMBERSHIP, 'edge_endpoints': MEMBERSHIP}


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


def field(obj, key, kind=str):
    if not isinstance(obj, dict) or type(obj.get(key)) is not kind:
        invalid('invalid_' + key)
    return obj[key]


def proof(ev):
    line = field(ev, 'line', int)
    if line < 1 or set(ev) != {'collector', 'method', 'line', 'inputPath', 'inputDigest'}:
        invalid('invalid_evidence')
    return dict(line=line, collector=field(ev, 'collector'), method=field(ev, 'method'),
                input=dict(path=field(ev, 'inputPath'), digest=field(ev, 'inputDigest')))


def component(obj):
    evidence = field(obj, 'evidence', list)
    if len(evidence) != 1:
        invalid('evidence_count')
    return dict(evidence=proof(evidence[0]), **{k: field(obj, k) for k in
                ('id', 'name', 'version', 'platform', 'kind', 'context')})


def edge(obj):
    kind = field(obj, 'kind')
    if not kind:
        invalid('invalid_kind')
    return dict(src=field(obj, 'from'), dst=field(obj, 'to'), kind=kind,
                condition=field(obj, 'condition') if 'condition' in obj else '',
                evidence=proof(field(obj, 'evidence', dict)) if kind == 'installed' else None)


def project(doc):
    if field(doc, 'schemaVersion') != '0.1':
        raise Failure('unsupported', 'schema_version')
    if field(field(doc, 'coverage', dict), 'manager') != 'dpkg':
        raise Failure('unsupported', 'manager')
    return dict(source=field(doc, 'source'),
                components=[component(c) for c in field(doc, 'components', list)],
                edges=[edge(e) for e in field(doc, 'edges', list)])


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


def prepare(args, report, raw, doc):
    # Only snapshots and small counters need to survive into the reader process.
    data, before = snapshot(args.input, report['input'])
    raw.write_bytes(data)
    del data
    data, original = snapshot(args.sbom, report['subject'])
    decoded = decode(data)
    del data
    candidate = project(decoded)
    del decoded
    report['counts'] = dict(components=len(candidate['components']), edges=len(candidate['edges']))
    with doc.open('w', encoding='utf-8') as stream:
        json.dump(candidate, stream, ensure_ascii=False, separators=(',', ':'))
    return before, original


def execute(raw, doc, path, sha, expected):
    result = subprocess.run([READER, '--check', raw, doc, path, 'sha256:'+sha],
                            capture_output=True, timeout=TIMEOUT)
    try:
        reply = decode(result.stdout)
    except Failure as exc:
        raise Failure('inconclusive', 'reader_failure') from exc
    if isinstance(reply, dict):
        status = reply.get('status')
        count, line = reply.get('count'), reply.get('line')
        if (result.returncode == 0 and status == 'accepted' and type(count) is int
                and count == expected and set(reply) == {'status', 'count'}):
            return
        if result.returncode == 1 and type(line) is int and line >= 0:
            code = reply.get('code')
            if status == 'mismatch' and isinstance(code, str) and code in MISMATCH:
                raise Failure(status, code, line)
            if status == 'invalid_input':
                raise Failure(status, 'status_grammar', line)
            if status == 'inconclusive':
                raise Failure(status, 'reader_limit_or_io', line)
    raise Failure('inconclusive', 'reader_failure')


def verify(args):
    path = args.input if args.source_path is None else args.source_path
    source = dict(kind='dpkg-status-file', path=path, sha256=None)
    subject = dict(format='ravel-json', path=args.sbom, sha256=None)
    report = dict(schemaVersion='1', profile=args.profile, stage='pilot', input=source,
                  subject=subject, specRevision=REVISION, verifierBuild=None,
                  counts={}, limits=dict(bytesPerFile=LIMIT, readerSeconds=TIMEOUT,
                                         stanzas=200000, exclusiveLineBytes=2097152),
                  assumptions=['Caller supplies the intended immutable status file and logical path.',
                               'File I/O, SHA-256, JSON decoding, projection and runtime are trusted.'],
                  diagnostics=[])
    try:
        report['verifierBuild'] = dict(launcherSha256=file_hash(__file__), readerSha256=file_hash(READER))
        if args.profile != PROFILE:
            raise Failure('unsupported', 'profile')
        with tempfile.TemporaryDirectory() as work:
            raw, doc = Path(work)/'status', Path(work)/'projection.json'
            before, original = prepare(args, report, raw, doc)
            execute(raw, doc, path, source['sha256'], report['counts']['components'])
        if before != stamp(os.stat(args.input)) or original != stamp(os.stat(args.sbom)):
            raise Failure('inconclusive', 'snapshot_changed')
        report['counts']['installed'] = report['counts']['components']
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
        dict(dimension=k, status=status if k in CLAIMS and
             (status == 'verified' or k == MISMATCH.get(code)) else 'not_checked')
        for k in CLAIMS + EXCLUDED]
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
