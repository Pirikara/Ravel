"""Black-box tests of the offline verifier against real CLI output and changed files."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'dpkg'))
from baseline import cases, faults, require, snapshot_rows, unique_object

PROFILE = 'dpkg-status-inventory-v1'
CLAIMS = {'recorded-installed-occurrences', 'occurrence-evidence', 'installed-membership'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def scan(ravel, source, sbom):
    result = subprocess.run([ravel, 'scan', source, '--manager', 'dpkg', '--format',
                             'ravel-json', '--output', sbom], capture_output=True, timeout=30)
    require(result.returncode == 0, result.stderr)
    return sbom.read_bytes()


def changes(original):
    doc = json.loads(original)
    for name, data in faults(doc):
        yield name, data, 'invalid_input' if name == 'duplicate-key' else 'mismatch'
    for name in ['name', 'root-id', 'context', 'path', 'method', 'edge-line', 'edge-from',
                 'extra-edge', 'extra-root', 'dangling', 'unknown-source', 'wrong-manager',
                 'wrong-schema', 'no-components', 'extra-proof', 'bool-line', 'float-line']:
        mutated = copy.deepcopy(doc)
        c = mutated['components'][0]
        e = next(edge for edge in mutated['edges'] if edge['to'] == c['id'])
        status = 'mismatch'
        if name == 'name':
            c['name'] = 'lib-other'
        elif name == 'root-id':
            c['id'] = e['to'] = 'root'
        elif name == 'context':
            c['context'] = 'metadata'
        elif name == 'path':
            c['evidence'][0]['inputPath'] = e['evidence']['inputPath'] = 'other'
        elif name == 'method':
            c['evidence'][0]['method'] = e['evidence']['method'] = 'other'
        elif name == 'edge-line':
            e['evidence']['line'] += 1
        elif name == 'edge-from':
            e['from'] = c['id']
        elif name == 'extra-edge':
            mutated['edges'].append(e)
        elif name in ('extra-root', 'dangling'):
            mutated['edges'].append(dict(e, kind='depends_on', **{'from': 'root' if name == 'extra-root' else 'unknown'}))
        elif name == 'unknown-source':
            mutated['source'] = 'elsewhere'
        elif name == 'wrong-manager':
            mutated['coverage']['manager'] = 'oci'
            status = 'unsupported'
        elif name == 'wrong-schema':
            mutated['schemaVersion'] = '9'
            status = 'unsupported'
        elif name == 'no-components':
            del mutated['components']
            status = 'invalid_input'
        elif name == 'extra-proof':
            c['evidence'].append(e['evidence'])
            status = 'invalid_input'
        elif name in ('bool-line', 'float-line'):
            c['evidence'][0]['line'] = True if name == 'bool-line' else 1.0
            status = 'invalid_input'
        yield name, json.dumps(mutated).encode(), status
    for key, bad in [('escaped-key', br'{"a":1,"\u0061":2}'), ('nan', b'NaN'),
                     ('unpaired-surrogate', br'"\ud800"'), ('utf8', b'"\xff"')]:
        yield key, b'{"unscored":'+bad+b','+original.lstrip()[1:], 'invalid_input'
    yield 'trailing', original+b'{}', 'invalid_input'


def reordered(data):
    doc = json.loads(data)
    doc['components'].reverse()
    refs = {}
    for i, c in enumerate(doc['components']):
        refs[c['id']] = c['id'] = f'任意-{i}'
    for e in doc['edges']:
        e['to'] = refs[e['to']]
    return json.dumps(doc).encode()


def spec_revision():
    here = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for name in ('Spec.lean', 'Candidate.lean', 'JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean',
                 '../../spec/dpkg-status-inventory-v1.md', '../../spec/profiles.json'):
        digest.update(hashlib.sha256((here/name).read_bytes()).digest())
    return digest.hexdigest()


def exercise(args, root):
    source, sbom, report = root/'status', root/'input.json', root/'report.json'
    cmd = [args.verifier, '--profile', PROFILE, '--input', source, '--sbom', sbom]
    cases_passed = rejected = 0

    def check(label, status, count=None, extra=()):
        result = subprocess.run(cmd + ['--report', report, *extra], capture_output=True, timeout=45)
        require(result.returncode == (0 if status == 'verified' else 3), (label, result))
        doc = json.loads(report.read_bytes(), object_pairs_hook=unique_object)
        if args.validator is not None:
            args.validator.validate(doc)
        require(doc['status'] == status and doc['stage'] == 'formal' and doc['schemaVersion'] == '2', (label, doc))
        require(doc['specRevision'] == args.revision and
                doc['verifierBuild'] == dict(readerSha256=args.reader_hash, launcherSha256=args.launcher_hash),
                'missing build binding')
        if source.exists():
            require(doc['input']['sha256'] == sha(source.read_bytes()), 'input hash')
        if source.exists() and sbom.exists() and sbom.stat().st_size <= 128 * 1024 * 1024:
            require(doc['subject']['sha256'] == sha(sbom.read_bytes()), 'subject hash')
        verified = {c['dimension'] for c in doc['claims'] if c['status'] == 'verified'}
        if status == 'verified':
            require(verified == CLAIMS and doc['counts']['installed'] == count and not doc['diagnostics'], label)
        else:
            require(not verified and doc['diagnostics'], label)
        return doc

    for label, text, rows in cases():
        if rows is None:
            continue
        source.write_bytes(text.encode())
        data = scan(args.ravel, source, sbom)
        check(label, 'verified', len(rows))
        cases_passed += 1
        if label in ('only-removed', 'multiarch'):
            candidate = json.loads(data)
            snapshot = dict(kind='dpkg-status-file', path=str(source), digest='sha256:'+sha(source.read_bytes()))
            require(candidate.pop('inputSnapshots') == [snapshot], 'missing status snapshot')
            sbom.write_text(json.dumps(candidate))
            check('legacy '+label, 'verified' if rows else 'mismatch', len(rows))
            for bad in (None, [], [snapshot, snapshot], [dict(snapshot, extra=True)],
                        [dict(snapshot, path='other')], [dict(snapshot, kind='other')],
                        [dict(snapshot, digest='sha256:'+'0'*64)]):
                candidate['inputSnapshots'] = bad
                sbom.write_text(json.dumps(candidate))
                check('wrong digest '+label, 'mismatch')
            sbom.write_bytes(data)
            source.write_bytes(text.encode()+b'\n')
            check('changed bytes '+label, 'mismatch')
            source.write_bytes(text.encode())
        if label == 'multiarch':
            original = source.read_bytes()
            good = data
    require(cases_passed == 20, 'incomplete CLI suite')
    source.write_bytes(original)
    sbom.write_bytes(reordered(good))
    check('reordered and renamed', 'verified', 2)
    codes = {'duplicate-key': 'duplicate_key', 'escaped-key': 'duplicate_key',
             'nan': 'non_json_number', 'no-components': 'invalid_components',
             'extra-proof': 'evidence_count', 'bool-line': 'invalid_line', 'float-line': 'invalid_line'}
    for label, data, status in changes(good):
        sbom.write_bytes(data)
        result = check(label, status)
        if label in codes:
            require(result['diagnostics'][0]['code'] == codes[label], (label, result['diagnostics']))
        if label in ('digest', 'missing', 'endpoint'):
            require(result['diagnostics'][0]['line'] in (1, 6), f'{label} has no location')
        rejected += 1
    require(rejected == 36, f'unexpected mutation count {rejected}')
    sbom.write_bytes(good)
    source.write_bytes(original+b'\n')
    check('changed snapshot', 'mismatch')
    source.write_bytes(original+b'\n\nStatus: unknown')
    check('bad last stanza', 'invalid_input')
    for version, expected in [('1:2:3', 'verified'), ('2147483647:1', 'verified'),
                              ('v1', 'unsupported'), ('1_2', 'unsupported')]:
        source.write_bytes(original.replace(b'Version: 1.0', ('Version: '+version).encode()))
        scan(args.ravel, source, sbom)
        check('version '+version, expected, 2)
    source.write_bytes(original)
    sbom.write_bytes(good)
    check('incorrect source binding', 'mismatch', extra=['--source-path', 'other'])
    source.unlink()
    check('absent input', 'inconclusive')
    source.write_bytes(original)
    sbom.unlink()
    check('absent subject', 'inconclusive')
    with sbom.open('wb') as stream:
        stream.write(good)
        stream.truncate(128 * 1024 * 1024 + 1)
    oversized = check('subject byte limit', 'inconclusive')
    require(oversized['diagnostics'][0]['code'] == 'byte_limit' and
            oversized['subject']['sha256'] is None, 'accepted a truncated snapshot')
    sbom.write_bytes(good)
    result = subprocess.run(cmd+['--report', source], capture_output=True, timeout=10)
    require(result.returncode == 2 and source.read_bytes() == original, 'overwrote input')
    print(f'Ravel documents accepted {cases_passed}/20 plus a reordered case with renamed IDs.')
    print(f'Altered documents rejected {rejected}/36. Snapshot and failure handling passed.')
    if args.snapshots:
        manifest = Path(__file__).resolve().parents[1]/'dpkg'/'snapshots.json'
        records = json.loads(manifest.read_bytes(), object_pairs_hook=unique_object)['snapshots']
        require(len(records) == len({e['id'] for e in records}) == 10, 'missing snapshot')
        occurrences = 0
        for record in records:
            raw = (args.snapshots/record['id']/'var/lib/dpkg/status').read_bytes()
            rows = snapshot_rows(raw, record)
            source.write_bytes(raw)
            scan(args.ravel, source, sbom)
            check(record['id'], 'verified', len(rows))
            occurrences += len(rows)
        print(f'Pinned snapshots accepted {len(records)} cases with {occurrences} installed rows.')
    else:
        print('Pinned snapshots were not run.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('verifier', type=Path)
    parser.add_argument('--snapshots', type=Path)
    parser.add_argument('--validate-schema', action='store_true', help='Requires jsonschema')
    options = parser.parse_args()
    options.validator = None
    if options.validate_schema:
        from jsonschema import Draft202012Validator
        schema = json.loads(Path(__file__).with_name('report.schema.json').read_text(),
                            object_pairs_hook=unique_object)
        Draft202012Validator.check_schema(schema)
        options.validator = Draft202012Validator(schema)
    options.ravel = options.ravel.resolve(strict=True)
    options.verifier = options.verifier.resolve(strict=True)
    options.revision = spec_revision()
    options.launcher_hash = sha(options.verifier.read_bytes())
    with options.verifier.with_name('dpkg-reader').open('rb') as reader:
        options.reader_hash = hashlib.file_digest(reader, 'sha256').hexdigest()
    with tempfile.TemporaryDirectory() as work:
        exercise(options, Path(work).resolve())
