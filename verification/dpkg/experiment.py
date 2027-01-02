"""Measure dpkg test and checker sensitivity to isolated Go source edits."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

import baseline
from seeds import SEEDS, edit

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR = ROOT/'internal/collectors/dpkg/dpkg.go'
PROFILE = 'dpkg-status-inventory-v1'
INTEGRATION = '^(TestDpkg.*|TestCLIAndCycloneDXSchema)$/^dpkg-'
CONTROL = 'control'
QUICK = ['lost-eof', 'removed-as-installed', 'conflicting-id', 'plus-truncated',
         'stanza-swapped', 'conditional-membership']
CLAIMS = {'recorded-installed-occurrences', 'occurrence-evidence', 'installed-membership'}


class ScanError(RuntimeError):
    pass


def command(argv, env=None, timeout=120):
    return subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, timeout=timeout)


def build(path, package, env=None):
    result = command(['go', 'build', '-p', '2', '-o', path, package], env, 300)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace')[-500:])


def split_failures(events, failed):
    # go test also fails the parent of a failed subtest. Counting the parent
    # again would turn a scan error into a second, apparent assertion failure.
    parents = {name.rpartition('/')[0] for name in failed}
    leaves = set(failed) - parents
    scans = {e['Test'] for e in events if e.get('Test') in leaves and 'scan failed:' in e.get('Output', '')}
    return sorted(leaves - scans), sorted(scans)


def go_tests(env):
    """Separate nonzero scans from other named test failures."""
    failures, scans = [], []
    for package, pattern in [('./internal/collectors/dpkg', '.'), ('./integration', INTEGRATION)]:
        result = command(['go', 'test', '-count=1', '-json', '-run', pattern, package], env)
        events = [json.loads(line) for line in result.stdout.splitlines()]
        failed = [e['Test'] for e in events if e.get('Test') and e['Action'] == 'fail']
        ran = {e['Test'] for e in events if e['Action'] == 'run'}
        if (not ran or (package == './integration' and 'TestDpkgExplicitStatusFile' not in ran)
                or result.returncode != int(bool(failed))
                or any(e['Action'] == 'build-fail' or 'panic:' in e.get('Output', '') for e in events)):
            raise RuntimeError(f'cannot score {package}: {result.stderr[-350:]} {result.stdout[-350:]}')
        other, scan_errors = split_failures(events, failed)
        failures.extend(other)
        scans.extend(scan_errors)
    return failures, scans


def inputs():
    fixed = {label: (text.encode(), rows) for label, text, rows in baseline.cases() if rows is not None}
    baseline.require(len(fixed) == 20, 'check the fixed positive set')
    return fixed


def scan(cli, source, candidate, data):
    source.write_bytes(data)
    candidate.unlink(missing_ok=True)
    result = command([cli, 'scan', source, '--manager', 'dpkg', '--format', 'ravel-json',
                      '--output', candidate], timeout=30)
    baseline.require(source.read_bytes() == data, 'scanner modified source')
    if result.returncode:
        baseline.require(result.returncode == 1 and b'dpkg' in result.stderr and not candidate.exists(),
                         f'unexpected scan failure: {result.returncode} {result.stderr[-200:]}')
        raise ScanError(result.stderr[-200:])
    return candidate.read_bytes()


def table_rejects(blob, source, data, rows):
    try:
        baseline.check(blob, source, data, rows)
    except (ValueError, TypeError, KeyError):
        return True
    return False


def fixed_suite(cli, source, candidate, fixed):
    failures = []
    for label, (data, rows) in fixed.items():
        try:
            blob = scan(cli, source, candidate, data)
        except ScanError:
            failures.append((label, 'scan_error'))
            continue
        if table_rejects(blob, source, data, rows):
            failures.append((label, 'mismatch'))
    return failures


def overlay(work, source, seed):
    if seed is None:
        return dict(os.environ, GOFLAGS='')
    changed = work/'dpkg.go'
    changed.write_text(edit(source, seed))
    path = work/'overlay.json'
    path.write_text(json.dumps({'Replace': {str(COLLECTOR): str(changed)}}))
    # The integration harness invokes go build itself. Pass the same overlay to that child.
    return dict(os.environ, GOFLAGS=f'"-overlay={path}"')


def collect(work, cli, label, seed, fixed, source, candidate):
    env = overlay(work, COLLECTOR.read_text(), seed)
    build(cli, './cmd/ravel', env)
    failures, scans = go_tests(env)
    return dict(label=label, go=failures, goScanErrors=scans, fixed=fixed_suite(cli, source, candidate, fixed))


def additional_inputs(args):
    result = {'mixed': (
        b'Package: bench-tools\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\n\n'
        b'Package: libstdc++6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 13.2.1-2\n',
        [('bench-tools', '1.0', 'all', 1), ('libstdc++6', '13.2.1-2', 'amd64', 6)])}
    if args.corpus:
        path = args.corpus/'cases/dpkg-epoch-status-contract/input/var/lib/dpkg/status'
        data = path.read_bytes()
        baseline.require(baseline.digest(data) == 'd8b78dcf9ee28ad70ab76924a4bc263aa1985e7830b475cf233a2258d0d8746c',
                         'unexpected corpus input')
        result['corpus'] = data, [('benchmark-core', '2:1.2.3-4', 'all', 1), ('benchmark-leaf', '2.4.0-1', 'all', 8)]
    if args.snapshots:
        manifest = Path(__file__).with_name('snapshots.json')
        records = json.loads(manifest.read_bytes(), object_pairs_hook=baseline.unique_object)['snapshots']
        baseline.require(len(records) == len({e['id'] for e in records}) ==
                         len({e['statusSha256'] for e in records}) == 10, 'incomplete snapshot suite')
        for entry in records:
            data = (args.snapshots/entry['id']/'var/lib/dpkg/status').read_bytes()
            result['snapshot/'+entry['id']] = data, baseline.snapshot_rows(data, entry)
    return result


def verdict(proc, data, blob, allowed):
    doc = json.loads(proc.stdout, object_pairs_hook=baseline.unique_object)
    status = doc['status']
    baseline.require(doc['profile'] == PROFILE and doc['stage'] == 'formal' and doc['schemaVersion'] == '2'
                     and doc['input']['sha256'] == baseline.digest(data)
                     and doc['subject']['sha256'] == baseline.digest(blob), 'unbound report')
    verified = {c['dimension'] for c in doc['claims'] if c['status'] == 'verified'}
    ok = status == 'verified'
    baseline.require(status in allowed and proc.returncode == (0 if ok else 3)
                     and verified == (CLAIMS if ok else set())
                     and bool(doc['diagnostics']) != ok, f'unscorable report: {status}')
    return doc


def compare(verifier, ref, source, candidate, label, case, blob, expected=None):
    data, rows = case
    wrong = table_rejects(blob, source, data, rows)
    start = time.monotonic()
    control = command([ref, source, candidate])
    mid = time.monotonic()
    baseline.require(control.returncode in (0, 3), control.stderr)
    result = command([verifier, '--profile', PROFILE, '--input', source, '--sbom', candidate], timeout=45)
    end = time.monotonic()
    allowed = {expected} if expected else {'verified', 'mismatch'}
    doc = verdict(result, data, blob, allowed)
    baseline.require(source.read_bytes() == data and candidate.read_bytes() == blob, 'changed input')
    return dict(case=label, inputSha256=baseline.digest(data), subjectSha256=baseline.digest(blob),
                tableRejected=wrong, reference=control.returncode == 3, verifier=doc['status'] != 'verified',
                status=doc['status'], diagnostics=doc['diagnostics'], specRevision=doc['specRevision'],
                referenceSeconds=mid-start, verifierSeconds=end-mid)


def altered_documents(verifier, ref, cli, source, candidate, case):
    # Reuse the verifier's exact mutations. Its labelled outcomes also cover malformed
    # JSON and unsupported profiles, which are separate from inventory mismatches.
    sys.path.insert(0, str(ROOT/'verification/lean'))
    from test_verify import changes, reordered
    good = scan(cli, source, candidate, case[0])
    results = []
    for name, blob, expected in [('reordered', reordered(good), 'verified'), *changes(good)]:
        candidate.write_bytes(blob)
        row = compare(verifier, ref, source, candidate, name, case, blob, expected)
        if expected in ('verified', 'mismatch'):
            baseline.require(row['tableRejected'] == row['reference'] == row['verifier'], name)
        results.append(row)
    baseline.require(len(results) == 37, 'incomplete document mutations')
    return results


def evaluate(row):
    errors = []
    if row['label'] == CONTROL:
        if row['go'] or row['goScanErrors'] or row['fixed'] or any(d['tableRejected'] for d in row['documents']):
            errors.append('unmodified CLI failed its baseline')
    elif not any(d['case'] == row['trigger'] and d['tableRejected'] for d in row['documents']):
        errors.append('source edit did not produce an incorrect trigger')
    for doc in row['documents']:
        for key in ('reference', 'verifier'):
            if doc['tableRejected'] != doc[key]:
                errors.append(f"{key} disagrees with labelled rows for {doc['case']}")
    return errors


def summarize(rows):
    tests = rows[1:]
    missed = [r['label'] for r in tests if not r['go']]
    fixed_missed = [r['label'] for r in tests if not any(reason == 'mismatch' for _, reason in r['fixed'])]
    old_missed = sorted(set(missed) & set(fixed_missed))
    count = len(tests)
    print(f'The targeted Go tests detected {count-len(missed)}/{count} faults. '
          f'Checks against fixed positive fixtures detected {count-len(fixed_missed)}/{count}.')
    print(f'Faults missed by both checks: {len(old_missed)}.' + (f" {', '.join(old_missed)}" if old_missed else ''))
    scans = sum(reason == 'scan_error' for r in tests for _, reason in r['fixed'])
    go_scans = sum(len(r['goScanErrors']) for r in tests)
    print(f'Scan failures do not count as detections ({go_scans} in Go integration tests, {scans} in fixed positive fixtures).')
    for key, title in [('reference', 'Go reference implementation'), ('verifier', 'Independent verifier')]:
        hits = sum(any(d['case'] == r['trigger'] and d['tableRejected'] and d[key]
                       for d in r['documents']) for r in tests)
        print(f'{title}: rejected the designated incorrect output for {hits}/{count} faults.')
    print(f"Checked {len(rows[0]['documents'])} outputs from the unchanged CLI. Each fault also has a targeted input.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verifier', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--snapshots', type=Path)
    parser.add_argument('--corpus', type=Path)
    parser.add_argument('--quick', action='store_true')
    args = parser.parse_args()
    collector = COLLECTOR.read_text()
    edits = {edit(collector, seed) for seed in SEEDS.values()}
    baseline.require(len(edits) == len(SEEDS), 'duplicate collector edit')
    selected = QUICK if args.quick else list(SEEDS)
    verifier = args.verifier.resolve(strict=True)
    fixed = inputs()
    extra = additional_inputs(args)
    cases = fixed | extra
    rows = []
    report = dict(profile=PROFILE, python=platform.python_version(),
                  host=platform.platform(), go=subprocess.check_output(['go', 'version'], text=True).strip(),
                  collectorSha256=baseline.digest(COLLECTOR.read_bytes()), quick=args.quick, rows=rows,
                  commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  launcherSha256=baseline.digest(verifier.read_bytes()),
                  readerSha256=baseline.digest(verifier.with_name('dpkg-reader').read_bytes()),
                  selected=selected, complete=False)
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        cli, source, candidate = work/'ravel', work/'status', work/'doc.json'
        ref = work/'reference'
        build(ref, './verification/dpkg/reference')
        for label in [CONTROL, *selected]:
            seed = SEEDS.get(label)
            start = time.monotonic()
            row = collect(work, cli, label, seed, fixed, source, candidate)
            row['trigger'] = seed.trigger if seed else None
            names = list(cases) if not seed else [seed.trigger, *(name for name in extra if name != 'mixed')]
            row['documents'] = []
            for name in names:
                blob = scan(cli, source, candidate, cases[name][0])
                doc = compare(verifier, ref, source, candidate, name, cases[name], blob)
                if 'specRevision' not in report:
                    report['specRevision'] = doc['specRevision']
                baseline.require(doc['specRevision'] == report['specRevision'], 'changed specification')
                row['documents'].append(doc)
            if not seed and not args.quick:
                report['altered'] = altered_documents(verifier, ref, cli, source, candidate, fixed['multiarch'])
            row['elapsedSeconds'] = time.monotonic()-start
            row['errors'] = evaluate(row)
            rows.append(row)
            report['complete'] = len(rows) == len(selected)+1
            args.output.write_text(json.dumps(report, indent=2)+'\n')
            print(label, row['errors'] or 'ok', file=sys.stderr, flush=True)
    summarize(rows)
    if 'altered' in report:
        print('Checked 36 directly modified documents and one valid document with only its order and IDs changed.')
    baseline.require(not any(row['errors'] for row in rows), 'effectiveness checks failed')


if __name__ == '__main__':
    main()
