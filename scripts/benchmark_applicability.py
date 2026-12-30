# /// script
# requires-python = ">=3.11"
# dependencies = ["jsonschema==4.25.1"]
# ///
"""Measure formal inventory decisions and independent comparisons on a frozen sample."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

from applicability_inputs import DPKG, FILES, NPM, fetch, load, require, selection, sha, unique

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verification.dpkg import baseline
from verification.npm import inventory

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT/'verification/lean'
PILOT = ROOT/'verification/applicability'
SUBJECT = 'subject.json'
REPORT = 'report.json'
EPOCH = '0'
PROFILES = {p['id']: p for p in json.loads((ROOT/'spec/profiles.json').read_bytes())['profiles']}
FAILURES = {'acquisition_failed', 'scan_failed', 'scan_timeout', 'verifier_failed',
            'verifier_timeout', 'missing_report', 'unusable_report', 'inconclusive', 'pending'}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def revision(profile):
    # Independent reproduction of the two inventory bindings in lean/build.sh.
    shared = ['JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean']
    names = (['Spec.lean', 'Candidate.lean', *shared] if profile == DPKG else
             [*shared, 'Candidate.lean', 'NpmSpec.lean'])
    contract = ROOT/'spec'/PROFILES[profile]['contract']
    paths = [LEAN/name for name in names] + [contract, ROOT/'spec/profiles.json']
    return sha(b''.join(hashlib.sha256(path.read_bytes()).digest() for path in paths))


def check_report(doc, row, build, code):
    """Check run identities and claim consistency in addition to JSON Schema."""
    profile = row['profile']
    status = doc['status']
    require(doc['schemaVersion'] == '2' and doc['profile'] == profile and
            doc['stage'] == row['stage'] and doc['specRevision'] == row['specRevision']
            and doc['verifierBuild'] == build, 'wrong profile, revision or build')
    require(doc['input'] == dict(kind=PROFILES[profile]['input'], path=FILES[profile], sha256=row['inputSha256'])
            and doc['subject'] == dict(format='ravel-json', path=SUBJECT, sha256=row['subjectSha256']),
            'wrong input or subject')
    verified = status == 'verified'
    require(code == (0 if verified else 3), 'unexpected verifier exit')
    claims = unique([(c['dimension'], c['status']) for c in doc['claims']])
    requested = set(PROFILES[profile]['claims'])
    require(requested <= claims.keys() and all(v == 'not_checked' for k, v in claims.items()
                                               if k not in requested), 'unexpected claim scope')
    if verified:
        require(all(claims[k] == 'verified' for k in requested) and not doc['diagnostics'],
                'incomplete verification')
        counts = doc['counts']
        if profile == DPKG:
            require(counts['installed'] == counts['components'] <= counts['edges'], 'invalid counts')
    else:
        require(doc['diagnostics'] and doc['counts'] == {}, 'invalid failure report')
        require(all(v == 'not_checked' or (status == 'mismatch' and v == 'mismatch')
                    for v in claims.values()), 'conflicting claim status')
        if status == 'mismatch':
            # The npm reader cannot attribute this joint failure to just one claim.
            joint = profile == NPM and doc['diagnostics'][0]['code'] == 'npm_component_or_evidence'
            require(joint or 'mismatch' in claims.values(), 'missing mismatch claim')


def record_exclusions(lock):
    """Identify overlapping exclusions without changing the verdict on the original bytes."""
    reasons = Counter()
    for path, record in lock['packages'].items():
        # The inventory grammar checks records independently. Keep the required
        # root and use an empty root for non-root records to isolate each one.
        probe = dict(lockfileVersion=lock['lockfileVersion'], packages={'': {}, path: record})
        try:
            inventory.inventory(json.dumps(probe).encode())
        except (inventory.Invalid, inventory.Unsupported) as exc:
            reasons[str(exc)] += 1
    return reasons


def classify(row, raw):
    if row['profile'] == DPKG:
        # dpkg-query labels installed records, not the profile's entire byte grammar.
        row.update(database='present', supportReason='no independent grammar classification')
        return
    try:
        lock = inventory.decode(raw)
        version = lock.get('lockfileVersion')
        if type(version) is int:
            row['lockfileVersion'] = version
        expected = inventory.inventory(raw)
    except inventory.Unsupported as exc:
        row.update(support='excluded', supportReason=str(exc))
        if row.get('lockfileVersion') in (2, 3):
            row['recordExclusions'] = record_exclusions(lock)
    except inventory.Invalid as exc:
        row.update(support='invalid', supportReason=str(exc))
    except RecursionError:
        row.update(supportReason='reference depth limit')
    else:
        row.update(support='supported', expectedPlacements=len(expected))


def pointer(location):
    return '/packages/' + location.replace('~', '~0').replace('/', '~1')


def compare_placements(observation, subject):
    return placement_diff(observation, inventory.decode(subject))


def placement_diff(observation, doc):
    """Compare multisets by escaped lock location, including duplicate coordinates."""
    expected = Counter((pointer(path), name, version) for path, name, version in observation['rows'])
    actual = Counter()
    for component in doc['components']:
        ev, = [e for e in component['evidence'] if e['collector'] == 'npm-lock']
        actual[ev['pointer'], component['name'], component['version']] += 1
    return dict(expected=expected.total(), reported=actual.total(), matched=(expected & actual).total(),
                missing=sorted((expected - actual).elements()), extra=sorted((actual - expected).elements()))


def compare_reference(row, case, raw, subject, work, npm_root):
    """Reference failures never suppress a verifier attempt, or vice versa."""
    if row['profile'] == DPKG:
        if 'inventorySha256' not in case:
            return dict(status='unavailable')
        try:
            rows = baseline.snapshot_rows(raw, case)
        except (ValueError, KeyError, IndexError) as exc:
            return dict(status='failed', reason=str(exc))
        try:
            baseline.check(subject, FILES[DPKG], raw, rows)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            return dict(status='mismatch', reason=str(exc), expected=len(rows))
        return dict(status='match', expected=len(rows))

    if row.get('lockfileVersion') not in (2, 3):
        return dict(status='out_of_scope')
    if not npm_root:
        return dict(status='not_requested')
    data = subprocess.check_output(['node', PILOT/'observe.cjs', npm_root], cwd=work,
                                   timeout=60, stderr=subprocess.PIPE)
    (work/'arborist.json').write_bytes(data)
    observation = json.loads(data, object_pairs_hook=unique)
    diff = compare_placements(observation, subject)
    (work/'differences.json').write_text(json.dumps(diff, indent=2)+'\n')
    return dict(status='mismatch' if diff['missing'] or diff['extra'] else 'match',
                **{k: observation[k] for k in ('node', 'npm', 'arborist')},
                **{k: diff[k] for k in ('expected', 'reported', 'matched')})


def run_step(row, work, name, cmd):
    start = time.monotonic()
    step = row[name] = dict(command=list(map(str, cmd)))
    try:
        with (work/(name+'.log')).open('wb') as log:
            proc = subprocess.run(cmd, cwd=work, stdout=log, stderr=subprocess.STDOUT, timeout=60,
                                  env=dict(os.environ, SOURCE_DATE_EPOCH=EPOCH))
        step['exit'] = proc.returncode
        return proc.returncode
    except subprocess.TimeoutExpired:
        row['outcome'] = name+'_timeout'
    except OSError as exc:
        row.update(outcome=name+'_failed', reason=str(exc))
    finally:
        step['seconds'] = round(time.monotonic() - start, 4)


def evaluate(args, row, case, build, validator):
    profile, key = row['profile'], row['id']
    directory = args.inputs/key
    try:
        if args.fetch:
            fetch(profile, case, directory)
        raw = load(profile, case, directory)
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        row.update(outcome='acquisition_failed', reason=str(exc))
        return
    if raw is None:
        row.update(outcome='database_absent', support='excluded', database='absent')
        return

    # A results directory under a Git checkout would attach the evaluator's
    # revision and output path to every third-party lock and status snapshot.
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        require(not any((parent/'.git').exists() for parent in work.parents),
                'set TMPDIR outside a Git checkout')
        try:
            compare_snapshot(args, row, case, build, validator, raw, work)
        finally:
            shutil.copytree(work, args.output/key)


def compare_snapshot(args, row, case, build, validator, raw, work):
    profile = row['profile']
    name = FILES[profile]
    (work/name).write_bytes(raw)
    row['inputSha256'] = sha(raw)
    classify(row, raw)
    cmd = [args.ravel, 'scan', name, '--format', 'ravel-json', '--output', SUBJECT]
    if profile == DPKG:
        cmd += ['--manager', 'dpkg']
    code = run_step(row, work, 'scan', cmd)
    if code is None:
        return
    if code or not (work/SUBJECT).is_file():
        row['outcome'] = 'scan_failed'
        return
    subject = (work/SUBJECT).read_bytes()
    row['subjectSha256'] = sha(subject)
    try:
        row['reference'] = compare_reference(row, case, raw, subject, work, args.npm_root)
    except (ValueError, KeyError, TypeError, RecursionError, OSError, subprocess.SubprocessError) as exc:
        row['reference'] = dict(status='failed', reason=str(exc))
        if getattr(exc, 'stderr', None):
            (work/'reference.log').write_bytes(exc.stderr)

    code = run_step(row, work, 'verifier', [args.verifier, '--profile', profile, '--input', name,
                                           '--sbom', SUBJECT, '--report', REPORT])
    if code is None:
        return
    if code not in (0, 3):
        row['outcome'] = 'verifier_failed'
        return
    if not (work/REPORT).is_file():
        row['outcome'] = 'missing_report'
        return
    try:
        doc = inventory.decode((work/REPORT).read_bytes())
        require(validator.is_valid(doc), 'report schema violation')
        check_report(doc, row, build, code)
        require(digest(work/name) == row['inputSha256'] and digest(work/SUBJECT) == row['subjectSha256'],
                'changed files')
    except (OSError, ValueError, RecursionError) as exc:
        row.update(outcome='unusable_report', reason=str(exc))
        return
    row.update(outcome=doc['status'], diagnostics=doc['diagnostics'], counts=doc['counts'])


def ratio(n, d):
    return dict(numerator=n, denominator=d, rate=n/d if d else None)


def summarize(rows):
    outcomes = Counter(r['outcome'] for r in rows)
    support = Counter(r['support'] for r in rows)
    decisions = outcomes['verified'] + outcomes['mismatch']
    comparisons = [r['reference'] for r in rows if r['reference']['status'] in ('match', 'mismatch')]
    result = dict(selected=len(rows), distinctInputs=len({r['inputSha256'] for r in rows if 'inputSha256' in r}),
                support=support, outcomes=outcomes,
                inputSupport=None if support['undecided'] else ratio(support['supported'], len(rows)),
                supportReasons=Counter(r['supportReason'] for r in rows if 'supportReason' in r),
                unsupportedReasons=Counter(r['diagnostics'][0]['code'] for r in rows if r['outcome'] == 'unsupported'),
                references=Counter(r['reference']['status'] for r in rows),
                comparedOccurrences=sum(c['expected'] for c in comparisons),
                conclusive=ratio(decisions, len(rows)), verified=ratio(outcomes['verified'], len(rows)),
                mismatchAmongDecisions=ratio(outcomes['mismatch'], decisions))
    if rows[0]['profile'] == DPKG:
        result['databases'] = Counter(r.get('database', 'unknown') for r in rows)
        result['conclusiveWithDatabase'] = ratio(decisions, result['databases']['present'])
    else:
        result['matchedPlacements'] = sum(c['matched'] for c in comparisons)
        result['reportedPlacements'] = sum(c['reported'] for c in comparisons)
        reasons = [r['recordExclusions'] for r in rows if 'recordExclusions' in r]
        result['filesByRecordExclusion'] = Counter(key for counts in reasons for key in counts)
        result['filesWithSingleExclusion'] = Counter(next(iter(c)) for c in reasons if len(c) == 1)
    return result


def by_profile(rows):
    groups = {}
    for row in rows:
        groups.setdefault(row['profile'], []).append(row)
    results = {}
    for profile, group in groups.items():
        field = 'platform' if profile == DPKG else 'lockfileVersion'
        subsets = {}
        for row in group:
            subsets.setdefault(str(row.get(field, 'unknown')), []).append(row)
        results[profile] = dict(summarize(group), strataBy=field,
                                strata={k: summarize(v) for k, v in subsets.items()})
    return results


def run(args, validator):
    data = args.manifest.read_bytes()
    samples = selection(data)
    build = dict(launcherSha256=digest(args.verifier), readerSha256=digest(args.verifier.with_name('dpkg-reader')))
    rows = []
    cases = {}
    for p, group in samples.items():
        spec_revision = revision(p)
        for case in group:
            cases[case['id']] = case
            row = dict(id=case['id'], profile=p, stage=PROFILES[p]['stage'], specRevision=spec_revision,
                       outcome='pending', support='undecided', reference=dict(status='not_run'))
            if p == DPKG:
                row['platform'] = case['platform']
            rows.append(row)
    result = dict(schemaVersion=1, complete=False, manifestSha256=sha(data), rows=rows, sourceDateEpoch=EPOCH,
                  host=platform.platform(), python=platform.python_version(), verifierBuild=build,
                  checkout=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  scannerSha256=digest(args.ravel))
    if args.fetch:
        args.inputs.mkdir(parents=True)
    args.output.mkdir(parents=True)
    (args.output/'manifest.json').write_bytes(data)

    def save():
        result['profiles'] = by_profile(rows)
        tmp = args.output/'summary.tmp'
        tmp.write_text(json.dumps(result, indent=2)+'\n')
        tmp.replace(args.output/'summary.json')

    save()
    for row in rows:
        evaluate(args, row, cases[row['id']], build, validator)
        print(row['id'], row['outcome'], row['reference']['status'], flush=True)
        save()
    result['complete'] = all(r['outcome'] not in FAILURES and r['reference']['status'] != 'failed' for r in rows)
    save()
    for p, summary in result['profiles'].items():
        print(f"{p}: {summary['conclusive']['numerator']}/{summary['selected']} decisions, "
              f"{summary['verified']['numerator']}/{summary['selected']} verified")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('verifier', type=Path)
    parser.add_argument('--manifest', type=Path, default=PILOT/'pilot.json')
    parser.add_argument('--inputs', type=Path, required=True, help='Snapshot directory')
    parser.add_argument('--fetch', action='store_true', help='Populate fresh inputs with curl and Docker')
    parser.add_argument('--npm-root', type=Path, help='npm 12.0.2 package directory for Arborist comparison')
    parser.add_argument('--output', type=Path, required=True, help='New directory for evidence and summary')
    args = parser.parse_args()
    for name in ('ravel', 'verifier', 'npm_root'):
        if getattr(args, name):
            setattr(args, name, getattr(args, name).resolve(strict=True))
    from jsonschema import Draft202012Validator
    validator = Draft202012Validator(json.loads((LEAN/'report.schema.json').read_bytes()))
    result = run(args, validator)
    if not result['complete']:
        return 1
    if any('mismatch' in (r['outcome'], r['reference']['status']) for r in result['rows']):
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
