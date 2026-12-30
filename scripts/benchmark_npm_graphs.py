"""Compare isolated lock and lock-plus-manifest scans against npm's virtual graph."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from applicability_inputs import FILES, MAX_BYTES, NPM, fetch_npm_file, load, require, selection, sha, unique
from benchmark_applicability import PILOT, digest, inventory, placement_diff, pointer

LOCK, MANIFEST = FILES[NPM], 'package.json'
MODES = ('lock', 'paired')
GROUPS = ('pilot', 'additional', 'validation', 'holdout')


def samples(data):
    pins = json.loads(data, object_pairs_hook=unique)
    original = (PILOT/'pilot.json').read_bytes()
    require(pins['schemaVersion'] == 1 and pins['pilotSha256'] == sha(original), 'changed pilot')
    locks = {c['id']: c for c in selection(original)[NPM]}
    pilot = [dict(locks[key], manifestSha256=value) for key, value in pins['pilotManifests'].items()]
    groups = {'pilot': pilot, **{key: pins[key] for key in GROUPS[1:]}}
    require(all(groups.values()), 'empty group')
    cases = [c for group in groups.values() for c in group]
    selection(json.dumps(dict(schemaVersion=1, selection='npm graphs', samples={NPM: cases})))
    require(len({c['repository'].lower() for c in cases}) == len(cases), 'repeated project')
    for c in cases:
        require(re.fullmatch('[0-9a-f]{64}', c['manifestSha256']), 'invalid companion digest')
    return groups


def projected(owner, kind, target):
    role = {'prod': 'depends_on' if owner else 'direct', 'dev': 'direct_dev',
            'peer': 'peer_requirement', 'peerOptional': 'peer_requirement', 'optional': 'optional'}[kind]
    condition = role if role in ('optional', 'peer_requirement') else ''
    return pointer(owner), pointer(target), role, condition


def compare_graph(observation, subject, raw, manifest):
    doc = inventory.decode(subject)
    placements = placement_diff(observation, doc)
    lock_digest = 'sha256:' + sha(raw)
    manifest_digest = 'sha256:' + sha(manifest) if manifest is not None else None
    overrides = inventory.decode(manifest).get('overrides', {}) if manifest is not None else {}
    require(doc['inputSnapshots'] == [dict(kind='npm-lock-file', path=LOCK, digest=lock_digest)],
            'wrong lock snapshot')
    ids = {'root': pointer('')}
    for item in doc['components']:
        require(item['id'] and item['id'] not in ids, 'duplicate or empty ID')
        ev, = [e for e in item['evidence'] if e['collector'] == 'npm-lock']
        require(ev['inputPath'] == LOCK and ev['inputDigest'] == lock_digest, 'wrong placement evidence')
        ids[item['id']] = ev['pointer']
    require(len(set(ids.values())) == len(ids), 'ambiguous placement')
    # Several npm requests can justify a single Ravel edge. Only collapse
    # duplicates in the reference. A duplicate in the candidate is an extra.
    expected = Counter(set(projected(*edge) for edge in observation['edges']))
    actual = Counter()
    for edge in doc['edges']:
        owner, target = ids[edge['from']], ids[edge['to']]
        ev = edge['evidence']
        if ev['collector'] == 'npm-manifest':
            require(manifest is not None and ev['inputPath'] == MANIFEST and ev['inputDigest'] == manifest_digest
                    and ev['pointer'].startswith('/overrides/'), 'wrong override evidence')
            value = overrides
            for key in ev['pointer'].split('/')[2:]:
                value = value[key.replace('~1', '/').replace('~0', '~')]
            require(isinstance(value, str), 'override evidence must identify a selector')
        else:
            require(ev['collector'] == 'npm-lock' and ev['inputPath'] == LOCK
                    and ev['inputDigest'] == lock_digest and ev['pointer'] == owner, 'wrong requester evidence')
        actual[owner, target, edge['kind'], edge.get('condition', '')] += 1
    return dict(placements=placements, expected=expected.total(), reported=actual.total(),
                matched=(expected & actual).total(), missing=sorted((expected-actual).elements()),
                extra=sorted((actual-expected).elements()), unmatched=observation['unmatched'],
                unresolved=sorted(i['name'] for i in doc['coverage']['issues'] if i['code'] == 'unresolved_dependency'))


def compare(cli, npm_root, folder, raw, manifest):
    # Neither reader can see the other reader's output or a sibling project.
    def read(cmd, name):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/LOCK).write_bytes(raw)
            if manifest is not None:
                (path/MANIFEST).write_bytes(manifest)
            with (folder/(name+'.log')).open('wb') as log:
                data = subprocess.check_output(cmd, cwd=path, stderr=log, timeout=60,
                                               env=dict(os.environ, SOURCE_DATE_EPOCH='0'))
            (folder/(name+'.json')).write_bytes(data)
            return data

    reference = read(['node', PILOT/'observe.cjs', npm_root, '--graph'], 'arborist')
    subject = read([cli, 'scan', LOCK, '--format', 'ravel-json'], 'subject')
    obs = json.loads(reference, object_pairs_hook=unique)
    diff = compare_graph(obs, subject, raw, manifest)
    (folder/'differences.json').write_text(json.dumps(diff, indent=2)+'\n')
    mismatch = any(d['missing'] or d['extra'] for d in (diff, diff['placements']))
    return dict(status='mismatch' if mismatch else 'match', subjectSha256=sha(subject),
                observationSha256=sha(reference), npm=obs['npm'], arborist=obs['arborist'], node=obs['node'],
                placements=diff['placements']['expected'], matchedPlacements=diff['placements']['matched'],
                expected=diff['expected'], reported=diff['reported'], matched=diff['matched'],
                unmatched=len(diff['unmatched']), unresolved=len(diff['unresolved']))


def evaluate(args, group, case, mode):
    directory = args.inputs/case['id']
    folder = args.output/case['id']/mode
    folder.mkdir(parents=True)
    if mode == 'lock' and args.fetch:
        directory.mkdir()
        if group == 'pilot' and args.pilot_inputs:
            (directory/LOCK).write_bytes(load(NPM, case, args.pilot_inputs/case['id']))
        else:
            fetch_npm_file(case, directory, LOCK)
    raw = load(NPM, case, directory)
    require(inventory.decode(raw).get('lockfileVersion') in (2, 3), 'unsupported lock generation')
    manifest = None
    if mode == 'paired':
        if args.fetch:
            fetch_npm_file(case, directory, MANIFEST)
        path = directory/MANIFEST
        require(path.stat().st_size <= MAX_BYTES, 'oversized manifest')
        manifest = path.read_bytes()
        require(sha(manifest) == case['manifestSha256'], 'companion digest mismatch')
    return compare(args.ravel, args.npm_root, folder, raw, manifest)


def summarize(rows):
    return dict(selected=len(rows), outcomes=Counter(r['status'] for r in rows),
                **{key: sum(r.get(key, 0) for r in rows)
                   for key in ('placements', 'matchedPlacements', 'expected', 'reported',
                               'matched', 'unmatched', 'unresolved')})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('--npm-root', required=True, type=Path)
    parser.add_argument('--inputs', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--pilot-inputs', type=Path, help='Reuse pinned pilot locks during fetch')
    parser.add_argument('--group', choices=[*GROUPS, 'all'], default='all')
    args = parser.parse_args()
    args.ravel = args.ravel.resolve(strict=True)
    args.npm_root = args.npm_root.resolve(strict=True)
    pins = (PILOT/'npm-graphs.json').read_bytes()
    groups = samples(pins)
    if args.group != 'all':
        groups = {args.group: groups[args.group]}
    if args.fetch:
        args.inputs.mkdir(parents=True)
    args.output.mkdir(parents=True)
    rows = [dict(group=g, id=c['id'], mode=m, status='pending')
            for g, cases in groups.items() for c in cases for m in MODES]
    cases = {c['id']: c for group in groups.values() for c in group}
    report = dict(schemaVersion=1, scannerSha256=digest(args.ravel), pinsSha256=sha(pins),
                  cases=cases, rows=rows, complete=False)

    def save():
        tmp = args.output/'summary.tmp'
        tmp.write_text(json.dumps(report, indent=2)+'\n')
        tmp.replace(args.output/'summary.json')

    save()
    for row in rows:
        try:
            row.update(evaluate(args, row['group'], cases[row['id']], row['mode']))
        except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError, subprocess.SubprocessError) as exc:
            row.update(status='failed', reason=str(exc))
        save()
    report['complete'] = all(r['status'] != 'failed' for r in rows)
    report['groups'] = {}
    print('\n## npm graph comparison with Arborist\n')
    print('| Group | Mode | Selected | Matched | Mismatched | Failed | Matched / expected edges | Reported |')
    print('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |')
    for g in groups:
        for mode in MODES:
            group = [r for r in rows if r['group'] == g and r['mode'] == mode]
            totals = summarize(group)
            report['groups'][g+'/'+mode] = totals
            counts = totals['outcomes']
            print(f"| {g} | {mode} | {len(group)} | {counts['match']} | {counts['mismatch']} | "
                  f"{counts['failed']} | {totals['matched']} / {totals['expected']} | {totals['reported']} |")
    save()
    if not report['complete']:
        return 1
    return 2 if any(r['status'] == 'mismatch' for r in rows) else 0


if __name__ == '__main__':
    raise SystemExit(main())
