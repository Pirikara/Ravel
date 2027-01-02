#!/usr/bin/env python3
"""Verify a saved comparison and regenerate its reports without running a scanner."""
import argparse
import copy
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    with path.open(encoding='utf-8') as stream:
        return json.load(stream)


def check_digest(path, expected):
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    require(actual == expected, f'SHA-256 mismatch: {path}')


def check_checkout(root, expected):
    git = ['git', '-C', str(root)]
    commit = subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip()
    require(commit == expected, f'checkout {root} must be at {expected}')
    require(subprocess.run([*git, 'diff', '--quiet', 'HEAD', '--']).returncode == 0,
            f'tracked files are modified in {root}')


def replay(source, corpus_root, saved, output):
    original = read_json(saved/'results.json')
    plan = read_json(saved/'run-plan.json')
    metadata = original['metadata']
    check_checkout(source, metadata['ravel_commit'])
    check_checkout(corpus_root, metadata['corpus_commit'])
    check_digest(corpus_root/'catalog.json', metadata['catalog_sha256'])
    modules = source/'scripts'
    for name, key in (('compare_benchmark.py', 'adapter_sha256'),
                      ('benchmark_origins.py', 'origin_adapter_sha256'),
                      ('benchmark_corpus.py', 'corpus_consumer_sha256')):
        check_digest(modules/name, metadata[key])
    sys.path.insert(0, str(modules))
    comparison = importlib.import_module('compare_benchmark')
    corpus = comparison.corpus

    cases = {case['descriptor']['id']: case for case in corpus.load_corpus(corpus_root)}
    case_ids = [row['id'] for row in original['cases']]
    require(case_ids == [row['id'] for row in plan['cases']] and len(case_ids) == len(set(case_ids)),
            'recorded cases do not match the run plan')
    rows = []
    captures = 0
    for row in original['cases']:
        cid = row['id']
        case = cases[cid]
        case_dir = saved/cid
        if 'descriptor_sha256' in row:
            require(case['descriptor_sha256'] == row['descriptor_sha256'], f'changed case descriptor: {cid}')
        if (case_dir/'case-results.json').is_file():
            require(read_json(case_dir/'case-results.json') == row, f'checkpoint differs: {cid}')
        rebuilt = copy.deepcopy(row)
        for tool in comparison.TOOLS:
            record = rebuilt['tools'][tool]
            if 'scan' not in record:
                require(record['execution_state'] != 'completed', f'missing capture metadata: {cid}/{tool}')
                continue
            raw = case_dir/(tool+'.json')
            check_digest(raw, record['scan']['stdout_sha256'])
            check_digest(case_dir/(tool+'.log'), record['scan']['stderr_sha256'])
            if record['execution_state'] != 'completed':
                continue
            require(record['scan']['exit'] == 0, f'completed scan had a nonzero exit: {cid}/{tool}')
            doc = corpus.read_json(raw)
            coordinates, populations = comparison.adapt_output(tool, doc, case)
            record['coordinates'] = coordinates
            record['populations'] = populations
            record['scoring_checks'] = comparison.audit_projection(tool, doc, case, coordinates, populations)
            captures += 1
        rows.append(rebuilt)

    output.mkdir(parents=True, exist_ok=False)
    comparison.write_reports(output, metadata, rows, original.get('setup_error'))
    actual = read_json(output/'results.json')
    for key in original:
        require(actual.get(key) == original[key], f'replayed results differ in {key}')
    print(f'Verified {len(rows)} cases and rescored {captures} completed captures')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ravel-source', type=Path, required=True, help='checkout at the recorded Ravel revision')
    parser.add_argument('--corpus', type=Path, required=True, help='checkout at the recorded corpus revision')
    parser.add_argument('--saved', type=Path, required=True, help='extracted comparison-results directory')
    parser.add_argument('--output', type=Path, required=True, help='new directory for regenerated reports')
    args = parser.parse_args()
    try:
        replay(args.ravel_source.resolve(), args.corpus.resolve(), args.saved.resolve(), args.output.resolve())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'{error}\n')


if __name__ == '__main__':
    main()
