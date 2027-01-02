"""Check saved Ravel inventories with the cross-tool coordinate projection."""
import argparse
from pathlib import Path

import benchmark_corpus as corpus
import benchmark_revision
import compare_benchmark as comparison


def inventory_difference(doc, case):
    """Keep the lifecycle assertions separate. Compare the union across stages."""
    comparison.profile(case)
    _, populations = comparison.adapt_output('ravel', doc, case)
    grouped = {}
    for pop in populations:
        coords = pop['coordinates']
        corpus.need(coords['coordinate_state'] in {'exact', 'mismatch'},
                    'unclassified inventory in '+case['descriptor']['id'])
        role = 'project' if pop['lifecycle'] == 'declared-project' else 'package'
        key = (pop['ecosystem'], role)
        # A coordinate may belong to another stage of this same ecosystem.
        # Count it as extra only if absent from every expected stage.
        extra = {tuple(c) for c in coords['extra']}
        missing, common = grouped.setdefault(key, (set(), extra))
        common.intersection_update(extra)
        missing.update(tuple(c) for c in coords['missing'])
    return [{'ecosystem': family, 'role': role, 'missing': corpus.sorted_values(missing),
             'extra': corpus.sorted_values(extra)}
            for (family, role), (missing, extra) in sorted(grouped.items()) if missing or extra]


def check_results(cases, output, corpus_commit=corpus.CORPUS_COMMIT):
    results = corpus.read_json(output/'results.json')
    corpus.need(results['metadata']['corpus_commit'] == corpus_commit, 'incorrect corpus revision')
    selected = {r['id']: r for r in results['cases']}
    corpus.need(selected and len(selected) == len(results['cases']) and
                all(r['status'] == 'passed' for r in results['cases']), 'incomplete baseline')
    rows = []
    for case in cases:
        desc = case['descriptor']
        cid = desc['id']
        if cid not in selected:
            continue
        row = selected.pop(cid)
        if desc['category'] != 'authored-contract' or not case['expected']['populations']:
            continue
        path = output/cid/'ravel.json'
        corpus.need(row['descriptor_sha256'] == case['descriptor_sha256'] and
                    row['scan']['stdout_sha256'] == corpus.digest(path),
                    'changed fixture or saved output for '+cid)
        diff = inventory_difference(corpus.read_json(path), case)
        rows.append({'id': cid, 'differences': diff})
    corpus.need(not selected, 'unknown benchmark cases')
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path, required=True)
    parser.add_argument('--corpus-commit', default=corpus.CORPUS_COMMIT)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    benchmark_revision.verify_checkout(args.corpus, args.corpus_commit)
    rows = check_results(corpus.load_corpus(args.corpus.resolve()), args.output, args.corpus_commit)
    failed = [r for r in rows if r['differences']]
    corpus.dump(args.output/'inventory.json', {'cases': rows})
    print('### Whole-input package name and version checks\n')
    if not rows:
        print('The selection contains no authored cases with package expectations.')
        return 0
    print(f'**{len(rows)-len(failed)}/{len(rows)} authored cases** matched. '
          'This compares declared and resolved records together and checks for extra components with unknown versions.')
    for r in failed:
        print(f"- Differences for `{r['id']}` are recorded in `inventory.json`.")
    return int(bool(failed))


if __name__ == '__main__':
    raise SystemExit(main())
