#!/usr/bin/env python3
"""Compare saved native captures and CycloneDX 1.7 for selected fixture cases."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess

import compare_benchmark as comparison
from replay_benchmark_comparison import check_digest, read_json

corpus = comparison.corpus


def scope(case, coordinates):
    return {key: coordinates[key] for key in
            ('coordinate_state', 'matched', 'expected', 'missing', 'extra')} | {
                'unclassified_records': len(coordinates['unclassified']),
                'out_of_scope_records': len(coordinates['out_of_scope']),
                'population': case['id'],
            }


def multiplicity(coordinates, pop):
    excluded = set(coordinates['out_of_scope'])
    return Counter(corpus.normalize(r['name'], r['version'], pop['ecosystem'])
                   for index, r in enumerate(coordinates['records'])
                   if index not in excluded and r['ecosystem'] is not None and r['name'])


def changes(before, after):
    return [{'coordinate': coordinate, 'native_records': before[coordinate], 'cyclonedx_records': after[coordinate]}
            for coordinate in corpus.sorted_values(before.keys() | after.keys())
            if before[coordinate] != after[coordinate]]


def compare_case(case, saved, exports, output, recorded, syft_image):
    docs, captures = {}, {}
    for tool in comparison.TOOLS:
        native = saved/(tool+'.json')
        check_digest(native, recorded[tool]['scan']['stdout_sha256'])
        corpus.need(recorded[tool]['execution_state'] == 'completed', 'pilot needs completed captures')
        docs[tool] = corpus.read_json(native)
        captures[tool] = {'native_capture_sha256': corpus.digest(native)}
    output.mkdir()
    syft_cdx = output/'syft.cdx.json'
    command = ['docker', 'run', '--rm', '--read-only', '--network', 'none', '--memory', '1g', '--cpus', '2',
               '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false', '-v', str(saved)+':/input:ro',
               syft_image, 'convert', '/input/syft.json', '-o', 'cyclonedx-json@1.7']
    run = corpus.command(command, syft_cdx, output/'syft-convert.log', 60)
    corpus.need(run['exit'] == 0, 'Syft conversion failed')
    captures['syft']['conversion'] = run

    losses = read_json(exports/'ravel-losses.json')
    corpus.need(losses['native_sha256'] == captures['ravel']['native_capture_sha256'],
                'Ravel export was not derived from the same capture')
    captures['ravel']['export_fidelity'] = losses['formats']
    captures['ravel']['native_contract'] = corpus.score_document(docs['ravel'], case)

    # Reuse the CycloneDX projection used by the comparison, and score only the
    # package coordinates. Keep richer native relationship claims separate.
    paths = {'ravel': exports/'cyclonedx-json.json', 'syft': syft_cdx, 'trivy': saved/'trivy.json'}
    for tool, path in paths.items():
        capture = captures[tool]
        capture['cyclonedx_sha256'] = corpus.digest(path)
        cdx = corpus.read_json(path)
        native_populations = {}
        if tool != 'trivy':
            _, native = comparison.adapt_output(tool, docs[tool], case)
            native_populations = {p['id']: p for p in native}
        else:
            capture['native'] = {'state': 'unsupported', 'reason': 'the comparison captured Trivy CycloneDX only'}
        capture['populations'] = []
        for pop in case['expected']['populations']:
            corpus.need(pop['lifecycle'] != 'declared-project', 'pilot expects a package population')
            cdx_score = comparison.adapt_trivy(cdx, pop)
            detail = {'cyclonedx': scope(pop, cdx_score)}
            if 'dependency_edges' in pop['metrics']:
                edges_only = {**pop, 'metrics': ['dependency_edges']}
                detail['cyclonedx_relations'] = comparison.compare_relations(
                    'trivy', cdx, cdx_score['records'], edges_only)
            if pop['id'] in native_populations:
                native_result = native_populations[pop['id']]
                native_coordinates = native_result['coordinates']
                detail['native'] = scope(pop, native_coordinates)
                detail['native_relations'] = native_result['relations']
                detail['native_origins'] = native_result['origins']
                if 'scope_unresolved' not in (native_coordinates['coordinate_state'], cdx_score['coordinate_state']):
                    detail['coordinate_record_count_changes'] = changes(
                        multiplicity(native_coordinates, pop), multiplicity(cdx_score, pop))
                else:
                    detail['record_count_comparison'] = 'unclassified'
            capture['populations'].append(detail)
    return captures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('corpus', 'saved', 'exports', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--case', action='append', required=True)
    args = parser.parse_args()
    saved, exports, output = (p.resolve() for p in (args.saved, args.exports, args.output))
    result = read_json(saved/'results.json')
    metadata = result['metadata']
    corpus.need(corpus.digest(args.corpus/'catalog.json') == metadata['catalog_sha256'], 'corpus pin mismatch')
    cases = {c['descriptor']['id']: c for c in corpus.load_corpus(args.corpus.resolve())}
    rows = {r['id']: r for r in result['cases']}
    corpus.need(metadata['tools']['syft']['reference'] == comparison.SYFT_IMAGE, 'Syft reference changed')
    found_image = json.loads(subprocess.check_output(
        ['docker', 'image', 'inspect', comparison.SYFT_IMAGE], text=True, timeout=30))[0]
    platform = found_image['Os']+'/'+found_image['Architecture']
    corpus.need(platform == metadata['platform'], 'Syft converter platform differs from the capture')
    version = subprocess.check_output(
        ['docker', 'run', '--rm', '--network', 'none', '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false',
         comparison.SYFT_IMAGE, 'version'], text=True, timeout=30).strip()
    corpus.need(version == metadata['tools']['syft']['version'], 'Syft converter version differs from the capture')
    output.mkdir(parents=True, exist_ok=False)
    evidence = {'capture_metadata': metadata, 'converter_image_id': found_image['Id'], 'cases': {},
                'common_scope': 'CycloneDX 1.7 package coordinates and requested coordinate-level edges',
                'limits': ['Equal coordinate counts do not prove identity of source records or snapshot edges.',
                           'The standard-format score does not assess peer context, alias requests, conditions, '
                           'origin attribution or containment. The Ravel export verification and loss counts '
                           'record format fidelity separately.']}
    for cid in args.case:
        corpus.need(rows[cid]['descriptor_sha256'] == cases[cid]['descriptor_sha256'], 'case descriptor changed')
        evidence['cases'][cid] = compare_case(cases[cid], saved/cid, exports/cid, output/cid,
                                              rows[cid]['tools'], found_image['Id'])
    corpus.dump(output/'results.json', evidence)


if __name__ == '__main__':
    main()
