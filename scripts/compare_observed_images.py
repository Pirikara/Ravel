#!/usr/bin/env python3
"""Measure observed-population coordinate recall for pinned OCI images."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

import benchmark_revision
import compare_benchmark as comparison
from groundtruth_images import ravel_inventory

corpus = comparison.corpus
PILOT = ('debian-bookworm-arm64', 'python-3.13-arm64')
SUPPORTED = {'deb', 'pypi'}


def observation_scope(pop):
    if pop['ecosystem'] == 'deb':
        return 'dpkg installed records'
    if pop['ecosystem'] == 'pypi':
        evidence = Path(pop['evidence'][0]).name
        return {'python-system.json': 'system interpreter visibility',
                'python-venv.json': 'virtual environment interpreter visibility'}.get(evidence, 'interpreter visibility')
    return 'unsupported observation'


def observed_recall(pop, coordinates):
    corpus.need(not pop['closed_world'], 'image observations must be open world')
    def normalize(name, version):
        return corpus.normalize(name, version, pop['ecosystem'])

    expected = {normalize(p['name'], p['version']) for p in pop['packages']}
    detected = {normalize(*coordinate) for coordinate in coordinates}
    matched = len(expected & detected)
    return {'state': 'scored', 'observed': len(expected), 'matched': matched,
            'observation_recall': matched/len(expected) if expected else None,
            'missing_observations': corpus.sorted_values(expected-detected),
            'additional_unadjudicated': corpus.sorted_values(detected-expected)}


def project(tool, doc, pop):
    if tool == 'ravel':
        return ravel_inventory(doc['components'], pop['ecosystem']).keys()
    adapted = comparison.adapt_syft(doc, pop) if tool == 'syft' else comparison.adapt_trivy(doc, pop)
    excluded = set(adapted['out_of_scope'])
    return {(r['name'], r['version']) for i, r in enumerate(adapted['records'])
            if i not in excluded and r['ecosystem'] == pop['ecosystem'] and r['name']}


def tool_info(images, ravel_commit):
    result = {}
    for tool, reference in images.items():
        [info] = json.loads(subprocess.check_output(['docker', 'image', 'inspect', reference], text=True, timeout=30))
        corpus.need(info['Os']+'/'+info['Architecture'] == comparison.PLATFORM, 'native Linux ARM64 scanner images required')
        version = subprocess.check_output(
            ['docker', 'run', '--rm', '--network', 'none', '--read-only', '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false',
             reference, 'version'], text=True, timeout=30).strip()
        if tool == 'ravel':
            corpus.need(ravel_commit in version, 'Ravel version differs from the selected commit')
        result[tool] = {'reference': reference, 'image_id': info['Id'], 'version': version}
    return result


def compare(case, tools, cache, output, timeout, allow_pull):
    target = case['descriptor']['target']
    check = {'id': case['descriptor']['id'], 'target': target,
             'descriptor_sha256': case['descriptor_sha256'], 'scans': {}, 'populations': []}
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix='ravel-observed-') as work:
        work = Path(work)
        if allow_pull:
            pull = corpus.command(['docker', 'pull', '--platform', target['platform'], target['reference']],
                                  output/'pull.log', output/'pull.stderr', timeout)
            corpus.need(pull['exit'] == 0, 'could not pull the pinned target')
        archive = work/'image.tar'
        saved = corpus.command(['docker', 'image', 'save', '--output', str(archive), target['reference']],
                               output/'save.log', output/'save.stderr', timeout)
        corpus.need(saved['exit'] == 0, 'could not export the pinned target')
        corpus.verify_image_archive(archive, target)
        check['archive_sha256'] = corpus.digest(archive)
        options = {'rootfs': True, 'artifact': False, 'syft_nested': False, 'rpm_archive': False}
        docs = {}
        for tool, info in tools.items():
            scan = comparison.scan_container(tool, info['image_id'], archive, work/tool, cache, output,
                                             options, timeout, target['platform'])
            check['scans'][tool] = scan
            if scan['exit'] == 0:
                docs[tool] = corpus.read_json(output/(tool+'.json'))
        for pop in case['expected']['populations']:
            corpus.need(not pop['closed_world'], 'observed-image population is closed')
            detail = {'id': pop['id'], 'ecosystem': pop['ecosystem'], 'scope': observation_scope(pop),
                      'evidence': pop['evidence'], 'tools': {}}
            if pop['ecosystem'] == 'pypi':
                detail['physical_placement'] = 'unsupported'
            for tool in tools:
                if pop['ecosystem'] not in SUPPORTED:
                    detail['tools'][tool] = {'state': 'unsupported'}
                elif tool not in docs:
                    detail['tools'][tool] = {'state': 'scan_error'}
                else:
                    detail['tools'][tool] = observed_recall(pop, project(tool, docs[tool], pop))
            check['populations'].append(detail)
    corpus.dump(output/'case-results.json', check)
    return check


def write_report(output, result):
    lines = ['# Observed OCI image comparison', '',
             'Recall is measured against each named observation. Extra detections are unadjudicated.',
             'Python coordinates are matched against the named interpreter’s visible distributions. '
             'Physical placement and attribution to a specific interpreter need separate evidence.', '',
             '| Image | Observation | Tool | Matched / Observed | Additional unadjudicated |',
             '| --- | --- | --- | ---: | ---: |']
    for case in result['cases']:
        for pop in case['populations']:
            for tool, score in pop['tools'].items():
                if score['state'] == 'scored':
                    counts = f"{score['matched']} / {score['observed']}"
                    additional = len(score['additional_unadjudicated'])
                else:
                    counts, additional = score['state'], '—'
                lines.append(f"| {case['id']} | {pop['scope']} | {tool} | {counts} | {additional} |")
    (output/'report.md').write_text('\n'.join(lines)+'\n', encoding='utf-8')
    corpus.dump(output/'results.json', result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('corpus', 'java-cache', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--corpus-commit', required=True)
    parser.add_argument('--ravel-image', required=True)
    parser.add_argument('--ravel-commit', required=True)
    parser.add_argument('--case', action='append')
    parser.add_argument('--pull', action='store_true', help='acquire the pinned targets before offline scans')
    args = parser.parse_args()
    output, root = args.output.resolve(), args.corpus.resolve()
    corpus.need(not output.is_relative_to(root), 'output inside corpus')
    benchmark_revision.verify_checkout(root, args.corpus_commit)
    ravel_commit = benchmark_revision.checked_commit(args.ravel_commit)
    cases = {c['descriptor']['id']: c for c in corpus.load_corpus(root)}
    selected = [cases[cid] for cid in (args.case or PILOT)]
    corpus.need(all(c['descriptor']['category'] == 'observed-image' for c in selected),
                'the image pilot accepts observed images only')
    tools = tool_info({'ravel': args.ravel_image, 'syft': comparison.SYFT_IMAGE,
                       'trivy': comparison.TRIVY_IMAGE}, ravel_commit)
    cache = args.java_cache.resolve()
    result = {'corpus_commit': args.corpus_commit, 'ravel_commit': ravel_commit, 'tools': tools,
              'java_db': comparison.verify_java_cache(cache), 'cases': []}
    output.mkdir(parents=True, exist_ok=False)
    for case in selected:
        cid = case['descriptor']['id']
        result['cases'].append(compare(case, tools, cache, output/cid, 300, args.pull))
        write_report(output, result)
    if any(scan['exit'] != 0 for case in result['cases'] for scan in case['scans'].values()):
        raise SystemExit(2)


if __name__ == '__main__':
    main()
