#!/usr/bin/env python3
"""Check the generated graphs against isolated collector and export edits, without Docker."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from benchmark_faults import apply_fault, graph_faults

MODELS = './scripts/graphmodel'
GRADLE = './internal/collectors/gradle'


def model_edits():
    for name, seed in graph_faults():
        test = 'TestDependencyClosure/'+Path(seed['file']).stem
        reason = 'edges from' if seed['mode'] == 'lost-edges' else 'unreachable packages'
        yield name, seed, MODELS, test, reason

    # These edits test the generated suite only. They do not contribute to the
    # separately measured detection rate on the pinned shared corpus.
    for test, source, before in [
        ('TestNodeLocks/pnpm', 'pnpm/pnpm', '"depends_on", join(occ.condition, to.condition)'),
        ('TestNodeLocks/yarn-classic', 'yarn/classic', 'enqueue(ref, "depends_on", ""'),
        ('TestNodeLocks/yarn-berry', 'yarn/berry', '"depends_on"'),
        ('TestNodeLocks/deno', 'deno/deno', 'From: from, To: to, Kind: "depends_on"'),
        ('TestPackageLocks/uv', 'python/python', '"depends_on"'),
        ('TestPackageLocks/poetry', 'python/poetry', '"depends_on"'),
        ('TestPackageLocks/cargo', 'cargo/cargo', '"depends_on"'),
        ('TestPackageLocks/nuget', 'nuget/nuget', '"depends_on"'),
        ('TestPackageLocks/composer', 'composer/composer', '"depends_on"'),
        ('TestPackageLocks/bundler', 'bundler/bundler', '"depends_on"'),
        ('TestInstalledGraphs/dpkg', 'dpkg/dpkg', '"depends_on"'),
        ('TestInstalledGraphs/apk', 'apk/apk', '"depends_on"'),
        ('TestInstalledGraphs/rpm', 'rpm/rpm', '"depends_on"'),
        ('TestMavenTree/maven', 'maven/tree', '"depends_on"'),
        ('TestResolvedGraphModel', 'gradle/resolved', '"depends_on"'),
    ]:
        package = GRADLE if source == 'gradle/resolved' else MODELS
        seed = {'file': 'internal/collectors/'+source+'.go',
                'before': before, 'after': before.replace('"depends_on"', '"direct"')}
        yield source+'-edge-kind', seed, package, test, 'edge kind'

    omitted = {'file': 'internal/collectors/gomod/resolved.go',
               'before': 'doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: "transitive_graph_unavailable"})',
               'after': ''}
    yield 'go-silent-incomplete', omitted, MODELS, 'TestGoSelection', 'missing graph limitation'

    for name, source, before, after, test, reason in [
        ('npm-ignore-alias-range', 'collectors/npm/requirements', 'return matchesNpmRange(constraint, target)',
         'return true, true', 'TestNpmOccurrences', 'projection resolution'),
        ('nuget-ignore-case-folding', 'collectors/nuget/nuget', 'ids[strings.ToLower(depName)]',
         'ids[depName]', 'TestNuGetOccurrences', 'projection resolution'),
        ('dpkg-use-provider-version', 'collectors/dpkg/dpkg', 'consider(provider.index, provider.version)',
         'consider(provider.index, packages[provider.index].version)', 'TestVirtualProviders/dpkg', 'diagnostics'),
        ('uv-drop-marker', 'collectors/python/python', 'n.resolution, dep.Marker, filtered',
         'n.resolution, filtered', 'TestUVConditions', 'diagnostics'),
        ('cdx-drop-purl', 'export/cyclonedx', 'PURL: c.PURL,', '', 'TestNpmOccurrences', 'projection cyclonedx-json'),
        ('cdx-drop-hash', 'export/cyclonedx', 'Hashes: c.Hashes,', '', 'TestNpmOccurrences', 'projection cyclonedx-json'),
        ('spdx-drop-download', 'export/spdx', 'item.DownloadLocation = packageDownloadLocation(origins[c.ID], c)',
         '', 'TestNpmOccurrences', 'projection spdx-json'),
        ('spdx-promote-conditional', 'export/spdx', 'if e.Condition != "" {',
         'if false {', 'TestNuGetOccurrences', 'projection spdx-json'),
        ('cdx-drop-conditional', 'export/conditional', 'if e.Condition == "" || isImageLockEdge(e) {',
         'if true {', 'TestExportOracle', 'projection cyclonedx-json'),
        ('cdx-duplicate-incomplete-source', 'export/cyclonedx', 'return []composition{{Aggregate: "incomplete", Dependencies: refs}}',
         'if len(refs) > 1 { refs[1] = refs[0] }; return []composition{{Aggregate: "incomplete", Dependencies: refs}}',
         'TestExportOracle', 'projection cyclonedx-json incorrect completeness'),
        ('spdx-drop-conditional', 'export/spdx', 'if isImageLockEdge(e) {',
         'if e.Condition != "" {', 'TestExportOracle', 'projection spdx-json'),
        ('cdx-duplicate-roles', 'export/cyclonedx', 'children = slices.Compact(children)',
         'children = slices.Clone(children)', 'TestExportOracle', 'projection cyclonedx-json'),
        ('spdx-duplicate-roles', 'export/spdx', 'if !seen[rel] {',
         'if true {', 'TestExportOracle', 'projection spdx-json'),
    ]:
        seed = {'file': 'internal/'+source+'.go', 'before': before, 'after': after}
        yield name, seed, MODELS, test, reason


def run(output=None):
    detected = []
    root = Path(__file__).resolve().parents[1]
    # Go resolves overlay keys relative to PWD, including its spelling on macOS.
    env = dict(os.environ, PWD=str(root), RAVEL_GRAPH_EXHAUSTIVE='0')
    command = ['go', 'test', '-count=1', '-p', '2']
    subprocess.run([*command, MODELS, GRADLE], cwd=root, env=env, check=True, timeout=180)
    with tempfile.TemporaryDirectory(prefix='ravel-graph-') as tmp:
        overlay = Path(tmp)/'overlay.json'
        for name, seed, package, test, reason in model_edits():
            original = root/seed['file']
            replacement = Path(tmp)/original.name
            replacement.write_text(apply_fault(original.read_text(), seed))
            overlay.write_text(json.dumps({'Replace': {str(original): str(replacement)}}))
            pattern = '/'.join('^'+re.escape(part)+'$' for part in test.split('/'))
            result = subprocess.run([*command, '-json', '-overlay', str(overlay), '-run', pattern, package],
                                    cwd=root, env=env, text=True, capture_output=True, timeout=180)
            events = [json.loads(line) for line in result.stdout.splitlines()]
            failed = {e.get('Test') for e in events if e['Action'] == 'fail'}
            witnesses = [e['Output'].strip() for e in events if e.get('Test') == test and
                         re.search(r'mask=0x[0-9a-f]+: '+reason, e.get('Output', ''))]
            if result.returncode != 1 or failed != {None, test.split('/')[0], test} or len(witnesses) != 1:
                raise RuntimeError(f'{name}: expected one graph counterexample; got\n{result.stdout}{result.stderr}')
            detected.append(name)
            print(name, witnesses[0], flush=True)
    if output is not None:
        output.write_text(json.dumps(detected, indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Save detected edit IDs after a complete run')
    run(parser.parse_args().output)
