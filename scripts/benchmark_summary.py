"""Summaries for the regular and expanded graph checks."""
import argparse
import json
from pathlib import Path

import check_graph_seeds

# Test names identify measurements, not predetermined success counts.
MODES = {
    'TestDependencyClosure-npm': 'npm', 'TestDependencyClosure-bun': 'Bun',
    'TestNodeLocks-pnpm': 'pnpm', 'TestNodeLocks-yarn-classic': 'Yarn Classic',
    'TestNodeLocks-yarn-berry': 'Yarn Berry', 'TestNodeLocks-deno': 'Deno',
    'TestPackageLocks-uv': 'uv', 'TestPackageLocks-poetry': 'Poetry',
    'TestPackageLocks-cargo': 'Cargo', 'TestPackageLocks-nuget': 'NuGet',
    'TestPackageLocks-composer': 'Composer', 'TestPackageLocks-bundler': 'Bundler',
    'TestMavenTree-maven': 'Maven', 'TestResolvedGraphModel': 'Gradle',
    'TestInstalledGraphs-dpkg': 'dpkg', 'TestInstalledGraphs-apk': 'APK',
    'TestInstalledGraphs-rpm': 'RPM', 'TestGoSelection': 'Go',
}

EDIT_LABELS = {
    'uv-script-root-loss': 'Drop a direct dependency edge from a uv script while keeping the package',
    'swift-git-suffix': 'Drop the PURL for a SwiftPM origin ending in .git/',
    'nuget-unlinked-project': 'Emit a child NuGet project declaration separately from the parent restore result',
    'poetry-ignore-fork-ranges': 'Skip version-range filtering when Poetry has multiple candidates',
    'poetry-trust-sole-range': 'Select the sole Poetry candidate even when it is outside the version range',
    'apk-ignore-fuzzy': 'Drop Alpine dependencies with a ~ constraint',
    'pnpm-dev-scope': 'Drop pnpm development scope',
    'classic-dev-scope': 'Drop Yarn Classic development scope',
    'berry-parent-binding': 'Miss the parent of a patched Yarn Berry package',
    'pnpm-record-location': 'Use the wrong source location for a pnpm dependency record',
}
for manager in ('npm', 'bun'):
    label = 'Bun' if manager == 'bun' else manager
    EDIT_LABELS[manager+'-lost-edges'] = f'Drop {label} dependencies between packages'
    EDIT_LABELS[manager+'-direct-only'] = f'Follow only direct {label} dependencies'
    EDIT_LABELS[manager+'-silent-orphans'] = f'Suppress {label} warnings for packages unreachable from the root'


def load_graphs(directory, *, expanded):
    def read(name):
        return json.loads((directory/(name+'.json')).read_text())

    expected = set(MODES) | {'TestExportOracle'}
    if {p.stem for p in directory.glob('Test*.json')} != expected:
        raise ValueError('incomplete or unknown graph test results')
    modes = {label: read(test) for test, label in MODES.items()}
    for label, row in modes.items():
        size = 4 if expanded and label != 'Go' else 3
        if row['packages'] != size or row['graphs'] <= 0:
            raise ValueError(f'unexpected graph measurement for {label}')
    export = read('TestExportOracle')
    if export['assignments'] <= 0 or export['orders'] != 2:
        raise ValueError('incomplete export measurement')
    result = {'modes': modes, 'export': export}
    if expanded:
        edits = read('edits')
        if sorted(edits) != sorted(name for name, *_ in check_graph_seeds.model_edits()):
            raise ValueError('missing or duplicate generated graph edit')
        result['detected_edits'] = edits
    return result


def graph_rows(graphs):
    total = sum(row['graphs'] for row in graphs['modes'].values())
    modes = len(graphs['modes'])
    assignments = graphs['export']['assignments']
    lines = [
        f'| Component and dependency extraction | **All {total:,} inputs passed** | Components and dependency targets checked across {modes} analysis modes |',
        f'| CycloneDX and SPDX conversion | **All {assignments:,} assignments passed** | Both formats checked in forward and reverse order, including multiple declarations for the same target |',
    ]
    if 'detected_edits' in graphs:
        lines.append(f"| Generated fault checks | **All {len(graphs['detected_edits'])} faults detected** | "
                     "Each injected fault caused the expected check to fail |")
    return lines


def graph_details(graphs):
    lines = ['', '<details>', '<summary>Counts by analysis mode</summary>', '',
             'Different input formats count separately even when they represent the same dependency graph. '
             'Component counts exclude the root.', '',
             '| Analysis mode | Components | Passing inputs |', '| --- | ---: | ---: |']
    for label, row in graphs['modes'].items():
        lines.append(f"| {label} | {row['packages']} | {row['graphs']:,} |")
    n = graphs['export']['assignments']
    orders = graphs['export']['orders']
    return lines + ['', f'The export-only check covers {n:,} assignments in {orders} orders and 2 formats, '
                    f'for {n*orders*2:,} outputs. Conditional relationships preserve the source, target, kind, and '
                    'condition as annotations. Multiple unconditional declarations for the same target are emitted once.',
                    '', '</details>']


def regular_report(graphs, tables):
    def entries(name):
        _, body = (tables/(name+'.hex')).read_text().split('\n', 1)
        return len(''.join(body.split()))

    reach = entries('reach3') + entries('reach4')
    export = entries('export2')
    if export != graphs['export']['assignments']:
        raise ValueError('unexpected export table size')
    return ['## SBOM verification (regular CI)', '',
            '**Dependency extraction and export checks passed.**', '',
            '| Check | Result | What it verifies |', '| --- | --- | --- |',
            f'| Checked-in reference tables | Used in Go tests | {reach:,} reachability checks and {export:,} export checks. '
            'The verifier job checks regeneration with Lean |',
            *graph_rows(graphs), '',
            'Regular CI uses inputs with three components for dependency graph checks. '
            'Four-component inputs and injected fault checks are available [locally]('
            'https://github.com/Pirikara/Ravel/blob/main/docs/benchmarks/effectiveness.md#graph-checks-and-selection).',
            *graph_details(graphs)]


def mutation_overview(mutation, graphs=None):
    if mutation['state'] != 'completed':
        return ['**This run only compared the tools.** It did not test detection of injected faults.', '']
    total = mutation['operators']
    detected = mutation['detected']
    diagnostics = mutation['with_diagnostics']
    combined = mutation['combined_detected']
    missed = [f['id'] for f in mutation['faults'] if not f['detected_by']]
    lines = ['## SBOM verification (expanded)' if graphs else '## Shared benchmark verification', '',
             '**Ravel matched expectations for every selected input before fault injection.**', '']
    if missing := mutation['missing_required_detections']:
        lines += ['**Regression check failed. The shared benchmark missed the following required detections.**',
                  '', ', '.join(f'`{name}`' for name in missing), '']
    if missed:
        lines.append(f'**Faults missed by the shared benchmark: {len(missed)}.**')
        for name in missed:
            extra = ' The generated tests detected this fault.' if graphs and name in graphs['detected_edits'] else ''
            lines.append(f'- {EDIT_LABELS.get(name, name)} (`{name}`).{extra}')
    elif not missing:
        lines.append(f'**Per-population expectations, diagnostics, and the whole-input inventory detected all {total} faults.**')
    lines += ['', 'Faults were injected into Ravel to check the tests. A fault counts as detected when a test fails as expected.', '',
              '| Check | Result | What it verifies |', '| --- | --- | --- |']
    if graphs:
        lines += graph_rows(graphs)
    lines += [f"| Ravel baseline | **All {mutation['baseline_cases']:,} cases passed** | Shared benchmark inputs relevant to these faults |",
              f'| Per-population checks | **{detected} / {total} faults detected** | Compare against the expected results after injecting one fault at a time |',
              f'| Add diagnostic checks | **{diagnostics} / {total} faults detected** | '
              f'Check dependency and reachability warnings, detecting {diagnostics-detected} additional faults |',
              f'| Add whole-input name/version checks | **{combined} / {total} faults detected** | '
              f'Compare declared and resolved records together, detecting {combined-diagnostics} additional faults |', '']
    if graphs:
        shared = {f['id'] for f in mutation['faults']}
        generated = set(graphs['detected_edits'])
        lines += [f'The generated tests and shared benchmark cover {len(generated & shared)} common faults '
                  f'and {len(generated | shared)} distinct fault IDs in total.', '']
        lines += ['The generated tests build inputs from dependency combinations. The shared benchmark uses fixed inputs. '
                  'Their fault coverage differs. Diagnostics and whole-input checks are cumulative results on the same faults.',
                  *graph_details(graphs), '']
    lines += ['**Not evaluated:** Overall detection accuracy on real projects and public images.', '']
    return lines


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    tables = Path(__file__).parent/'graphmodel'/'testdata'
    print('\n'.join(regular_report(load_graphs(parser.parse_args().directory, expanded=False), tables)))
