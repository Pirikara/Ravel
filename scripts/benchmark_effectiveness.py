#!/usr/bin/env python3
"""Evaluate a fixed corpus and observed results; never rank universal tool accuracy."""
import argparse
from collections import Counter, defaultdict
import fnmatch
import hashlib
import itertools
import json
import math
from pathlib import Path
import re
import subprocess
import zipfile

import benchmark_corpus as corpus
import benchmark_faults as faults
import benchmark_revision
from benchmark_inventory import inventory_difference
import benchmark_summary as report
import compare_benchmark as comparison

TOOLS = ('ravel', 'syft', 'trivy')
FIELDS = ('coordinate_state', 'matched', 'expected', 'emitted', 'missing', 'extra')

# Preserve the established detections by identity. A new experimental edit
# cannot compensate for a lost detection or silently become a release target.
REQUIRED_DETECTIONS = frozenset({
    'uv-script-root-loss', 'swift-git-suffix', 'nuget-unlinked-project',
    'poetry-ignore-fork-ranges', 'poetry-trust-sole-range', 'apk-ignore-fuzzy',
    'pnpm-dev-scope', 'classic-dev-scope', 'berry-parent-binding', 'pnpm-record-location',
    'npm-lost-edges', 'npm-direct-only', 'npm-silent-orphans',
    'bun-lost-edges', 'bun-direct-only', 'bun-silent-orphans',
})


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


class Results:
    """Read selected JSON/log files without extracting or executing artifact content."""
    def __init__(self, path):
        self.path = path
        self.zip = zipfile.ZipFile(path) if path.is_file() else None
        self.prefix = ''
        if self.zip:
            names = self.zip.namelist()
            corpus.need(len(names) == len(set(names)) and len(names) <= 10000, 'duplicate/oversized artifact inventory')
            matches = [prefix for prefix in ['', 'comparison-results/'] if prefix+'results.json' in names]
            corpus.need(len(matches) == 1, 'ambiguous comparison result location')
            self.prefix = matches[0]

    def bytes(self, name):
        if self.zip:
            entry = self.zip.getinfo(self.prefix+name)
            corpus.need(entry.file_size <= corpus.MAX_JSON, 'oversized artifact member')
            return self.zip.read(entry)
        path = corpus.safe_path(self.path, name)
        corpus.need(path.stat().st_size <= corpus.MAX_JSON, 'oversized result file')
        return path.read_bytes()

    def json(self, name):
        def unique(pairs):
            result = {}
            for key, value in pairs:
                corpus.need(key not in result, 'duplicate result JSON key')
                result[key] = value
            return result
        return json.loads(self.bytes(name), object_pairs_hook=unique)

    def close(self):
        if self.zip:
            self.zip.close()


def comparison_corpus_commit(path, source_commit):
    """Read the corpus revision from a comparison artifact for a verified run."""
    reader = Results(path)
    try:
        metadata = reader.json('results.json')['metadata']
        corpus.need(metadata['ravel_commit'] == source_commit, 'artifact source mismatch')
        return benchmark_revision.checked_commit(metadata.get('corpus_commit'))
    finally:
        reader.close()


def format_stratum(case):
    """Input-derived strata, deliberately separate from the corpus's family count."""
    formats = set()
    names = {Path(r['path']).name for r in case['descriptor']['target']['files']}
    fixed = {'Cargo.lock': 'cargo-lock', 'Gemfile.lock': 'bundler', 'benchmark.gemspec': 'gemspec',
             'Pipfile.lock': 'pipenv', 'Podfile.lock': 'cocoapods', 'bun.lock': 'bun',
             'cabal.project.freeze': 'cabal', 'composer.lock': 'composer-lock',
             'gradle.lockfile': 'gradle-lock', 'buildscript-gradle.lockfile': 'gradle-lock',
             'installed.json': 'composer-installed',
             'mix.lock': 'mix', 'packages.config': 'nuget-packages-config',
             'packages.lock.json': 'nuget-lock', 'project.assets.json': 'nuget-assets',
             'pdm.lock': 'pdm', 'poetry.lock': 'poetry', 'pubspec.lock': 'pub',
             'rebar.lock': 'rebar', 'renv.lock': 'renv', 'rpmdb.sqlite': 'rpm-sqlite',
             'stack.yaml.lock': 'stack', 'uv.lock': 'uv', 'npm-shrinkwrap.json': 'npm-shrinkwrap',
             'go.mod': 'go-mod', 'modules.txt': 'go-vendor', 'pom.xml': 'maven-pom',
             'dependency-tree.json': 'maven-tree', 'conda-lock.yml': 'conda-lock',
             'Chart.yaml': 'helm-manifest', 'Chart.lock': 'helm-lock',
             'METADATA': 'python-dist-info', 'status': 'dpkg-status'}
    for ref in case['descriptor']['target']['files']:
        path = Path(ref['path'])
        name = path.name
        if path.parent.parts[-2:] == ('gradle', 'dependency-locks') and path.suffix == '.lockfile':
            formats.add('gradle-legacy-lock')
        elif name in fixed:
            formats.add(fixed[name])
        elif name in {'shard.lock', 'pixi.lock'}:
            raw = corpus.checked_file(case['home'], ref).read_text()
            version = re.search(r'''(?m)^version:\s*['"]?(\d+)''', raw)
            family = 'shards' if name == 'shard.lock' else 'pixi'
            formats.add(family + ('-v'+version[1] if version else '-unknown'))
        elif name.endswith(('.py.lock', '.pyw.lock')):
            formats.add('uv-script')
        elif name.endswith('.sbt.lock'):
            formats.add('sbt-lock')
        elif path.parent.parts[-2:] == ('.github', 'workflows') and path.suffix in {'.yml', '.yaml'}:
            formats.add('github-actions')
        elif path.suffix == '.php' and 'wp-content' in path.parts:
            formats.add('wordpress-plugin')
        elif name == 'yarn.lock':
            raw = corpus.checked_file(case['home'], ref).read_bytes()
            formats.add('yarn-berry' if re.search(rb'(?m)^__metadata:', raw) else 'yarn-classic')
        elif name == 'pnpm-lock.yaml':
            raw = corpus.checked_file(case['home'], ref).read_text()
            version = re.search(r'(?m)^lockfileVersion:\s*[\'"]?([0-9]+)', raw)
            formats.add('pnpm-v'+version[1] if version else 'pnpm-unknown')
        elif name in {'package-lock.json', 'conan.lock', 'Package.resolved', 'deno.lock'}:
            data = corpus.read_json(corpus.checked_file(case['home'], ref))
            key = 'lockfileVersion' if name == 'package-lock.json' else 'version'
            formats.add({'package-lock.json': 'npm-v', 'conan.lock': 'conan-v',
                         'Package.resolved': 'swift-v', 'deno.lock': 'deno-v'}[name]+str(data.get(key, 'unknown')))
        elif name == 'Manifest.toml':
            raw = corpus.checked_file(case['home'], ref).read_text()
            formats.add('julia-v2' if re.search(r'(?m)^manifest_format\s*=', raw) else 'julia-v1')
        elif name == 'installed':
            raw = corpus.checked_file(case['home'], ref).read_bytes()
            formats.add('apk-adb' if raw.startswith(b'ADB') else 'apk-installed')
        elif path.suffix in {'.jar', '.war', '.whl', '.egg', '.nupkg', '.deb', '.rpm', '.tgz', '.gem'}:
            formats.add(path.suffix[1:]+'-artifact')
        elif name.endswith(('.tar.gz', '.tar.bz2')):
            formats.add('sdist-artifact')
        elif path.suffix == '.egg-info':
            formats.add('python-egg-info')
        elif 'conda-meta' in path.parts and path.suffix == '.json':
            formats.add('conda-installed')
        elif 'requirements' in name and path.suffix == '.txt':
            formats.add('requirements')
    if 'pyproject.toml' in names and not names & {'uv.lock', 'poetry.lock', 'pdm.lock'}:
        formats.add('pyproject')
    if 'package.json' in names and not formats:
        formats.add('node-package-json')
    return '+'.join(sorted(formats)) or 'unclassified-input'


def interaction_rows(root, cases):
    model = corpus.read_json(root/'interaction-models.json')
    corpus.need(model.get('coverage') == 'full-factorial', 'unsupported interaction model')
    rows, pairs = {}, set()
    for name, spec in model['models'].items():
        axes = spec['axes']
        corpus.need(isinstance(axes, dict) and 2 <= len(axes) <= 8 and all(
            isinstance(v, list) and 2 <= len(v) <= 8 and all(isinstance(x, str) for x in v)
            and len(v) == len(set(v)) for v in axes.values()), 'invalid axes')
        corpus.need(math.prod(len(v) for v in axes.values()) <= len(cases), 'oversized factorial model')
        assignments = set()
        for cid, case in cases.items():
            if not fnmatch.fnmatchcase(cid, spec['case_glob']):
                continue
            corpus.need(cid not in rows, 'case belongs to multiple interaction models')
            ref = case['evidence'].get('evidence/conditions.json')
            corpus.need(ref, 'missing hashed factor assignment')
            values = corpus.read_json(corpus.checked_file(case['home'], ref))
            corpus.need(set(values) == set(axes) and all(values[k] in axes[k] for k in axes), 'invalid assignment')
            assignment = tuple(values[k] for k in axes)
            corpus.need(assignment not in assignments, 'duplicate assignment')
            assignments.add(assignment)
            tokens = {('pair', name, a, values[a], b, values[b]) for a, b in itertools.combinations(axes, 2)}
            rows[cid] = {'model': name, 'values': values, 'tokens': tokens}
            pairs.update(tokens)
        corpus.need(assignments == set(itertools.product(*axes.values())), 'incomplete factorial input')
    return rows, pairs


def outcome(populations):
    """A measured symptom vector is not an independent defect/root-cause ID."""
    vector = []
    for pop in populations:
        entries = [('coordinates', pop['coordinates']['coordinate_state'], pop['coordinates'])]
        entries += [(key, detail['state'], detail) for group in ['relations', 'origins']
                    for key, detail in sorted(pop.get(group, {}).items())]
        vector.append([pop['ecosystem'], pop['lifecycle'], [[name, state,
            len(detail.get('missing', [])), len(detail.get('extra', [])),
            bool(detail.get('unresolved_edges') or detail.get('unresolved_sources'))]
            for name, state, detail in entries]])
    return vector


def feature_tokens(case):
    tokens = set()
    for pop in case['expected']['populations']:
        family = pop['ecosystem']
        for metric in pop['metrics']:
            tokens.add(('feature', family, pop['lifecycle'], metric))
        for metric, field in [('dependency_edges', 'dependencies'), ('root_dependencies', 'root_dependencies'),
                              ('go_replacements', 'replacements'), ('record_dependencies', 'record_dependencies')]:
            if metric in pop['metrics']:
                tokens.add(('polarity', family, metric, 'nonempty' if pop[field] else 'empty'))
        for metric in ['declared_origins', 'recorded_origins']:
            if metric in pop['metrics']:
                for p in pop['packages']:
                    tokens.add(('polarity', family, metric, 'nonempty' if p[metric] else 'empty'))
        for edge in pop.get('root_dependencies', []):
            tokens.add(('root-scope', family, edge['scope'], edge['name']))
        for membership in pop.get('configuration_memberships', []):
            for name in membership['configurations']:
                tokens.add(('configuration', family, Path(membership['input']).name, name))
        if any(p['version'] is None for p in pop['packages']):
            tokens.add(('inventory', family, 'unknown-version'))
        if len({p['name'] for p in pop['packages']}) < len(pop['packages']):
            tokens.add(('inventory', family, 'multiple-versions'))
        if len({r['package'] for r in pop.get('source_records', [])}) < len(pop.get('source_records', [])):
            tokens.add(('records', family, 'equal-coordinate-records'))
    return tokens


def greedy_subset(coverage, mandatory, costs):
    """A reproducible heuristic, not an optimal/minimum or future-fault guarantee."""
    required = set().union(*coverage.values())
    selected = set(mandatory)
    covered = set().union(*(coverage[c] for c in selected)) if selected else set()
    while covered != required:
        candidates = set(coverage)-selected
        winner = min(candidates, key=lambda c: (-len(coverage[c]-covered), costs[c], c))
        corpus.need(coverage[winner]-covered, 'uncoverable subset constraint')
        selected.add(winner)
        covered.update(coverage[winner])
    for candidate in sorted(selected-set(mandatory), key=lambda c: (-costs[c], c)):
        rest = selected-{candidate}
        if set().union(*(coverage[c] for c in rest)) == required:
            selected.remove(candidate)
    return selected, required


def orphan_mismatch(doc):
    """Native consistency only. Shared expectations still decide edge correctness."""
    coverage = doc['coverage']
    if coverage['manager'] not in {'npm', 'bun'}:
        return None  # No single collector root in merged graphs.
    ids = [c['id'] for c in doc['components']]
    vertices = {'root', *ids}
    corpus.need(len(vertices) == len(ids)+1 and all(ids), 'invalid graph identities')
    edges = {(e['from'], e['to']) for e in doc['edges']}
    corpus.need(all(u in vertices and v in vertices for u, v in edges), 'unknown graph endpoint')
    reached = {'root'}
    if coverage['manager'] == 'bun':
        reached.update(c['id'] for c in doc['components'] if c.get('kind') == 'application')
    while True:
        expanded = reached | {v for u, v in edges if u in reached}
        if expanded == reached:
            break
        reached = expanded
    expected = Counter(c['name'] for c in doc['components'] if c['id'] not in reached)
    # Issues expose names, not IDs. Preserve multiplicity for multiple versions.
    reported = Counter(i['name'] for i in coverage['issues'] if i['code'] == 'unreachable_graph'
                       and not (coverage['manager'] == 'bun' and i['name'] == 'workspace dependencies'))
    return reported != expected


def minimum_witnesses(seeds):
    """Minimum set cover of detected seed IDs only, bounded by the small operator list."""
    masks = defaultdict(int)
    for bit, seed in enumerate(seeds):
        for cid in seed['killed_by'] + seed['diagnostic_mismatches'] + seed['inventory_mismatches']:
            masks[cid] |= 1 << bit
    # Keep the shortest, then lexicographically first, witness for every
    # attainable union of detections after processing each prefix of case IDs.
    best = {0: ()}
    for cid, mask in sorted(masks.items()):
        for seen, previous in list(best.items()):
            target = seen | mask
            candidate = previous + (cid,)
            if target not in best or (len(candidate), candidate) < (len(best[target]), best[target]):
                best[target] = candidate
    full = 0
    for mask in masks.values():
        full |= mask
    return list(best[full])


def source_fault_evidence(path, cases, catalog_sha256, corpus_commit=corpus.CORPUS_COMMIT):
    if path is None:
        return {'state': 'not_run', 'faults': []}
    data = corpus.read_json(path/'results.json')
    corpus.need(data.get('state') == 'completed' and data.get('corpus_commit') == corpus_commit,
                'source fault run is incomplete or uses another corpus')
    corpus.need(data.get('catalog_sha256') == catalog_sha256, 'source fault catalog mismatch')
    if 'consumer_sha256' in data:
        corpus.need(data['consumer_sha256'] == corpus.digest(Path(corpus.__file__)), 'source fault scorer revision differs')
    corpus.need(re.fullmatch('[0-9a-f]{40}', data.get('source_commit', '')), 'invalid source revision')
    corpus.need(len(data['faults']) == len(faults.FAULTS) and
                {f['id'] for f in data['faults']} == set(faults.FAULTS), 'unexpected source seeds')
    baseline = {row['id']: row for row in data['baseline']}
    expected = {cid for cid, c in cases.items() if any(faults.eligible(c, f) for f in faults.FAULTS.values())}
    corpus.need(set(baseline) == expected and all(r['status'] == 'passed' for r in baseline.values()), 'invalid baseline coverage')
    checked, mismatches = defaultdict(set), defaultdict(set)
    inventories = defaultdict(dict)
    for phase, rows in [('baseline', data['baseline']), *[(f['id'], f['cases']) for f in data['faults']]]:
        corpus.need(len(rows) == len({r['id'] for r in rows}), 'duplicate source fault row')
        if phase != 'baseline':
            spec = faults.FAULTS[phase]
            corpus.need({r['id'] for r in rows} == {cid for cid, c in cases.items() if faults.eligible(c, spec)}, 'incomplete source fault scope')
        for row in rows:
            home = path/phase/row['id']
            corpus.need(corpus.digest(home/'ravel.json') == row['stdout_sha256'] and
                        corpus.digest(home/'scan.log') == row['stderr_sha256'], 'source fault output hash mismatch')
            doc = corpus.read_json(home/'ravel.json')
            version = (doc.get('metadata') or {}).get('tool', {}).get('version')
            corpus.need(version == 'effectiveness-'+data['source_commit']+'-'+phase, 'source fault version mismatch')
            pops = corpus.score_document(doc, cases[row['id']], check_purls=True)
            state = 'passed' if all(p['status'] == 'passed' for p in pops) else 'mismatch'
            corpus.need(row['status'] == state and all(p['status'] in {'passed', 'mismatch'} for p in pops), 'source fault score mismatch')
            corpus.need(row['failed_metrics'] == faults.failed_metrics({'populations': pops}), 'source fault metric attribution mismatch')
            differences = inventory_difference(doc, cases[row['id']])
            if differences:
                inventories[phase][row['id']] = differences
            mismatch = orphan_mismatch(doc)
            if mismatch is not None:
                checked[phase].add(row['id'])
                if mismatch:
                    mismatches[phase].add(row['id'])
    corpus.need(not inventories['baseline'], 'inconsistent baseline inventories')
    corpus.need(not mismatches['baseline'], 'inconsistent baseline diagnostics')
    data['diagnostic_baseline'] = sorted(checked['baseline'])
    for fault in data['faults']:
        corpus.need(all(fault[k] == v for k, v in faults.FAULTS[fault['id']].items()), 'source seed definition mismatch')
        original = subprocess.check_output(['git', 'show', data['source_commit']+':'+fault['file']],
                                           cwd=Path(__file__).resolve().parents[1], text=True, timeout=30)
        changed = faults.apply_fault(original, fault)
        corpus.need(hashlib.sha256(original.encode()).hexdigest() == fault['source_before_sha256'] and
                    hashlib.sha256(changed.encode()).hexdigest() == fault['source_after_sha256'], 'source patch hash mismatch')
        corpus.need(set(fault['killed_by']) == {r['id'] for r in fault['cases'] if r['status'] == 'mismatch'}, 'source fault kill set mismatch')
        corpus.need(fault['state'] == ('detected' if fault['killed_by'] else 'survived'), 'source fault state mismatch')
        phase = fault['id']
        corpus.need(checked[phase] == checked['baseline'].intersection(r['id'] for r in fault['cases']),
                    'diagnostic scope changed')
        fault['inventory_mismatches'] = sorted(inventories[phase])
        fault['inventory_differences'] = inventories[phase]
        fault['diagnostic_checks'] = len(checked[phase])
        fault['diagnostic_mismatches'] = sorted(mismatches[phase])
    return data


def mutation_summary(source):
    seeds = source['faults']
    detections = {f['id']: [channel for channel, key in (
        ('population', 'killed_by'), ('diagnostic', 'diagnostic_mismatches'),
        ('inventory', 'inventory_mismatches')) if f[key]] for f in seeds}
    detected_ids = {name for name, channels in detections.items() if channels}
    missing = sorted(REQUIRED_DETECTIONS - detected_ids) if source['state'] == 'completed' else []
    fields = ('id', 'mode', 'state', 'killed_by', 'diagnostic_checks', 'diagnostic_mismatches',
              'inventory_mismatches', 'inventory_differences')
    return {'state': source['state'], 'source_commit': source.get('source_commit'),
            'runner_sha256': source.get('runner_sha256'),
            'baseline_cases': len(source.get('baseline', [])), 'operators': len(seeds), 'mode_families': len({f['mode'] for f in seeds}),
            'detected': sum(bool(f['killed_by']) for f in seeds),
            'coordinate_only_detected': sum(any(metric.startswith('coordinate_') for row in f['cases']
                for _, metric in row['failed_metrics']) for f in seeds),
            'diagnostic_baseline': source.get('diagnostic_baseline', []),
            'with_diagnostics': sum(bool(f['killed_by'] or f['diagnostic_mismatches']) for f in seeds),
            'combined_detected': len(detected_ids),
            'missing_required_detections': missing,
            'minimum_combined_witnesses': minimum_witnesses(seeds),
            'faults': [{**{k: f[k] for k in fields}, 'detected_by': detections[f['id']],
                        'tested_cases': len(f['cases'])} for f in seeds]}


def mutation_exit_code(summary):
    if summary['state'] == 'not_run':
        return 0  # comparison-only request
    if summary['state'] != 'completed':
        return 2
    return int(bool(summary['missing_required_detections']))


def package_comparison_cases(all_cases):
    cases = {}
    excluded = Counter()
    for case in all_cases:
        descriptor = case['descriptor']
        if descriptor['category'] == 'observed-image':
            excluded['observed_image'] += 1
        elif case['expected']['populations']:
            cases[descriptor['id']] = case
        else:
            excluded['runtime_only'] += 1
    return cases, excluded


def evaluate(root, reader, fault_path=None, corpus_commit=corpus.CORPUS_COMMIT):
    cases, excluded = package_comparison_cases(corpus.load_corpus(root))
    result = reader.json('results.json')
    metadata = result['metadata']
    corpus.need(re.fullmatch('[0-9a-f]{40}', metadata.get('ravel_commit', '')), 'invalid measured source revision')
    corpus.need(metadata['corpus_commit'] == corpus_commit and
                metadata['catalog_sha256'] == corpus.digest(root/'catalog.json'), 'corpus pin mismatch')
    rows = result['cases']
    corpus.need(len(rows) == len(cases) and {r['id'] for r in rows} == set(cases), 'analysis requires the complete authored suite')
    by_id = {r['id']: r for r in rows}
    rows = [by_id[cid] for cid in cases]
    for field, filename in [('adapter_sha256', 'compare_benchmark.py'), ('origin_adapter_sha256', 'benchmark_origins.py'),
                            ('corpus_consumer_sha256', 'benchmark_corpus.py')]:
        corpus.need(metadata[field] == corpus.digest(Path(__file__).with_name(filename)), 'adapter revision differs from measured results')
    for tool, reference in [('syft', comparison.SYFT_IMAGE), ('trivy', comparison.TRIVY_IMAGE)]:
        corpus.need(metadata['tools'][tool]['reference'] == reference, 'producer reference changed')
    source = source_fault_evidence(fault_path, cases, metadata['catalog_sha256'], corpus_commit)
    model_rows, pair_universe = interaction_rows(root, cases)
    coverage, costs, summaries = {}, {}, []
    signatures, expectations, identical_inputs = defaultdict(list), defaultdict(list), defaultdict(list)
    stats = {'format': defaultdict(lambda: defaultdict(Counter)), 'ecosystem': defaultdict(lambda: defaultdict(Counter)),
             'metric': defaultdict(lambda: defaultdict(Counter))}
    scope = {dimension: defaultdict(lambda: defaultdict(Counter)) for dimension in ('format', 'ecosystem')}
    for row in rows:
        cid = row['id']; case = cases[cid]
        corpus.need(row['state'] == 'completed' and row['descriptor_sha256'] == case['descriptor_sha256'], 'incomplete or changed case')
        stratum = format_stratum(case)
        vectors = []
        for tool in TOOLS:
            measured = row['tools'][tool]
            corpus.need(measured['execution_state'] == 'completed' and measured['scan']['exit'] == 0, 'uncompleted scan')
            duration = measured['scan']['seconds']
            corpus.need(type(duration) in {int, float} and math.isfinite(duration) and duration >= 0, 'invalid scan duration')
            argv = measured['scan']['argv']
            corpus.need('--read-only' in argv and metadata['tools'][tool]['image_id'] in argv, 'unverified execution image')
            for flag, value in [('--memory', '1g'), ('--memory-swap', '1g'), ('--network', 'none'), ('--cpus', '2')]:
                corpus.need(flag in argv and argv[argv.index(flag)+1] == value, 'inconsistent scanner resources')
            for field, suffix in [('stdout_sha256', '.json'), ('stderr_sha256', '.log')]:
                corpus.need(hashlib.sha256(reader.bytes(cid+'/'+tool+suffix)).hexdigest() == measured['scan'][field], 'raw scan hash mismatch')
            doc = reader.json(cid+'/'+tool+'.json')
            coordinates, populations = comparison.adapt_output(tool, doc, case)
            coordinates, populations = json.loads(canonical([coordinates, populations]))
            corpus.need(all(coordinates[k] == measured['coordinates'][k] for k in FIELDS), 'coordinate replay differs')
            corpus.need(len(populations) == len(measured['populations']), 'population count differs')
            for p, recorded in zip(populations, measured['populations']):
                corpus.need(p['id'] == recorded['id'] and all(p.get(k) == recorded.get(k) for k in ['relations', 'origins']), 'metric replay differs')
                scope_result = p['coordinates']
                corpus.need(scope_result['out_of_scope'] == recorded['coordinates']['out_of_scope']
                            and scope_result['unclassified'] == recorded['coordinates']['unclassified'],
                            'scope replay differs')
                for dimension, label in [('format', stratum), ('ecosystem', p['ecosystem'])]:
                    counts = scope[dimension][label][tool]
                    for field in ('out_of_scope', 'unclassified'):
                        counts[field] += len(scope_result[field])
                observations = [('coordinates', scope_result['coordinate_state'])]
                observations += [(m, v['state']) for key in ['relations', 'origins'] for m, v in p.get(key, {}).items()]
                for metric, state in observations:
                    stats['format'][stratum][tool+'/'+metric][state] += 1
                    stats['ecosystem'][p['ecosystem']][tool+'/'+metric][state] += 1
                    stats['metric'][metric][tool][state] += 1
            if tool == 'ravel':
                version = (doc.get('metadata') or {}).get('tool', {}).get('version', '')
                corpus.need(metadata['ravel_commit'] in version, 'measured Ravel version mismatch')
                corpus.need(all(p['status'] == 'passed' for p in corpus.score_document(doc, case)), 'native baseline not fully passing')
            vectors.append([tool, outcome(populations)])
        signature = fingerprint(vectors)
        tokens = feature_tokens(case) | {('observed-outcome', stratum, signature)}
        if cid in model_rows:
            tokens.update(model_rows[cid]['tokens'])
        for fault in source['faults']:
            if cid in fault['killed_by']:
                tokens.add(('source-fault', fault['id']))
            if cid in fault['inventory_mismatches']:
                tokens.add(('inventory-fault', fault['id']))
            if cid in fault['diagnostic_mismatches']:
                tokens.add(('diagnostic-fault', fault['id']))
        coverage[cid] = tokens
        costs[cid] = sum(row['tools'][t]['scan']['seconds'] for t in TOOLS)
        signatures[signature].append(cid)
        expectations[case['descriptor']['expectations']['sha256']].append(cid)
        identical_inputs[fingerprint(sorted((r['path'], r['sha256']) for r in case['descriptor']['target']['files']))].append(cid)
        summaries.append({'id': cid, 'stratum': stratum, 'model': model_rows.get(cid, {}).get('model'),
                          'observed_signature': signature, 'historical_scan_seconds': costs[cid]})
    mandatory = set(cases)-set(model_rows)  # Keep all hand-authored exceptions lacking a bounded model.
    selected, required = greedy_subset(coverage, mandatory, costs)
    selected_pairs = {t for cid in selected for t in coverage[cid] if t[0] == 'pair'}
    corpus.need(selected_pairs == pair_universe, 'lost pairwise coverage')
    model_retention = {}
    for model in sorted({r['model'] for r in model_rows.values()}):
        complete = [r['values'] for r in model_rows.values() if r['model'] == model]
        retained = [r['values'] for cid, r in model_rows.items() if r['model'] == model and cid in selected]
        strengths = {}
        for strength in range(2, len(complete[0])+1):
            def tuples(rows):
                return {(axes, tuple(row[k] for k in axes)) for row in rows
                        for axes in itertools.combinations(complete[0], strength)}
            strengths[str(strength)] = {'covered': len(tuples(retained)), 'full': len(tuples(complete))}
        model_retention[model] = {'cases': len(retained), 'full_cases': len(complete), 'strengths': strengths}
    curves = []
    seen = set()
    for i, row in enumerate(summaries, 1):
        seen.update(coverage[row['id']])
        curves.append({'cases': i, 'observed_outcomes': sum(t[0] == 'observed-outcome' for t in seen),
                       'source_seeds_detected': len({t[1] for t in seen if t[0] in
                           {'source-fault', 'inventory-fault', 'diagnostic-fault'}}),
                       'factor_pairs': sum(t[0] == 'pair' for t in seen)})
    macro = {}
    macro['population_weighted'] = {t: stats['metric']['coordinates'][t]['exact']/sum(stats['metric']['coordinates'][t].values()) for t in TOOLS}
    for dimension in ['format', 'ecosystem']:
        macro[dimension] = {}
        for tool in TOOLS:
            buckets = [metrics[tool+'/coordinates'] for metrics in stats[dimension].values()]
            macro[dimension][tool] = sum(c['exact']/sum(c.values()) for c in buckets)/len(buckets)
    return {'schema_version': 1, 'corpus_commit': corpus_commit, 'comparison_metadata': metadata,
            'catalog_sha256': metadata['catalog_sha256'], 'interaction_models_sha256': corpus.digest(root/'interaction-models.json'),
            'authored_cases': len(cases), 'observed_images_excluded': excluded['observed_image'],
            'runtime_only_cases_excluded': excluded['runtime_only'], 'case_summaries': summaries,
            'stratified': stats, 'scope_records_by_population': scope, 'coordinate_macro_by_population': macro,
            'symptom_groups': [v for v in signatures.values()],
            'identical_expected_files': [v for v in expectations.values() if len(v) > 1],
            'identical_input_files': [v for v in identical_inputs.values() if len(v) > 1],
            'source_mutation': mutation_summary(source),
            'fast_subset_proposal': {'case_ids': sorted(selected), 'mandatory_unmodelled_cases': sorted(mandatory),
                'constraints': len(required), 'factor_pairs_preserved': len(pair_universe),
                'model_retention': model_retention,
                'historical_scan_seconds': sum(costs[c] for c in selected),
                'full_historical_scan_seconds': sum(costs.values()),
                'selection': 'greedy gain, historical scan-time tie break, reverse-delete; not optimal'},
            'catalog_order_gain_curve': curves,
            'limits': ['Observed outcome patterns do not count independent defects or causes.',
                       'The experiment covers selected source mutation seeds. It does not measure an analyzer-wide mutation score.',
                       'The subset meets the selection criteria but does not retain every factor combination.',
                       'The subset was selected after observing results from pinned tool versions and may overfit. The full-suite gate remains in use.',
                       'Historical scan times exclude setup and report generation.',
                       'These results do not support statistical generalizations to unseen projects or future defects.']}


def mutation_report(mutation):
    if mutation['state'] != 'completed':
        return []
    lines = ['<details>', '<summary>Injected faults and misses in the shared benchmark</summary>', '',
             'Each check reports the number of inputs with mismatches out of the number checked. '
             'One mismatch is enough to detect an injected fault. '
             f"Diagnostic checks cover {len(mutation['diagnostic_baseline'])} npm and Bun inputs.", '',
             '| Injected fault | Population mismatches | Whole-input mismatches | Diagnostic mismatches | Result |',
             '| --- | ---: | ---: | ---: | --- |']
    for fault in mutation['faults']:
        checks = fault['diagnostic_checks']
        ratio = f"{len(fault['diagnostic_mismatches'])} / {checks}" if checks else 'Not checked'
        signals = [label for key, label in [('killed_by', 'population checks'), ('inventory_mismatches', 'whole-input checks'),
                                             ('diagnostic_mismatches', 'diagnostics')] if fault[key]]
        verdict = 'Detected by '+', '.join(signals) if signals else '**Missed**'
        label = report.EDIT_LABELS.get(fault['id'], fault['id'])
        lines.append(f"| {label} | {len(fault['killed_by'])} / {fault['tested_cases']} | "
                     f"{len(fault['inventory_mismatches'])} / {fault['tested_cases']} | {ratio} | {verdict} |")
    witnesses = mutation['minimum_combined_witnesses']
    lines += ['', f"The following {len(witnesses)} inputs are the smallest set that reproduces all detections in this run. "
              "The selection does not account for detection of other defects.",
              '', *['- '+cid for cid in witnesses]]
    return lines + ['', '</details>']


def write_report(path, result):
    subset = result['fast_subset_proposal']; mutation = result['source_mutation']
    lines = [*report.mutation_overview(mutation, result.get('generated_graphs')), *mutation_report(mutation), '',
             '## Tool comparison and benchmark effectiveness', '',
             f"The package comparison covers {result['authored_cases']} authored fixtures. "
             f"It excludes {result['observed_images_excluded']} real images and "
             f"{result['runtime_only_cases_excluded']} authored fixtures that test only runtime declarations.", '',
             f"- Distinct outcome patterns from the pinned tool versions: {len(result['symptom_groups'])}. This is not a defect count.",
             f"- Groups with identical expectation files: {len(result['identical_expected_files'])}. Different inputs can still test distinct behavior.",
             f"- Groups with identical input file sets: {len(result['identical_input_files'])}.",
             *([f"- Faults detected by per-population name/version checks alone: {mutation['coordinate_only_detected']}."]
               if mutation['state'] == 'completed' else []), '',
             '| How exact coordinate match rates are averaged | Ravel | Syft | Trivy |', '| --- | ---: | ---: | ---: |']
    rates = result['coordinate_macro_by_population']['population_weighted']
    lines.append('| Equal weight per population | '+' | '.join(f'{rates[t]:.1%}' for t in TOOLS)+' |')
    for dimension, title in [('format', 'Equal weight per input format'), ('ecosystem', 'Equal weight per ecosystem')]:
        rates = result['coordinate_macro_by_population'][dimension]
        lines.append('| '+title+' | '+' | '.join(f'{rates[t]:.1%}' for t in TOOLS)+' |')
    lines += ['', 'An exact match requires the same package names and versions as the expected inventory. '
              'Unclassified cases are included in the denominator.',
              'Unsupported origin checks are recorded separately from mismatches. The JSON retains counts by status for every metric.', '',
              '## Proposed fast subset', '',
              f"Selected {len(subset['case_ids'])}/{result['authored_cases']} cases, including all "
              f"{len(subset['mandatory_unmodelled_cases'])} cases outside the factor models.",
              f"Retains {subset['factor_pairs_preserved']} factor pairs, metrics and positive/negative assertions, "
              "observed difference patterns by format, and detected source mutation seeds.",
              f"Historical scan times total {subset['historical_scan_seconds']:.1f} s for the subset and "
              f"{subset['full_historical_scan_seconds']:.1f} s for the full suite. The subset was not timed in a fresh run.",
              'This selection does not establish equivalent coverage of all factor combinations or unseen defects. '
              'The full-suite gate remains in use.', '',
              '| Factor model | Selected / Total | 2-way | 3-way |', '| --- | ---: | ---: | ---: |']
    for model, values in subset['model_retention'].items():
        strengths = values['strengths']
        third = strengths.get('3')
        lines.append(f"| {model} | {values['cases']}/{values['full_cases']} | "
                     f"{strengths['2']['covered']}/{strengths['2']['full']} | "
                     +(f"{third['covered']}/{third['full']}" if third else 'N/A')+' |')
    lines += ['',
              '## Coverage by catalog prefix (retrospective, pinned tool versions)', '',
              '| First N cases | Observed patterns by format | Detected faults | Factor pairs |', '| ---: | ---: | ---: | ---: |']
    for point in result['catalog_order_gain_curve']:
        if point['cases'] % 100 == 0 or point['cases'] == result['authored_cases']:
            count = point['source_seeds_detected'] if mutation['state'] == 'completed' else 'Not tested'
            lines.append(f"| {point['cases']} | {point['observed_outcomes']} | {count} | {point['factor_pairs']} |")
    lines += ['', 'Counts are cumulative as cases are added in catalog order, using the same tool versions.']
    lines += ['', '`results.json` contains counts by format, ecosystem, and metric, along with the selected cases, '
              'potential duplicates, and the coverage curve.', '', '## Limitations', '']
    lines += ['- '+limit for limit in result['limits']]
    path.write_text('\n'.join(lines)+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path, required=True)
    parser.add_argument('--corpus-commit', default=corpus.CORPUS_COMMIT)
    parser.add_argument('--comparison', type=Path, help='comparison directory or artifact ZIP')
    parser.add_argument('--source-faults', type=Path)
    parser.add_argument('--graph-results', type=Path, help='Completed expanded graph and edit measurements')
    parser.add_argument('--artifact-metadata', type=Path, help='trusted GitHub artifact API metadata for the ZIP')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.graph_results and not args.source_faults:
        parser.error('--graph-results requires --source-faults')
    graphs = report.load_graphs(args.graph_results, expanded=True) if args.graph_results else None
    if not args.comparison and (not args.source_faults or args.artifact_metadata):
        parser.error('without --comparison, provide --source-faults and omit --artifact-metadata')
    benchmark_revision.verify_checkout(args.corpus, args.corpus_commit)
    corpus.need(not args.output.resolve().is_relative_to(args.corpus.resolve()), 'output inside corpus')
    args.output.mkdir(parents=True, exist_ok=False)
    if not args.comparison:
        cases, _ = package_comparison_cases(corpus.load_corpus(args.corpus.resolve()))
        digest = corpus.digest(args.corpus/'catalog.json')
        summary = mutation_summary(source_fault_evidence(args.source_faults, cases, digest, args.corpus_commit))
        corpus.dump(args.output/'results.json', {'schema_version': 1, 'corpus_commit': args.corpus_commit,
            'catalog_sha256': digest, 'analyzer_sha256': corpus.digest(Path(__file__)), 'source_mutation': summary,
            'generated_graphs': graphs})
        lines = [*report.mutation_overview(summary, graphs), *mutation_report(summary)]
        (args.output/'report-ja.md').write_text('\n'.join(lines)+'\n')
        return mutation_exit_code(summary)
    reader = Results(args.comparison)
    try:
        result = evaluate(args.corpus.resolve(), reader, args.source_faults, args.corpus_commit)
        result['generated_graphs'] = graphs
        if args.artifact_metadata:
            artifact = corpus.read_json(args.artifact_metadata)
            corpus.need(args.comparison.is_file() and artifact['digest'] == 'sha256:'+corpus.digest(args.comparison), 'artifact digest mismatch')
            corpus.need(artifact['workflow_run']['head_sha'] == result['comparison_metadata']['ravel_commit'], 'artifact source mismatch')
            result['artifact_metadata'] = artifact
        result['analyzer_sha256'] = corpus.digest(Path(__file__))
        result['fault_definition_validator_sha256'] = corpus.digest(Path(faults.__file__))
        corpus.dump(args.output/'results.json', result)
        write_report(args.output/'report-ja.md', result)
    finally:
        reader.close()
    return mutation_exit_code(result['source_mutation'])


if __name__ == '__main__':
    raise SystemExit(main())
