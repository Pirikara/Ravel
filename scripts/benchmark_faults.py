#!/usr/bin/env python3
"""Replay bounded source-level regression seeds, never code from corpus inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import uuid

import benchmark_corpus as corpus

# Each seed changes exactly one production expression. Match-count and compile
# failures are invalid experiments, not detected faults.
FAULTS = {
    'uv-script-root-loss': {
        'mode': 'missing-script-requirements', 'input': 'daily.py.lock',
        'file': 'internal/collectors/python/python.go',
        'before': 'deps: lock.Manifest.Requirements',
        'after': 'deps: nil',
    },
    'swift-git-suffix': {
        'mode': 'repository-name-loss', 'input': 'Package.resolved',
        'file': 'internal/collectors/swiftpm/swiftpm.go',
        'before': 'strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")',
        'after': 'strings.Trim(strings.TrimSuffix(u.Path, ".git"), "/")',
    },
    'nuget-unlinked-project': {
        'mode': 'unlinked-child-declarations', 'input': ['packages.lock.json', 'project.assets.json'],
        'file': 'cmd/ravel/all.go',
        'before': 'inputs = nugetRepo.Reconcile(inputs)',
        'after': '// Leave restored project declarations separate.',
    },
    'poetry-ignore-fork-ranges': {
        'mode': 'ambiguous-range-forks', 'input': 'poetry.lock',
        'file': 'internal/collectors/python/poetry.go',
        'before': 'constraint != "" && constraint != "*"',
        'after': 'constraint != "" && constraint != "*" && (len(matches) == 1 || poetryLiteralPin.MatchString(constraint))',
    },
    'poetry-trust-sole-range': {
        'mode': 'incompatible-sole-candidate', 'input': 'poetry.lock',
        'file': 'internal/collectors/python/poetry.go',
        'before': 'constraint != "" && constraint != "*"',
        'after': 'constraint != "" && constraint != "*" && (len(matches) != 1 || poetryLiteralPin.MatchString(constraint))',
    },
    'apk-ignore-fuzzy': {
        'mode': 'lost-fuzzy-edges', 'input': 'installed',
        'file': 'internal/collectors/apk/version.go',
        'before': 'return matchesFuzzy(installed, required)',
        'after': 'return false, false',
    },
    'pnpm-dev-scope': {
        'mode': 'declaration-scope-loss', 'input': 'pnpm-lock.yaml',
        'file': 'internal/collectors/pnpm/pnpm.go',
        'before': '{"devDependencies", importer.DevDependencies, "group=dev"}',
        'after': '{"devDependencies", importer.DevDependencies, ""}',
    },
    'classic-dev-scope': {
        'mode': 'declaration-scope-loss', 'input': 'yarn.lock',
        'file': 'internal/collectors/yarn/classic.go',
        'before': 'condition = "group=dev"', 'after': 'condition = ""',
    },
    'berry-parent-binding': {
        'mode': 'parent-bound-descriptor-loss', 'input': 'yarn.lock',
        'file': 'internal/collectors/yarn/berry.go',
        'before': 'strings.HasPrefix(rangeText, "patch:")',
        'after': 'strings.HasPrefix(rangeText, "ravel-disabled-patch:")',
    },
    'pnpm-record-location': {
        'mode': 'graph-record-metadata-confusion', 'input': 'pnpm-lock.yaml',
        'file': 'internal/collectors/pnpm/pnpm.go',
        'before': 'documentIndex, "snapshots", key, base, pkg, snap)',
        'after': 'documentIndex, "packages", key, base, pkg, snap)',
    },
}


def graph_faults():
    """Control for lost edges separately from incorrect reachability diagnostics."""
    for manager, filename, deps, lost in [
        ('npm', 'package-lock.json', 'addEdges(from, location, kind, pkg.Dependencies)',
         'if location == "" { addEdges(from, location, kind, pkg.Dependencies) }'),
        ('bun', 'bun.lock', 'entry.meta.Dependencies', 'nil'),
    ]:
        for mode, before, after in [
            ('lost-edges', deps, lost),
            ('direct-only', 'queue = append(queue, to)', 'continue'),
            ('silent-orphans', '!reachable[component.ID]', 'false'),
        ]:
            yield manager+'-'+mode, {
                'mode': mode, 'input': filename,
                'file': f'internal/collectors/{manager}/{manager}.go',
                'before': before, 'after': after,
            }


FAULTS.update(graph_faults())


def apply_fault(source, fault):
    corpus.need(source.count(fault['before']) == 1, 'source seed no longer matches exactly once')
    return source.replace(fault['before'], fault['after'], 1)


def eligible(case, fault):
    if case['descriptor']['category'] != 'authored-contract' or not case['expected']['populations']:
        return False
    names = fault['input'] if isinstance(fault['input'], list) else [fault['input']]
    return any(Path(ref['path']).name in names for ref in case['descriptor']['target']['files'])


def failed_metrics(row):
    """Describe failed assertions, not inferred independent root causes."""
    result = []
    for pop in row.get('populations', []):
        if pop['status'] == 'passed':
            continue
        for metric, detail in pop.get('metrics', {}).items():
            if any(detail.get(field) for field in ['missing', 'extra', 'found', 'missing_origins',
                    'extra_origins', 'unlocated_components', 'unclassified_scopes',
                    'unclassified_records', 'unclassified_replacements', 'differences']):
                result.append([pop['id'], metric])
    return result


def checked_row(row, baseline=False):
    corpus.need(row['scan']['exit'] == 0 and row['status'] in {'passed', 'mismatch'},
                'execution/adapter failures are not killed source mutants: '+row['id'])
    if baseline:
        corpus.need(row['status'] == 'passed', 'unmodified baseline fails: '+row['id'])
    return {'id': row['id'], 'status': row['status'], 'seconds': row['scan']['seconds'],
            'failed_metrics': failed_metrics(row),
            'stdout_sha256': row['scan']['stdout_sha256'],
            'stderr_sha256': row['scan']['stderr_sha256']}


def run(args):
    repo = Path(__file__).resolve().parents[1]
    source_sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip()
    corpus.need(subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--', 'cmd', 'internal',
                               'go.mod', 'go.sum'], cwd=repo).returncode == 0, 'modified production source')
    corpus.need(subprocess.check_output(['git', '-C', str(args.corpus), 'rev-parse', 'HEAD'],
                                       text=True).strip() == corpus.CORPUS_COMMIT, 'wrong corpus revision')
    corpus.need(subprocess.run(['git', '-C', str(args.corpus), 'diff', '--quiet', 'HEAD', '--']).returncode == 0,
                'modified corpus checkout')
    cases = corpus.load_corpus(args.corpus)
    cases = [c for c in cases if any(eligible(c, f) for f in FAULTS.values())]
    corpus.need(cases, 'no source-seed inputs')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    corpus.need(not output.is_relative_to(args.corpus.resolve()), 'output inside corpus')
    result = {'schema_version': 1, 'source_commit': source_sha,
              'runner_sha256': corpus.digest(Path(__file__)),
              'consumer_sha256': corpus.digest(Path(corpus.__file__)),
              'corpus_commit': corpus.CORPUS_COMMIT,
              'catalog_sha256': corpus.digest(args.corpus/'catalog.json'),
              'kind': 'bounded source regression seeds', 'baseline': [], 'faults': [],
              'resources': {'cpus': 2, 'memory_swap_bytes': 1024**3, 'network': 'none'},
              'go_version': subprocess.check_output([args.go, 'version'], text=True).strip()}
    images = []
    try:
        with tempfile.TemporaryDirectory(prefix='ravel-source-faults-') as temp:
            temp = Path(temp)
            archive = temp/'source.tar'
            subprocess.run(['git', 'archive', '--format=tar', '--output', str(archive), source_sha],
                           cwd=repo, check=True)
            tree = temp/'source'
            tree.mkdir()
            with tarfile.open(archive) as bundle:
                bundle.extractall(tree, filter='data')
            environment = os.environ.copy()
            environment.update(GOMAXPROCS='2', GOMEMLIMIT='512MiB', CGO_ENABLED='0',
                               GOOS='linux', GOARCH='arm64')
            for name, fault in [('baseline', None), *FAULTS.items()]:
                phase = output/name
                phase.mkdir()
                before = None
                if fault:
                    path = tree/fault['file']
                    before = path.read_text()
                    after = apply_fault(before, fault)
                    path.write_text(after)
                    entry = {'id': name, **fault, 'source_before_sha256': hashlib.sha256(before.encode()).hexdigest(),
                             'source_after_sha256': hashlib.sha256(after.encode()).hexdigest(), 'cases': []}
                    result['faults'].append(entry)
                build = temp/'image'
                build.mkdir(exist_ok=True)
                try:
                    with (phase/'build.log').open('wb') as log:
                        subprocess.run([args.go, 'build', '-p', '2', '-trimpath', '-ldflags',
                            '-X main.version=effectiveness-'+source_sha+'-'+name,
                            '-o', str(build/'ravel'), './cmd/ravel'], cwd=tree, env=environment,
                            stdout=log, stderr=subprocess.STDOUT, timeout=300, check=True)
                    (build/'Dockerfile').write_text('FROM scratch\nCOPY ravel /ravel\nENTRYPOINT ["/ravel"]\n')
                    image = 'ravel-effectiveness:'+uuid.uuid4().hex
                    images.append(image)
                    with (phase/'image-build.log').open('wb') as log:
                        subprocess.run(['docker', 'build', '--network', 'none', '--platform', 'linux/arm64',
                                        '-t', image, str(build)], stdout=log, stderr=subprocess.STDOUT,
                                       timeout=120, check=True)
                    info = json.loads(subprocess.check_output(['docker', 'image', 'inspect', image], text=True))[0]
                    image_id = info['Id']
                    target = entry if fault else result
                    target['image_id'] = image_id
                    for case in cases:
                        if fault and not eligible(case, fault):
                            continue
                        row = corpus.run_case(case, image_id, phase/case['descriptor']['id'],
                                              args.timeout_seconds, 'cached')
                        summary = checked_row(row, baseline=fault is None)
                        (entry['cases'] if fault else result['baseline']).append(summary)
                        corpus.dump(phase/case['descriptor']['id']/'case-results.json', row)
                        print(name, row['id'], row['status'], flush=True)
                    if fault:
                        entry['killed_by'] = [c['id'] for c in entry['cases'] if c['status'] == 'mismatch']
                        entry['state'] = 'detected' if entry['killed_by'] else 'survived'
                    corpus.dump(output/'results.json', result)
                finally:
                    if fault:
                        path.write_text(before)
        result['state'] = 'completed'
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result.update(state='invalid_experiment', error=str(error))
    finally:
        # Remove only tags made by this process. Never prune other Docker state.
        for image in images:
            subprocess.run(['docker', 'image', 'rm', image], capture_output=True, timeout=60)
        corpus.dump(output/'results.json', result)
    return 0 if result.get('state') == 'completed' else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--go', default='go')
    parser.add_argument('--timeout-seconds', type=int, default=60)
    args = parser.parse_args()
    corpus.need(1 <= args.timeout_seconds <= 300, 'invalid scan timeout')
    return run(args)


if __name__ == '__main__':
    raise SystemExit(main())
