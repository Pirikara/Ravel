"""Replay the pinned status files and measure fixed-size inventories on Linux."""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import time

import baseline
import experiment
import graph_check

MANIFEST = Path(__file__).with_name('snapshots.json')
REPEATS = 20
LOADS = [(10528, 900), (20000, 420)]


def snapshots():
    entries = json.loads(MANIFEST.read_bytes(), object_pairs_hook=baseline.unique_object)['snapshots']
    for key in ('id', 'reference', 'statusSha256'):
        baseline.require(len(entries) == len({e[key] for e in entries}) == 10, 'incomplete snapshot set')
    for entry in entries:
        baseline.require(re.fullmatch(r'[a-z0-9][a-z0-9.-]+', entry['id'])
                         and re.fullmatch(r'docker.io/library/(debian|ubuntu)@sha256:[0-9a-f]{64}',
                                          entry['reference'])
                         and entry['platform'] in ('linux/amd64', 'linux/arm64'), 'invalid snapshot source')
    return entries


def fetch(entry, dest):
    # Never start the target image. Only the exact status bytes are used.
    image = entry['reference']
    target = entry['platform']
    subprocess.run(['docker', 'pull', '--platform', target, image], check=True,
                   stdout=subprocess.DEVNULL, timeout=180)
    cid = subprocess.check_output(['docker', 'create', '--platform', target, image],
                                  text=True, timeout=30).strip()
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['docker', 'cp', cid+':/var/lib/dpkg/status', dest], check=True, timeout=60)
    finally:
        subprocess.run(['docker', 'rm', cid], check=True, stdout=subprocess.DEVNULL, timeout=30)


def rss(pid):
    # Linux procfs. Count the verifier launcher together with its Lean child.
    root = Path('/proc')/str(pid)
    try:
        pages = int((root/'statm').read_text().split()[1])
        children = (root/'task'/str(pid)/'children').read_text().split()
    except (FileNotFoundError, ProcessLookupError):
        return 0
    return pages * os.sysconf('SC_PAGE_SIZE') + sum(rss(int(child)) for child in children)


def measure(cmd, cwd):
    start = time.monotonic()
    peak = 0
    with subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.DEVNULL) as proc:
        try:
            while proc.poll() is None:
                peak = max(peak, rss(proc.pid))
                if time.monotonic() - start > 45:
                    raise TimeoutError(cmd[0])
                time.sleep(0.005)
        finally:
            if proc.poll() is None:
                proc.kill()
    baseline.require(proc.returncode == 0 and peak > 0, f'measurement failed for {cmd[0]}')
    return dict(seconds=time.monotonic()-start, rssBytes=peak)


def summary(samples):
    baseline.require(len(samples) == REPEATS, 'incomplete measurements')
    return dict(p95Seconds=sorted(s['seconds'] for s in samples)[math.ceil(.95*REPEATS)-1],
                maxRSSBytes=max(s['rssBytes'] for s in samples), samples=samples)


def load_test(cli, verifier, work, count, width):
    raw = work/'status'
    subject = work/'subject.json'
    report = work/'report.json'
    with raw.open('wb') as stream:
        for i in range(count):
            stream.write(f'Package: pkg{i}\nStatus: install ok installed\nArchitecture: amd64\n'
                         'Version: 2.1-1\nDescription: '.encode()+b'x'*width+b'\n\n')
    sha = baseline.digest(raw.read_bytes())
    scans, checks = [], []
    for _ in range(REPEATS):
        subject.unlink(missing_ok=True)
        report.unlink(missing_ok=True)
        scans.append(measure([cli, 'scan', 'status', '--manager', 'dpkg', '--format',
                              'ravel-json', '--output', subject.name], work))
        checks.append(measure([verifier, '--profile', experiment.PROFILE, '--input', 'status',
                               '--sbom', subject.name, '--report', report.name], work))
        doc = json.loads(report.read_bytes(), object_pairs_hook=baseline.unique_object)
        baseline.require(doc['status'] == 'verified' and doc['counts']['installed'] == count
                         and doc['input']['sha256'] == sha
                         and doc['subject']['sha256'] == baseline.digest(subject.read_bytes()),
                         'incorrect performance control')
    check = summary(checks)
    return dict(rows=count, bytes=raw.stat().st_size, inputSha256=sha, scan=summary(scans),
                verifier=check, withinTarget=check['p95Seconds'] <= 2 and check['maxRSSBytes'] <= 256*2**20)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('verifier', type=Path)
    parser.add_argument('--snapshots', type=Path, required=True)
    parser.add_argument('--fetch', action='store_true', help='Populate a new directory using Docker')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    cli, verifier = args.ravel.resolve(strict=True), args.verifier.resolve(strict=True)
    entries = snapshots()
    if args.fetch:
        args.snapshots.mkdir(parents=True, exist_ok=False)
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  host=platform.platform(), profile=experiment.PROFILE, complete=False, snapshots=[],
                  measurements=[], manifestSha256=baseline.digest(MANIFEST.read_bytes()))
    args.output.write_text(json.dumps(report))
    try:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            source, subject = work/'status', work/'subject.json'
            for entry in entries:
                item = dict(entry, status='inconclusive')
                report['snapshots'].append(item)
                path = args.snapshots/entry['id']/'var/lib/dpkg/status'
                if args.fetch:
                    fetch(entry, path)
                data = path.read_bytes()
                rows = baseline.snapshot_rows(data, entry)
                blob = experiment.scan(cli, source, subject, data)
                baseline.check(blob, source, data, rows)
                result = experiment.command([verifier, '--profile', experiment.PROFILE,
                                             '--input', source, '--sbom', subject], timeout=45)
                doc = experiment.verdict(result, data, blob, {'verified'})
                baseline.require(doc['counts']['installed'] == len(rows), 'incorrect count')
                for field in ('verifierBuild', 'specRevision'):
                    baseline.require(report.setdefault(field, doc[field]) == doc[field], 'changed '+field)
                graph = graph_check.report(verifier, source, subject)
                baseline.require(graph['counts'] == doc['counts']
                                 and graph['verifierBuild'] == doc['verifierBuild']
                                 and graph['subject'] == doc['subject']
                                 and graph['input'] == doc['input'], 'different graph input, counts or build')
                edges = graph['counts']['edges'] - len(rows)
                item.update(status=doc['status'], subjectSha256=doc['subject']['sha256'],
                            graphProfile=graph['profile'], graphRevision=graph['specRevision'],
                            graphStatus=graph['status'], dependencyEdges=edges)
                print(f"- {entry['id']}: {len(rows)} records and {edges} dependency edges matched.", flush=True)
            print(f"\nReal data: {len(entries)}/{len(entries)} snapshots matched, totaling {sum(e['installed'] for e in entries)} records.")
            print(f"Dependency graph (draft): {sum(x['dependencyEdges'] for x in report['snapshots'])} edges matched.")
            print('\nPerformance measurements below cover inventory only.')
            print('\n| Records | Operation | p95 (s) | Maximum observed RSS (MiB) |\n|---:|---|---:|---:|')
            for count, width in LOADS:
                result = load_test(cli, verifier, work, count, width)
                report['measurements'].append(result)
                for key in ('scan', 'verifier'):
                    m = result[key]
                    print(f"|{count}|{key}|{m['p95Seconds']:.3f}|{m['maxRSSBytes']/2**20:.1f}|")
            print(f'\n{REPEATS} runs per measurement. Combined parent and child RSS was sampled about every 5 ms. '
                  'Verifier targets are at most 2 seconds and 256 MiB.')
            for result in report['measurements']:
                if not result['withinTarget']:
                    print(f"::warning::{result['rows']} records exceeded a provisional performance target")
            report['complete'] = True
    finally:
        args.output.write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
