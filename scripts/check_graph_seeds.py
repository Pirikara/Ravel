#!/usr/bin/env python3
"""Check the generated graphs against isolated collector edits, without Docker."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from benchmark_faults import apply_fault, graph_faults


def run():
    root = Path(__file__).resolve().parents[1]
    # Go resolves overlay keys relative to PWD, including its spelling on macOS.
    env = dict(os.environ, PWD=str(root), RAVEL_GRAPH_EXHAUSTIVE='0')
    command = ['go', 'test', '-count=1', '-p', '2']
    package = './scripts/graphmodel'
    subprocess.run([*command, package], cwd=root, env=env, check=True, timeout=180)
    with tempfile.TemporaryDirectory(prefix='ravel-graph-') as tmp:
        overlay = Path(tmp)/'overlay.json'
        for name, seed in graph_faults():
            original = root/seed['file']
            replacement = Path(tmp)/original.name
            replacement.write_text(apply_fault(original.read_text(), seed))
            overlay.write_text(json.dumps({'Replace': {str(original): str(replacement)}}))
            manager = original.stem
            test = 'TestDependencyClosure/'+manager
            result = subprocess.run([*command, '-json', '-overlay', str(overlay), '-run',
                                     '^TestDependencyClosure$/^'+manager+'$', package],
                                    cwd=root, env=env, text=True, capture_output=True, timeout=180)
            events = [json.loads(line) for line in result.stdout.splitlines()]
            failed = {e.get('Test') for e in events if e['Action'] == 'fail'}
            reason = 'edges from' if seed['mode'] == 'lost-edges' else 'unreachable packages'
            witnesses = [e['Output'].strip() for e in events if e.get('Test') == test and
                         re.search(r'mask=0x[0-9a-f]+: '+reason, e.get('Output', ''))]
            if result.returncode != 1 or failed != {None, 'TestDependencyClosure', test} or len(witnesses) != 1:
                raise RuntimeError(f'{name}: expected one graph counterexample; got\n{result.stdout}{result.stderr}')
            print(name, witnesses[0], flush=True)


if __name__ == '__main__':
    run()
