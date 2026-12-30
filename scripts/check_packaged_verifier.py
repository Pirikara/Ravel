"""Check the unpacked verifier with independent suites and ordered reports."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
import time


# Start longer suites first. Each suite creates its own temporary inputs
# and reads the same unpacked verifier. Only the inventory suite takes flags.
SUITES = (
    'oci/test_identity.py',
    'npm/test_inventory.py',
    'lean/test_verify.py',
    'git/test_discovery.py',
    'python/test_graph.py',
    'lean/test_native.py',
    'yarn/test_graph.py',
    'npm/test_graph.py',
    'pnpm/test_graph.py',
    'dpkg/graph_check.py',
)


def check_package(cli, unpacked, options, jobs):
    def run(suite):
        tool = 'dpkg-reader' if suite == 'lean/test_native.py' else 'ravel-verify'
        args = options if suite == 'npm/test_inventory.py' else []
        started = time.monotonic()
        result = subprocess.run([sys.executable, '-B', 'verification/' + suite, cli,
                                 unpacked / tool, *args], capture_output=True, text=True)
        return suite, result, time.monotonic() - started

    failed = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for suite, result, elapsed in pool.map(run, SUITES):
            print(f'{suite} ({elapsed:.1f}s, exit {result.returncode})', file=sys.stderr)
            print(result.stderr, end='', file=sys.stderr)
            print(result.stdout, end='', flush=True)
            if result.returncode:
                failed.append(suite)
    if failed:
        raise SystemExit('Failed verifier checks: ' + ', '.join(failed))


if __name__ == '__main__':
    check_package(sys.argv[1], Path(sys.argv[2]), sys.argv[3:],
                  int(os.environ.get('RAVEL_VERIFY_JOBS', '1')))
