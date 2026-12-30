"""Resolve benchmark data revisions to immutable commits."""
from pathlib import Path
import re
import subprocess

import benchmark_corpus as corpus


REPOSITORY = 'https://github.com/Pirikara/sbom-benchmark.git'
MAIN = 'refs/heads/main'


def checked_commit(value):
    corpus.need(isinstance(value, str) and re.fullmatch('[0-9a-f]{40}', value),
                'expected a full corpus commit SHA')
    return value


def resolve(revision):
    if revision == 'pinned':
        return checked_commit(corpus.CORPUS_COMMIT)
    if revision == 'latest':
        output = subprocess.check_output(
            ['git', 'ls-remote', '--exit-code', REPOSITORY, MAIN], text=True, timeout=30)
        ref = re.fullmatch(r'([0-9a-f]{40})\trefs/heads/main\n?', output)
        corpus.need(ref is not None, 'could not resolve benchmark corpus main')
        return ref.group(1)
    return checked_commit(revision)


def verify_checkout(path: Path, expected: str):
    checked_commit(expected)
    command = ['git', '-C', str(path)]
    actual = subprocess.check_output(command + ['rev-parse', 'HEAD'], text=True, timeout=30).strip()
    corpus.need(actual == expected, 'wrong corpus checkout revision')
    clean = subprocess.run(command + ['diff', '--quiet', 'HEAD', '--'], timeout=30)
    corpus.need(clean.returncode == 0, 'modified corpus checkout')
