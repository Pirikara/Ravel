"""Check immutable resolution for workflow defaults and explicit replays."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import benchmark_corpus as corpus
import benchmark_revision as revision


class BenchmarkRevisionTests(unittest.TestCase):
    def test_pinned_and_explicit_replay_do_not_query_upstream(self):
        with patch.object(revision.subprocess, 'check_output') as git:
            self.assertEqual(revision.resolve('pinned'), corpus.CORPUS_COMMIT)
            self.assertEqual(revision.resolve('a'*40), 'a'*40)
            git.assert_not_called()

    def test_latest_resolves_only_main_to_a_commit(self):
        with patch.object(revision.subprocess, 'check_output', return_value='b'*40+'\trefs/heads/main\n') as git:
            self.assertEqual(revision.resolve('latest'), 'b'*40)
            git.assert_called_once_with(
                ['git', 'ls-remote', '--exit-code', revision.REPOSITORY, 'refs/heads/main'], text=True, timeout=30)

    def test_latest_rejects_missing_wrong_or_ambiguous_ref(self):
        main = 'a'*40+'\trefs/heads/main\n'
        for output in ('', 'a'*40+'\trefs/heads/other\n', main+main):
            with self.subTest(output=output), patch.object(revision.subprocess, 'check_output', return_value=output):
                with self.assertRaisesRegex(corpus.CorpusError, 'could not resolve'):
                    revision.resolve('latest')

    def test_rejects_arbitrary_revisions(self):
        for value in ('main', 'v1', 'a'*39, 'a'*40+'\n', None):
            with self.subTest(value=value), self.assertRaisesRegex(corpus.CorpusError, 'full corpus commit SHA'):
                revision.resolve(value)

    def test_checkout_must_match_requested_revision_and_be_clean(self):
        root = Path('data')
        commit = 'a'*40
        with patch.object(revision.subprocess, 'check_output', return_value=commit+'\n'), \
             patch.object(revision.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as git:
            revision.verify_checkout(root, commit)
            git.assert_called_once_with(['git', '-C', 'data', 'diff', '--quiet', 'HEAD', '--'], timeout=30)
            with self.assertRaisesRegex(corpus.CorpusError, 'wrong corpus checkout revision'):
                revision.verify_checkout(root, 'b'*40)
            git.return_value = subprocess.CompletedProcess([], 1)
            with self.assertRaisesRegex(corpus.CorpusError, 'modified corpus checkout'):
                revision.verify_checkout(root, commit)
