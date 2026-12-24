import unittest
from unittest.mock import patch

import release_ci


class ReleaseCITests(unittest.TestCase):
    def setUp(self):
        self.sha = 'a'*40
        self.run = dict(id=42, run_attempt=2, html_url='ci-url', head_sha=self.sha,
                        head_branch='main', event='push', path='.github/workflows/ci.yml',
                        status='completed', conclusion='success')
        self.job = dict(name='test', head_sha=self.sha, conclusion='success')

    def check(self, runs, jobs=None):
        with patch.object(release_ci, 'api', side_effect=[
            {'total_count': len(runs), 'workflow_runs': runs},
            {'jobs': jobs if jobs is not None else [self.job]},
        ]) as api:
            result = release_ci.check_ci(self.sha)
            if result:
                api.assert_called_with('runs/42/attempts/2/jobs')
            return result

    def test_exact_run_and_attempt(self):
        self.assertEqual(self.check([self.run]), 'ci-url')
        self.assertIsNone(self.check([dict(self.run, status='in_progress', conclusion=None)]))

    def test_wrong_or_incomplete_run(self):
        for runs in ([], [self.run, self.run]):
            with self.assertRaises(ValueError):
                self.check(runs)
        for change in (dict(head_sha='b'*40), dict(event='pull_request'), dict(event='workflow_dispatch'),
                       dict(head_branch='other'), dict(path='different.yml'), dict(conclusion='cancelled'),
                       dict(conclusion='failure'), dict(conclusion='skipped')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check([dict(self.run, **change)])

    def test_job_must_have_run(self):
        for jobs in ([], [self.job, self.job], [dict(self.job, name='other')],
                     [dict(self.job, conclusion='skipped')], [dict(self.job, head_sha='b'*40)]):
            with self.subTest(jobs=jobs), self.assertRaises(ValueError):
                self.check([self.run], jobs)
