import os
import subprocess
import unittest
from unittest.mock import call, mock_open, patch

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

    def poll(self, responses, times):
        self.summary = mock_open()
        with patch.dict(os.environ, GITHUB_SHA=self.sha, GITHUB_STEP_SUMMARY='summary'), \
                patch.object(release_ci, 'api', side_effect=responses), \
                patch.object(release_ci.time, 'monotonic', side_effect=times), \
                patch.object(release_ci.time, 'sleep') as self.sleep, \
                patch('builtins.open', self.summary):
            release_ci.main()

    def test_poll_waits_for_success_and_recovers_from_transport_errors(self):
        pending = dict(self.run, status='in_progress', conclusion=None)
        self.poll([subprocess.TimeoutExpired('gh', 30),
                   subprocess.CalledProcessError(1, 'gh'),
                   dict(total_count=1, workflow_runs=[pending]),
                   dict(total_count=1, workflow_runs=[self.run]), dict(jobs=[self.job])],
                  [0, 0, 30, 45, 45, 60, 60, 75])
        self.assertEqual(self.sleep.call_args_list, [call(15)] * 3)
        self.summary.assert_called_once_with('summary', 'a')
        self.assertIn(self.sha, self.summary().write.call_args_list[0].args[0])

    def test_poll_deadline_does_not_accept_or_wait_for_another_attempt(self):
        pending = dict(self.run, status='queued', conclusion=None)
        with self.assertRaises(TimeoutError):
            self.poll([dict(total_count=1, workflow_runs=[pending])], [10, 605, 605, 610])
        self.sleep.assert_called_once_with(5)
        self.summary.assert_not_called()

    def test_poll_fails_closed(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.poll([subprocess.CalledProcessError(1, 'gh')] * 3, [0] * 6)
        self.assertEqual(self.sleep.call_count, 2)
        self.summary.assert_not_called()
        with self.assertRaises(ValueError):
            self.poll([dict(total_count=1, workflow_runs=[dict(self.run, conclusion='failure')])], [0, 0])
        self.sleep.assert_not_called()
        self.summary.assert_not_called()
