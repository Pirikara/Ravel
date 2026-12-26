"""Checks for the manual acceptance suite, without a daemon or network."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import acceptance as ac


class AcceptanceTest(unittest.TestCase):
    def test_unique_snapshot_sources(self):
        entries = ac.snapshots()
        for key, value in [('id', '../other'), ('statusSha256', entries[1]['statusSha256']),
                           ('reference', 'docker.io/library/debian:latest'), ('platform', 'unknown')]:
            with self.subTest(key=key), patch.object(ac, 'MANIFEST') as manifest:
                manifest.read_bytes.return_value = json.dumps({'snapshots': [
                    dict(entries[0], **{key: value}), *entries[1:]]}).encode()
                with self.assertRaises(ValueError):
                    ac.snapshots()

    def test_failed_copy_removes_stopped_container(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ac.subprocess, 'run') as run, \
                patch.object(ac.subprocess, 'check_output', return_value='example-id'):
            run.side_effect = [None, OSError('copy failed'), None]
            with self.assertRaises(OSError):
                ac.fetch(ac.snapshots()[0], Path(tmp)/'status')
            self.assertEqual(run.call_args.args[0], ['docker', 'rm', 'example-id'])

    def test_summary_preserves_outlier(self):
        samples = [dict(seconds=i, rssBytes=100-i) for i in reversed(range(1, 21))]
        result = ac.summary(samples)
        self.assertEqual(result['p95Seconds'], 19)
        self.assertEqual(result['maxRSSBytes'], 99)
        with self.assertRaises(ValueError):
            ac.summary(samples[:-1])
