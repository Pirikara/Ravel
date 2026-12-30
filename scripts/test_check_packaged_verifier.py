"""Controls for the same archive checks used by CI and release packaging."""
from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import subprocess
import threading
import unittest
from unittest.mock import patch

import check_packaged_verifier as checks


class PackagedVerifierTests(unittest.TestCase):
    def test_all_suites_use_unpacked_tools_and_forward_inventory_options_only(self):
        commands = []
        tools = Path('/unpacked/dpkg-verifier')

        def capture(cmd, **kwargs):
            commands.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, cmd[2] + '\n', '')

        out = io.StringIO()
        with patch.object(subprocess, 'run', side_effect=capture), redirect_stdout(out), redirect_stderr(io.StringIO()):
            checks.check_package('cli', tools, ['--mutations'], 3)
        expected = ['verification/' + name for name in checks.SUITES]
        self.assertEqual(out.getvalue().splitlines(), expected)
        self.assertCountEqual([cmd[2] for cmd in commands], expected)
        for cmd in commands:
            suite = cmd[2]
            tool = 'dpkg-reader' if suite == 'verification/lean/test_native.py' else 'ravel-verify'
            self.assertEqual(cmd[3:5], ['cli', tools / tool])
            self.assertEqual(cmd[5:], ['--mutations'] if suite == 'verification/npm/test_inventory.py' else [])

    def test_failed_worker_rejects_archive_and_preserves_other_diagnostics(self):
        # Synchronize both workers so a serial implementation cannot pass.
        ready = threading.Barrier(2, timeout=5)

        def fake(cmd, **kwargs):
            ready.wait()
            failed = cmd[2].endswith('first.py')
            return subprocess.CompletedProcess(cmd, 1 if failed else 0, cmd[2] + '\n', 'failed\n' if failed else '')

        out, err = io.StringIO(), io.StringIO()
        with patch.object(checks, 'SUITES', ('first.py', 'second.py')), patch.object(subprocess, 'run', side_effect=fake):
            with redirect_stdout(out), redirect_stderr(err), self.assertRaisesRegex(SystemExit, 'first.py'):
                checks.check_package('cli', Path('/unpacked'), [], 2)
        self.assertIn('failed', err.getvalue())
        self.assertEqual(out.getvalue().splitlines(), ['verification/first.py', 'verification/second.py'])
