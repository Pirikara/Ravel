import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from release_archives import assemble


class ReleaseArchiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.inputs = self.root / "archives"
        self.output = self.root / "dist"
        self.tag = "v1.2.3-beta.1"
        self.names = [
            "linux_amd64.tar.gz", "linux_arm64.tar.gz", "darwin_amd64.tar.gz",
            "darwin_arm64.tar.gz", "windows_amd64.zip",
        ]
        self.entries = []
        for suffix in reversed(self.names):
            target = suffix.split(".")[0]
            folder = self.inputs / f"archive-{target}"
            folder.mkdir(parents=True)
            name = f"ravel_{self.tag}_{suffix}"
            data = name.encode()
            (folder / name).write_bytes(data)
            entry = f"{hashlib.sha256(data).hexdigest()}  {name}\n"
            self.entries.insert(0, entry)
            (folder / "SHA256SUMS").write_text(entry)

    def test_assemble_in_release_order(self):
        assemble(self.tag, self.inputs, self.output)
        self.assertEqual((self.output / "SHA256SUMS").read_text(), "".join(self.entries))
        self.assertEqual(len(list(self.output.iterdir())), 6)
        for suffix in self.names:
            name = f"ravel_{self.tag}_{suffix}"
            self.assertEqual((self.output / name).read_bytes(), name.encode())

    def assert_rejected(self):
        with self.assertRaises(ValueError):
            assemble(self.tag, self.inputs, self.output)
        self.assertFalse(self.output.exists())

    def test_missing_target(self):
        (self.inputs / "archive-linux_arm64").rename(self.root / "missing")
        self.assert_rejected()

    def test_wrong_target(self):
        folder = self.inputs / "archive-darwin_amd64"
        item = next(folder.glob("*.tar.gz"))
        item.rename(folder / f"ravel_{self.tag}_linux_amd64.tar.gz")
        self.assert_rejected()

    def test_extra_file(self):
        (self.inputs / "archive-linux_arm64" / "extra").touch()
        self.assert_rejected()

    def test_bad_archive(self):
        next(self.inputs.glob("*/*.zip")).write_bytes(b"corrupt")
        self.assert_rejected()

    def test_duplicate_checksum(self):
        (self.inputs / "archive-linux_amd64" / "SHA256SUMS").write_text(self.entries[0] * 2)
        self.assert_rejected()

    def test_unknown_build_target(self):
        script = Path(__file__).with_name("build-release.sh")
        result = subprocess.run(["bash", script, self.tag, "--check", "linux_unknown"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unsupported release target", result.stderr)
