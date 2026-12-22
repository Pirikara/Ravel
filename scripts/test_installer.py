"""Exercise the piped installer with real archives and no network."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


SCRIPT = (Path(__file__).resolve().parents[1] / "install.sh").read_bytes()
RELEASES = "https://github.com/Pirikara/Ravel/releases"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="install test ")
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.bin = self.home / ".local/bin"
        self.binary = self.bin / "ravel"
        self.log = self.home / "requests"
        self.sums = self.home / "SHA256SUMS"
        self.env = dict(os.environ, HOME=str(self.home), PATH=str(self.home) + os.pathsep + os.environ["PATH"])
        self.stub("uname", 'case "$1" in -s) echo "$SYSTEM";; -m) echo "$CPU";; esac')
        self.stub("curl", """
while [ "$1" != "-o" ]; do shift; done
echo "$3" >> "$HOME/requests"
cp "$HOME/${3##*/}" "$2"
case "$3" in */SHA256SUMS) exit 0;; esac
case "${TEST_INSTALL_RACE:-}" in
    symlink) ln -s "$HOME/elsewhere" "$HOME/.local/bin/ravel" ;;
    directory) mkdir "$HOME/.local/bin/ravel" ;;
    file) echo existing > "$HOME/.local/bin/ravel" ;;
esac
""")
        self.release()

    def stub(self, name, body):
        path = self.home / name
        path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        path.chmod(0o755)

    def release(self, tag="v1.0.1", target="linux_amd64", reported=None, member="ravel"):
        stem = f"ravel_{tag}_{target}"
        archive = self.home / (stem + ".tar.gz")
        with tarfile.open(archive, "w:gz") as out:
            data = f'#!/bin/sh\ntest "$1" = version || exit 1\necho "ravel {reported or tag}"\n'.encode()
            entry = tarfile.TarInfo(stem + "/" + member)
            entry.size = len(data)
            out.addfile(entry, io.BytesIO(data))
        self.sums.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
        return archive

    def install(self, *args, system="Linux", cpu="x86_64", success=True):
        proc = subprocess.run(["bash", "-s", "--", *args], cwd=self.home, input=SCRIPT,
                              env=dict(self.env, SYSTEM=system, CPU=cpu), capture_output=True, timeout=10)
        self.assertEqual(proc.returncode == 0, success, proc.stderr)
        self.assertFalse(list(self.home.rglob(".ravel-install.*")))
        return proc.stdout

    def test_latest_uses_versioned_asset_on_each_target(self):
        for system, arch, target in [
            ("Linux", "x86_64", "linux_amd64"), ("Linux", "aarch64", "linux_arm64"),
            ("Darwin", "x86_64", "darwin_amd64"), ("Darwin", "arm64", "darwin_arm64"),
        ]:
            with self.subTest(target=target):
                self.binary.unlink(missing_ok=True)
                archive = self.release(target=target)
                self.assertIn(b"export PATH=", self.install(system=system, cpu=arch))
                self.assertEqual(self.log.read_text().splitlines()[-2:], [
                    RELEASES + "/latest/download/SHA256SUMS", RELEASES + "/download/v1.0.1/" + archive.name])
                self.assertEqual(subprocess.check_output([self.binary, "version"]), b"ravel v1.0.1\n")

    def test_pinned_release_in_custom_directory(self):
        self.release(tag="v1.2.0-beta.2")
        self.install("--version", "v1.2.0-beta.2", "--dir", "my bin")
        self.assertTrue((self.home / "my bin/ravel").is_file())
        self.assertFalse(self.binary.exists())
        self.assertEqual(self.log.read_text().splitlines()[0], RELEASES + "/download/v1.2.0-beta.2/SHA256SUMS")

    def test_failures_leave_no_binary(self):
        for error in ("duplicate", "wrong target", "missing archive", "checksum", "version", "member"):
            with self.subTest(error=error):
                archive = self.release()
                if error == "duplicate":
                    self.sums.write_text(self.sums.read_text() * 2)
                elif error == "wrong target":
                    self.release(target="linux_arm64")
                elif error == "missing archive":
                    archive.unlink()
                elif error == "checksum":
                    archive.write_bytes(archive.read_bytes() + b"changed")
                elif error == "version":
                    self.release(reported="v1.0.0")
                else:
                    self.release(member="README.md")
                self.install(success=False)
                self.assertFalse(self.binary.exists())

    def test_destination_created_during_download(self):
        for kind in ("symlink", "file", "directory"):
            with self.subTest(kind=kind):
                self.env["TEST_INSTALL_RACE"] = kind
                self.install(success=False)
                if kind == "directory":
                    self.assertEqual(list(self.binary.iterdir()), [])
                    self.binary.rmdir()
                else:
                    if kind == "file":
                        self.assertEqual(self.binary.read_text(), "existing\n")
                    else:
                        self.assertTrue(self.binary.is_symlink())
                    self.binary.unlink()

    def test_invalid_requests_never_download(self):
        self.install("--version", "../main", success=False)
        self.install(cpu="riscv64", success=False)
        self.install(system="Windows", success=False)
        self.bin.mkdir(parents=True)
        self.binary.symlink_to(self.home / "elsewhere")
        self.install(success=False)
        self.assertTrue(self.binary.is_symlink())
        self.assertFalse(self.log.exists())
