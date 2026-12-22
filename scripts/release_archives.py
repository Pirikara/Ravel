"""Assemble the per-target release artifacts in the local build's checksum order."""

import argparse
import hashlib
from pathlib import Path

from release_version import version_key


TARGETS = ("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64", "windows_amd64")


def archive_name(tag: str, target: str) -> str:
    extension = "zip" if target.startswith("windows_") else "tar.gz"
    return f"ravel_{tag}_{target}.{extension}"


def assemble(tag: str, artifacts: Path, output: Path) -> None:
    version_key(tag)
    if {item.name for item in artifacts.iterdir()} != {f"archive-{target}" for target in TARGETS}:
        raise ValueError("expected exactly one artifact per release target")

    archives = []
    checksums = []
    for target in TARGETS:
        directory = artifacts / f"archive-{target}"
        archive = directory / archive_name(tag, target)
        manifest = directory / "SHA256SUMS"
        if set(directory.iterdir()) != {archive, manifest} or not archive.stat().st_size:
            raise ValueError(f"invalid release files for {target}")
        with archive.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        entry = f"{digest}  {archive.name}\n"
        if manifest.read_text() != entry:
            raise ValueError(f"checksum mismatch for {target}")
        archives.append(archive)
        checksums.append(entry)

    output.mkdir()
    for archive in archives:
        archive.rename(output / archive.name)
    (output / "SHA256SUMS").write_text("".join(checksums))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    assemble(args.tag, args.artifacts, args.output)
