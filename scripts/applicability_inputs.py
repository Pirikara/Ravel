"""Acquire pinned inventory samples without installing packages or starting target images."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

NPM = 'npm-lock-v2v3-inventory-v1'
DPKG = 'dpkg-status-inventory-v1'
FILES = {NPM: 'package-lock.json', DPKG: 'status'}
MAX_BYTES = 128 * 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


def selection(data):
    manifest = json.loads(data, object_pairs_hook=unique)
    require(manifest['schemaVersion'] == 1 and manifest['selection'], 'missing selection method')
    seen = set()
    for profile, cases in manifest['samples'].items():
        require(profile in FILES and isinstance(cases, list) and cases, 'invalid sample')
        for case in cases:
            key = case['id']
            require(re.fullmatch('[a-z0-9][a-z0-9.-]{0,100}', key) and key not in seen, 'invalid or duplicate ID')
            seen.add(key)
            if profile == NPM:
                require(re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*', case['repository'])
                        and re.fullmatch('[0-9a-f]{40}', case['commit'])
                        and re.fullmatch('[0-9a-f]{64}', case['sha256']), 'invalid lock pin')
            else:
                require(re.fullmatch(r'docker\.io/library/[a-z0-9-]+@sha256:[0-9a-f]{64}', case['reference'])
                        and case['platform'] in ('linux/amd64', 'linux/arm64'), 'invalid image pin')
                if case['statusSha256'] is not None:
                    require(re.fullmatch('[0-9a-f]{64}', case['statusSha256']), 'invalid status pin')
                    if 'inventorySha256' in case or 'installed' in case:
                        require(re.fullmatch('[0-9a-f]{64}', case['inventorySha256'])
                                and type(case['installed']) is int and case['installed'] >= 0, 'invalid dpkg reference')
    require(seen, 'empty selection')
    return manifest['samples']


def read_status(archive):
    # Examine a flattened export. Never extract arbitrary paths or follow links.
    raw = None
    with tarfile.open(archive, 'r|') as tree:
        for member in tree:
            name = member.name.removeprefix('./').lstrip('/')
            if name == 'var/lib/dpkg/status':
                require(raw is None and member.isfile(), 'ambiguous status entry')
                require(member.size <= MAX_BYTES, 'status too large')
                raw = tree.extractfile(member).read()
    return raw


def image_status(case):
    def docker(*args, timeout=180):
        return subprocess.check_output(['docker', *args], timeout=timeout, stderr=subprocess.PIPE).decode().strip()

    image, platform = case['reference'], case['platform']
    container = docker('create', '--platform', platform, image)
    try:
        actual = docker('image', 'inspect', '--format', '{{.Os}}/{{.Architecture}}', image)
        require(actual == platform, 'unexpected platform')
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)/'rootfs.tar'
            docker('export', '-o', archive, container)
            return read_status(archive)
    finally:
        docker('rm', '-v', container, timeout=30)


def absence(case):
    return {'reference': case['reference'], 'platform': case['platform'], 'status': 'absent'}


def fetch_npm_file(case, directory, filename):
    expected = case[{'package.json': 'manifestSha256', 'package-lock.json': 'sha256'}[filename]]
    url = f"https://raw.githubusercontent.com/{case['repository']}/{case['commit']}/{filename}"
    # curl can rewind a file after a short transfer, but cannot retract
    # bytes already written to a pipe. Keep failed downloads out of replays.
    partial = directory/'download.part'
    subprocess.run(['curl', '-q', '-fsS', '--retry', '2', '--retry-all-errors',
                    '--max-filesize', str(MAX_BYTES), '--max-time', '45', '-o', partial, url],
                   check=True, timeout=150, stderr=subprocess.PIPE)
    require(sha(partial.read_bytes()) == expected, 'input digest mismatch')
    partial.replace(directory/filename)


def fetch(profile, case, directory):
    directory.mkdir()
    if profile == NPM:
        fetch_npm_file(case, directory, FILES[NPM])
        return
    raw = image_status(case)
    if raw is None:
        (directory/'absent.json').write_text(json.dumps(absence(case))+'\n')
    else:
        (directory/FILES[profile]).write_bytes(raw)


def load(profile, case, directory):
    path = directory/FILES[profile]
    if profile == DPKG and case['statusSha256'] is None:
        marker = json.loads((directory/'absent.json').read_bytes(), object_pairs_hook=unique)
        require(marker == absence(case) and not path.exists(), 'unconfirmed absence')
        return None
    require(path.is_file() and path.stat().st_size <= MAX_BYTES, 'missing or oversized input')
    raw = path.read_bytes()
    expected = case['sha256'] if profile == NPM else case['statusSha256']
    require(sha(raw) == expected, 'input digest mismatch')
    return raw
