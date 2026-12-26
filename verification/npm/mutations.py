"""Build isolated scanner variants for the npm placement experiment."""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT/'internal/collectors/npm/npm.go'

# A failed scan or build never counts as a rejected inventory.
EDITS = {
    'skip-nested': ('if location == "" {\n\t\t\tcontinue',
                    'if location == "" || strings.Count(location, "node_modules/") > 1 {\n\t\t\tcontinue'),
    'include-root': ('if location == "" {\n\t\t\tcontinue', 'if false {\n\t\t\tcontinue'),
    'strip-scope': ('name = nameFromLocation(location)', 'name = filepath.Base(nameFromLocation(location))'),
    'change-version': ('Name: name, Version: meta.Version,', 'Name: name, Version: meta.Version + "-edited",'),
    'reuse-pointer': ('escapePointer(location)\n\t\tev := lockEvidence.At(pointer)',
                      'escapePointer("node_modules/"+name)\n\t\tev := lockEvidence.At(pointer)'),
    'lose-empty-snapshot': ('if lock.LockfileVersion == 2 || lock.LockfileVersion == 3 {',
                            'if len(lock.Packages) > 1 {'),
}


def variants(work):
    source = SOURCE.read_text()
    overlay = work/'overlay.json'
    edited = work/'npm.go'
    overlay.write_text(json.dumps({'Replace': {str(SOURCE): str(edited)}}))
    cli = work/'scanner'
    for label, (before, after) in EDITS.items():
        if source.count(before) != 1 or before == after:
            raise ValueError(f'Update the {label} collector edit')
        edited.write_text(source.replace(before, after))
        subprocess.run(['go', 'build', '-p', '2', '-overlay', overlay, '-o', cli, './cmd/ravel'],
                       cwd=ROOT, check=True, timeout=180)
        yield label, cli
