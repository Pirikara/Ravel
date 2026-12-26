"""Exercise the compiled reader directly, without invoking Ravel or parsing an SBOM."""
import argparse
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'dpkg'))
from baseline import cases, require, snapshot_rows, unique_object


class Failure(NamedTuple):
    line: int
    status: str = 'invalid_input'


def fixed_inputs():
    # Physical syntax errors point at the bad line. Stanza errors point at its start.
    lines = {
        'empty': 1, 'orphan': 1, 'duplicate': 6, 'duplicate-field': 5,
        'bad-field': 5, 'bad-field-name': 5, 'non-ascii-separator': 1,
        'continued-package': 2, 'continued-version': 5, 'continued-arch': 4,
        'missing-Package': 1, 'missing-Status': 1, 'missing-Architecture': 1,
        'missing-Version': 1, 'invalid-flag': 1, 'invalid-state': 1,
        'invalid-selection': 1, 'invalid-short': 1, 'invalid-extra': 1, 'invalid-continued': 3,
    }
    for label, data, rows in cases():
        yield label, data, Failure(lines.pop(label)) if rows is None else rows
    require(not lines, f'unused error expectations {lines}')


def run(cli, source, label, data, rows):
    if data is not None:
        source.write_bytes(data)
    result = subprocess.run([cli, source], capture_output=True, timeout=30)
    doc = json.loads(result.stdout, object_pairs_hook=unique_object)
    if isinstance(rows, Failure):
        require(result.returncode == 1 and doc == rows._asdict() and type(doc.get('line')) is int,
                f'{label}: expected {rows}, got {result.stdout[:200]!r}')
    else:
        expected = [dict(name=name, version=version, arch=arch, line=line)
                    for name, version, arch, line in rows]
        require(result.returncode == 0 and doc == dict(status='parsed', rows=expected)
                and all(type(r['line']) is int for r in doc['rows']),
                f'{label}: unexpected inventory {result.stdout[:200]!r}')


def boundaries():
    base = b'Package: liba\nStatus: hold ok installed\nVersion: 1\nArchitecture: all\n'
    row = ('liba', '1', 'all', 1)
    yield 'missing-file', None, Failure(0, 'inconclusive')
    for bad in (b'\xef\xbb\xbf', b'Note: x\x00y\n', b'Note: \xff\n', b'Note: x\ry\n',
                b'#bad: x\n', b'-bad: x\n'):
        yield repr(bad), bad+base, Failure(1)
    yield 'folded-duplicate', b'Note: x\nNOte: y\n'+base, Failure(2)
    yield 'bare-final-cr', base[:-1]+b'\r', Failure(4)
    yield 'late-error', base+b'\nStatus: invalid\n', Failure(6)
    yield 'nonadjacent-duplicate', base+b'\nStatus: purge ok not-installed\n\n'+base, Failure(8)
    yield 'blank-only', b'\t \r\n \n', Failure(3)
    yield 'removed-no-identity', b'Status: purge ok config-files', []
    yield 'unknown-field', 'Note: café\n next\n'.encode()+base, [row]
    yield 'one-letter-name', base.replace(b'liba', b'x'), Failure(1)
    for v in ('2147483648:1', '0002147483648:1', '2:', 'a:1', '1-', '-1', '1:-1', '1 2'):
        yield v, base.replace(b'Version: 1', ('Version: '+v).encode()), Failure(1)
    for v in ('1:2-3:4', '1::2', '--1', '1:--1', 'v2', '1_2', '1-2_3', '2.á'):
        yield v, base.replace(b'Version: 1', ('Version: '+v).encode()), Failure(1, 'unsupported')
    for v in ('1', '2:1:2', '2147483647:1', '00000000000001:2:3-4', '0:1.2.3', '2:1.0-rc1-2+b1', '1.0~beta-3'):
        yield v, base.replace(b'Version: 1', ('Version: '+v).encode()), [('liba', v, 'all', 1)]
    for a, b, c in itertools.product(
            ['unknown', 'install', 'hold', 'deinstall', 'purge'], ['ok', 'reinstreq'],
            ['not-installed', 'config-files', 'half-installed', 'unpacked',
             'half-configured', 'triggers-awaited', 'triggers-pending', 'installed']):
        word = ' '.join((a, b, c))
        data = base.replace(b'hold ok installed', word.encode())
        if c.startswith('triggers-'):
            yield word+' missing field', data, Failure(1)
            yield word+' empty field', data+c.encode()+b': \t\n', Failure(1)
            data += c.encode()+b': libpeer\n'
        yield word, data, [row] if c == 'installed' else []
    yield 'trigger-other', base.replace(b'installed', b'triggers-pending')+b'Triggers-Awaited: libpeer\n', Failure(1)
    limit = 2*1024*1024
    line = b'X:'+b'x'*(limit-4)
    yield 'line-under', base+line+b'\n', [row]
    yield 'line-at', base+line+b'\r\n', Failure(5, 'inconclusive')
    stanzas = b'Status: purge ok config-files\n\n'*200000
    yield 'stanzas-at', stanzas, []
    yield 'stanzas-over', stanzas+base, Failure(400001, 'inconclusive')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reader', type=Path)
    parser.add_argument('--snapshots', type=Path)
    args = parser.parse_args()
    reader = args.reader.resolve(strict=True)
    here = Path(__file__).resolve().parent
    registry = json.loads((here.parents[1]/'spec/profiles.json').read_bytes(), object_pairs_hook=unique_object)
    profile, = [p for p in registry['profiles'] if p['id'] == 'dpkg-status-inventory-v1']
    audited = [line.split("'")[1] for line in (here/'axioms.expected').read_text().splitlines()]
    require(profile['stage'] == 'formal', 'unexpected dpkg profile stage')
    registered = [t for p in registry['profiles']
                  for group in ('inputTheorems', 'candidateTheorems', 'formalChecks') for t in p[group]]
    require(list(dict.fromkeys(registered)) == audited, 'registry and audited theorems disagree')
    with tempfile.TemporaryDirectory() as root:
        for title, tests, total in [('Fixed inputs', fixed_inputs(), 40), ('Reader boundaries', boundaries(), 163)]:
            source = Path(root)/title
            count = 0
            for label, data, rows in tests:
                run(reader, source, label, data.encode() if isinstance(data, str) else data, rows)
                count += 1
            require(count == total, f'{title} expected {total} cases, got {count}')
            print(f'{title} passed {count} cases.')
        if args.snapshots:
            manifest = Path(__file__).resolve().parents[1]/'dpkg'/'snapshots.json'
            records = json.loads(manifest.read_bytes(), object_pairs_hook=unique_object)['snapshots']
            require(len(records) == len({r['id'] for r in records}) == 10, 'missing snapshots')
            occurrences = 0
            for entry in records:
                data = (args.snapshots/entry['id']/'var/lib/dpkg/status').read_bytes()
                rows = snapshot_rows(data, entry)
                run(reader, source, entry['id'], data, rows)
                occurrences += len(rows)
            print(f'Pinned snapshots passed {len(records)} cases with {occurrences} rows.')
        else:
            print('Pinned snapshots were not run.')


if __name__ == '__main__':
    main()
