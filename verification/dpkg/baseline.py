"""Regression checks for specific, pre-labelled inputs. No formal claims."""
import argparse
import collections
import copy
import hashlib
import json
import re
from pathlib import Path
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'duplicate key {key}')
        result[key] = value
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(data, source, contents, rows):
    """Compare the entire candidate to known (name, version, arch, line) rows."""
    doc = json.loads(data.decode('utf-8'), object_pairs_hook=unique_object)
    require(doc['schemaVersion'] == '0.1' and doc['source'] == str(source)
            and doc['coverage']['manager'] == 'dpkg', 'wrong document')
    require(isinstance(doc['components'], list) and isinstance(doc['edges'], list),
            'missing inventory arrays')
    expected = collections.Counter(rows)
    sha = 'sha256:' + digest(contents)
    if 'inputSnapshots' in doc or not doc['components']:
        require(doc.get('inputSnapshots') == [dict(kind='dpkg-status-file', path=str(source), digest=sha)],
                'incorrect status snapshot')
    evidence = {}
    for c in doc['components']:
        key = c['id']
        require(isinstance(key, str) and key and key != 'root' and key not in evidence, 'invalid ID')
        require(c['kind'] == 'package' and c['context'] == 'status=installed', 'wrong population')
        ev, = c['evidence']
        line = ev['line']
        require(type(line) is int and ev == {
            'collector': 'dpkg-status', 'inputPath': str(source), 'inputDigest': sha,
            'line': line, 'method': 'installed-database',
        }, 'incorrect package evidence')
        row = (c['name'], c['version'], c['platform'], line)
        require(expected[row] > 0, f'unexpected occurrence {row}')
        expected[row] -= 1
        evidence[key] = ev
    require(not any(expected.values()), f'missing {list((+expected).keys())[:3]}')
    members = set()
    for edge in doc['edges']:
        if edge['kind'] != 'installed':
            require(edge['from'] in evidence and edge['to'] in evidence, 'invalid package endpoint')
            continue
        key = edge['to']
        require(edge['from'] == 'root' and key not in members and key in evidence
                and edge.get('condition', '') == '' and type(edge['evidence']['line']) is int
                and edge['evidence'] == evidence[key], 'incorrect installed edge')
        members.add(key)
    require(members == evidence.keys(), 'missing membership')
    return doc


def cases():
    first = 'Package: liba\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0'
    second = first.replace('amd64', 'arm64')
    removed = first.replace('install ok installed', 'deinstall ok config-files')
    a = ('liba', '1.0', 'amd64', 1)
    b = ('liba', '1.0', 'arm64', 6)
    yield 'multiarch', first+'\n\n'+second+'\n\n'+removed, [a, b]
    yield 'reordered', second+'\n\n'+first, [b[:3]+(1,), a[:3]+(6,)]
    yield 'only-removed', removed, []
    yield 'removed-first', removed+'\n\n'+first, [a[:3]+(6,)]
    yield 'crlf', first.replace('\n', '\r\n')+'\r\n', [a]
    yield 'separators', '\n \t\n'+first+'\n\n', [a[:3]+(3,)]
    yield 'case', first.replace('Package:', 'pAcKaGE:'), [a]
    yield 'tabs', first.replace(' ok ', '\tok\t'), [a]
    yield 'epoch', first.replace('1.0', '2:1.0~rc1-3'), [('liba','2:1.0~rc1-3','amd64',1)]
    yield 'continued', 'X-Notes: example\n Package: ignored\n'+first, [a]
    yield 'unhealthy', first.replace(' ok ', ' reinstreq '), [a]
    yield 'selection-held', first.replace('install ok', 'hold ok'), [a]
    yield 'selection-remove', first.replace('install ok', 'deinstall ok'), [a]
    yield 'eof', first, [a]
    for state in ('not-installed', 'half-installed', 'unpacked', 'half-configured',
                  'triggers-awaited', 'triggers-pending'):
        trigger = {'triggers-awaited': '\nTriggers-Awaited: libpeer',
                   'triggers-pending': '\nTriggers-Pending: example-trigger'}.get(state, '')
        yield state, first.replace('ok installed', 'ok '+state)+trigger, []
    # None denotes a required input error. An empty list is a valid inventory.
    yield 'empty', '', None
    yield 'orphan', ' extra\n'+first, None
    yield 'duplicate', first+'\n\n'+first.replace('1.0', '1.1'), None
    yield 'duplicate-field', first+'\npACKAGE: liba', None
    yield 'bad-field', first+'\nbroken', None
    yield 'bad-field-name', first+'\nX Test: ignored', None
    yield 'non-ascii-separator', first.replace(' ok ', '\u00a0ok '), None
    for label, value in [('package', 'liba'), ('version', '1.0'), ('arch', 'amd64')]:
        yield 'continued-'+label, first.replace(value, value+'\n continued'), None
    for line in first.splitlines():
        yield 'missing-'+line.split(':')[0], '\n'.join(s for s in first.splitlines() if s != line), None
    for label, value in [('flag','install bad installed'), ('state','install ok missing'),
                         ('selection','other ok installed'), ('short','install ok'),
                         ('extra','install ok installed extra'), ('continued','install ok installed\n extra')]:
        yield 'invalid-'+label, first.replace('install ok installed', value), None


def faults(doc):
    """Mutate the emitted document while leaving the independent input intact."""
    for label in ('missing', 'duplicate', 'empty', 'version', 'arch', 'id', 'kind',
                  'collector', 'digest', 'line', 'no-edge', 'endpoint', 'condition'):
        changed = copy.deepcopy(doc)
        components, edges = changed['components'], changed['edges']
        left, right = components
        if label == 'missing':
            components.pop()
            edges[:] = [e for e in edges if e['to'] == left['id']]
        elif label == 'duplicate':
            duplicate = copy.deepcopy(left)
            duplicate['id'] = 'extra'
            components.append(duplicate)
            edges.append(dict(next(e for e in edges if e['to'] == left['id']), to='extra'))
        elif label == 'empty':
            components.clear()
            edges.clear()
        elif label == 'version':
            left['version'] = '2.0'
        elif label == 'arch':
            left['platform'] = right['platform']
        elif label == 'id':
            left['id'] = right['id']
        elif label == 'kind':
            left['kind'] = 'file'
        elif label in ('collector', 'line', 'digest'):
            proof = left['evidence'][0]
            if label == 'collector':
                proof['collector'] = 'dpkg-status-fragment'
            elif label == 'line':
                proof['line'] = right['evidence'][0]['line']
            else:
                proof['inputDigest'] = 'sha256:'+'0'*64
            next(e for e in edges if e['to'] == left['id'])['evidence'] = proof
        elif label == 'no-edge':
            edges.pop()
        elif label == 'endpoint':
            edges[0]['to'], edges[1]['to'] = edges[1]['to'], edges[0]['to']
        elif label == 'condition':
            edges[0]['condition'] = 'optional'
        yield label, json.dumps(changed).encode()
    yield 'duplicate-key', b'{"components":[],' + json.dumps(doc).encode()[1:]


def scan(cli, root, data, rows):
    source, output = root/'var/lib/dpkg/status', root/'candidate.json'
    source.parent.mkdir(parents=True)
    source.write_bytes(data)
    result = subprocess.run([cli, 'scan', source, '--manager', 'dpkg', '--format',
                             'ravel-json', '--output', output], capture_output=True, timeout=30)
    require(source.read_bytes() == data, 'input changed during scan')
    if rows is None:
        require(result.returncode == 1 and b'dpkg' in result.stderr and not output.exists(),
                f'expected input rejection, got exit {result.returncode}: {result.stderr!r}')
        return 0
    require(result.returncode == 0, str(result.stderr))
    doc = check(output.read_bytes(), source, data, rows)
    rejected = 0
    if root.name == 'multiarch':
        for label, candidate in faults(doc):
            try:
                check(candidate, source, data, rows)
            except ValueError:
                rejected += 1
            else:
                raise ValueError(f'accepted mutation {label}')
    return rejected


def snapshot_rows(raw, entry):
    require(digest(raw) == entry['statusSha256'], 'unexpected status snapshot')
    # These pinned files use LF, a blank line between stanzas and simple
    # single-line identity fields. Check the projection against dpkg-query.
    rows = []
    line = 1
    for block in raw.decode('utf-8').split('\n\n'):
        if block.strip():
            fields = dict(text.split(': ', 1) for text in block.splitlines()
                          if text.startswith(('Package: ', 'Version: ', 'Architecture: ', 'Status: ')))
            if fields['Status'].split()[2] == 'installed':
                rows.append((fields['Package'], fields['Version'], fields['Architecture'], line))
        line += block.count('\n') + 2
    inventory = ''.join('\t'.join(row[:3])+'\n' for row in sorted(rows)).encode()
    require(len(rows) == entry['installed'] and digest(inventory) == entry['inventorySha256'],
            'snapshot projection disagrees with pinned dpkg-query inventory')
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('--snapshots', type=Path, help='Directory containing <id>/var/lib/dpkg/status')
    args = parser.parse_args()
    cli = args.ravel.resolve(strict=True)
    inputs = list(cases())
    require(len(inputs) == len({row[0] for row in inputs}) == 40, 'incomplete synthetic suite')
    manifest = json.loads(Path(__file__).with_name('snapshots.json').read_text(), object_pairs_hook=unique_object)
    records = manifest['snapshots']
    require(len(records) == len({r['statusSha256'] for r in records}) == len({r['id'] for r in records}) == 10,
            'expected ten distinct snapshot IDs and inputs')
    for entry in records:
        require(re.fullmatch(r'[a-z0-9][a-z0-9.-]+', entry['id'])
                and re.fullmatch(r'docker\.io/library/(debian|ubuntu)@sha256:[0-9a-f]{64}', entry['reference'])
                and all(re.fullmatch(r'[0-9a-f]{64}', entry[k]) for k in ('inventorySha256', 'statusSha256'))
                and entry['installed'] > 0, 'invalid snapshot entry')
    errors = []
    rejected = 0
    with tempfile.TemporaryDirectory() as work:
        for label, text, rows in inputs:
            try:
                rejected += scan(cli, Path(work).resolve()/label, text.encode(), rows)
            except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                errors.append(f'{label}: {exc}')
        print(f'Synthetic inputs passed {len(inputs)-len(errors)}/{len(inputs)}. Output mutations rejected {rejected}/14.')
        if args.snapshots:
            passed = 0
            for entry in records:
                label = entry['id']
                try:
                    data = (args.snapshots/label/'var/lib/dpkg/status').read_bytes()
                    scan(cli, Path(work).resolve()/label, data, snapshot_rows(data, entry))
                    passed += 1
                except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                    errors.append(f'{label}: {exc}')
            print(f'Real snapshots passed {passed}/{len(records)}.')
        else:
            print('Real snapshots were not run.')
    if errors:
        raise SystemExit('\n'.join(errors))
    require(rejected == 14, 'incomplete mutation run')


if __name__ == '__main__':
    main()
