"""Independent test oracle for package-lock v2/v3 occurrences. No scan code."""
import hashlib
import json
import re


class Invalid(ValueError):
    """Malformed or ambiguous input."""


class Unsupported(ValueError):
    """A record needs semantics outside this inventory profile."""


class Mismatch(ValueError):
    """A document disagrees with the input."""


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise Invalid('duplicate JSON key')
        obj[key] = value
    return obj


def decode(raw):
    def bad_number(_):
        raise Invalid('non-JSON number')

    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=bad_number)
        # This pass checks escaped surrogates only. parse_constant already
        # rejects NaN and Infinity. A legal exponent in unscored metadata
        # can overflow Python's float without making the JSON malformed.
        json.dumps(value, ensure_ascii=False).encode()
    except ValueError as exc:
        raise Invalid('malformed JSON') from exc
    if not isinstance(value, dict):
        raise Invalid('expected a JSON object')
    return value


PART = r'[a-z0-9][a-z0-9._~-]*'
STEP = re.compile(r'node_modules/((?:@' + PART + r'/)?' + PART + r')(?=/|$)')
VERSION = re.compile(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)')


def package_name(location):
    offset = 0
    while True:
        step = STEP.match(location, offset)
        if not step:
            raise Unsupported('non-registry placement')
        if step.end() == len(location):
            return step[1]
        offset = step.end() + 1


def inventory(raw):
    lock = decode(raw)
    if type(lock.get('lockfileVersion')) is not int:
        raise Invalid('missing or malformed lockfileVersion')
    if lock['lockfileVersion'] not in (2, 3):
        raise Unsupported('lockfileVersion')
    packages = lock.get('packages')
    if not isinstance(packages, dict) or not isinstance(packages.get(''), dict):
        raise Invalid('packages or root missing')
    expected = {}
    for location, record in packages.items():
        if not isinstance(record, dict):
            raise Invalid('malformed package record')
        if {'link', 'workspaces', 'patched', 'inBundle'} & record.keys():
            raise Unsupported('special package record')
        for group in ('dependencies', 'optionalDependencies', 'devDependencies', 'peerDependencies'):
            declarations = record.get(group, {})
            if not isinstance(declarations, dict):
                raise Invalid('malformed declaration group')
            for selector in declarations.values():
                if not isinstance(selector, str):
                    raise Invalid('malformed dependency selector')
                selector = selector.strip(' \t\n\r')
                if (any(c in selector for c in ':/\\') or selector.startswith(('git@', '.'))
                        or selector.lower().endswith(('.tgz', '.tar', '.tar.gz'))):
                    raise Unsupported('dependency protocol, alias or path')
        if location == '':
            continue
        name = package_name(location)
        if record.get('name', name) != name:
            raise Unsupported('alias or ambiguous name')
        version = record.get('version')
        if not isinstance(version, str) or not version:
            raise Invalid('missing version')
        if not VERSION.fullmatch(version):
            raise Unsupported('version outside ordinary numeric triples')
        if 'resolved' in record:
            url = record['resolved']
            if not isinstance(url, str) or not re.fullmatch(r'https://[^/\s]+/[^\s]+\.tgz', url):
                raise Unsupported('non-tarball resolution')
        pointer = '/packages/' + location.replace('~', '~0').replace('/', '~1')
        expected[pointer] = name, version
    return expected


def compare(raw, subject, path):
    expected = inventory(raw)
    doc = decode(subject)
    digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
    snapshot = dict(kind='npm-lock-file', path=path, digest=digest)
    coverage = doc.get('coverage')
    if (doc.get('schemaVersion') != '0.1' or doc.get('source') != path
            or doc.get('inputSnapshots') != [snapshot]
            or not isinstance(coverage, dict) or coverage.get('manager') != 'npm'):
        raise Mismatch('wrong source or document')
    components = doc.get('components')
    if not isinstance(components, list) or len(components) != len(expected):
        raise Mismatch('occurrence count')
    ids = set()
    for item in components:
        if not isinstance(item, dict) or item.get('kind') != 'package':
            raise Mismatch('unexpected component')
        ref = item.get('id')
        if not isinstance(ref, str) or not ref or ref == 'root' or ref in ids:
            raise Mismatch('invalid component reference')
        ids.add(ref)
        evidence = item.get('evidence')
        if not isinstance(evidence, list) or len(evidence) != 1 or not isinstance(evidence[0], dict):
            raise Mismatch('expected one record per occurrence')
        ev = evidence[0]
        pointer = ev.get('pointer')
        if (not isinstance(pointer, str) or type(ev.get('line')) is not int or
                ev != dict(line=0, pointer=pointer, collector='npm-lock', inputPath=path,
                           inputDigest=digest, method='lockfile-analysis')):
            raise Mismatch('wrong evidence')
        if expected.pop(pointer, None) != (item.get('name'), item.get('version')):
            raise Mismatch('missing, reused or incorrect placement')
    if expected:
        raise Mismatch('unaccounted placement')
    return len(ids)
