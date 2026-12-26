"""Use only raw Ravel documents at the reader boundary."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from test_verify import cases, require, scan, sha, unique_object


def formats(good):
    # Tokens outside the projection must still be parsed fully.
    def extra(value):
        return b'{"ignored":' + value + b',' + good.lstrip()[1:]

    yield 'whitespace', b'\t\n\r '+good+b'\r\n', True
    yield 'nested-values', extra(br'[true,false,null,-0,1.2e-4,0E+1,[],{}]'), True
    yield 'escaped-controls', extra(br'"\b\f\n\r\t\/\\\"\u0000"'), True
    yield 'escaped-field', good.replace(b'"components"', br'"compon\u0065nts"'), True
    yield 'distinct-scalars', extra('{"é":0,"e\\u0301":1}'.encode()), True
    yield 'non-BMP', extra(br'{"\uD83D\uDE80":0}'), True
    yield 'nested-duplicate', extra(br'[{"x":[{"i":1,"\u0069":2}]}]'), False
    yield 'astral-duplicate', extra('{"🚀":1,"\\ud83d\\ude80":2}'.encode()), False
    yield 'escaped-duplicate', b'{"compon\\u0065nts":[],'+good.lstrip()[1:], False
    yield 'missing-array', good.replace(b'"edges"', b'"other"'), False
    yield 'trailing-token', good+b' null', False
    yield 'truncated', good.rstrip()[:-1], False
    yield 'BOM', b'\xef\xbb\xbf'+good, False
    yield 'invalid-key', b'{"bad\xff":0,'+good.lstrip()[1:], False
    for i, raw in enumerate([b'', b'-', b'+1', b'01', b'-01', b'1.', b'1e', b'1e+', b'.3', b'truee',
                             b'tru', b'nul', b'FALSE', b'Infinity', b'{}{}', b'[1,]', b'[,]', b'[1 2]',
                             b'{"k":1,}', b'{"k" 1}', b'{1:1}', b'[}', b'{"k":1]', b'// text\n0',
                             br'"\v"', br'"\u12"', br'"\u0x12"', br'"\udc00"', br'"\ud800\u0041"',
                             b'"\xc0\x80"', b'"\xed\xa0\x80"', b'"\xf4\x90\x80\x80"', b'"\x00"',
                             b'"\n"', b'\x0c1', b'1\x0b', b'1\x00']):
        yield f'invalid-{i}', extra(raw), False
    for i, value in enumerate([b'0', b'-1', b'1e0', b'1.0', b'"1"', b'true', b'null']):
        compact = json.dumps(json.loads(good), separators=(',', ':')).encode()
        yield f'line-{i}', compact.replace(b'"line":1', b'"line":'+value, 1), False


def exercise(ravel, reader, root):
    source = root/'目録-🚀'/'status'
    source.parent.mkdir()
    sbom = root/'subject.json'
    text, = [s for label, s, _ in cases() if label == 'multiarch']
    source.write_bytes(text.encode())
    good = scan(ravel, source, sbom)
    cmd = [reader, '--check', source, sbom, source, 'sha256:'+sha(source.read_bytes())]
    accepted = rejected = 0
    for label, data, valid in formats(good):
        require(data != good, f'no change in {label}')
        sbom.write_bytes(data)
        proc = subprocess.run(cmd, capture_output=True, timeout=15)
        result = json.loads(proc.stdout, object_pairs_hook=unique_object)
        if valid:
            require(proc.returncode == 0 and result == dict(status='accepted', components=2,
                    installed=2, edges=len(json.loads(good)['edges'])), (label, result))
            accepted += 1
        else:
            require(proc.returncode == 1 and result['status'] == 'invalid_input', (label, result))
            rejected += 1
    require((accepted, rejected) == (6, 52), (accepted, rejected))
    print(f'Native JSON accepted {accepted} variants and rejected {rejected} malformed or ill-typed documents.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ravel', type=Path)
    parser.add_argument('reader', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(args.ravel.resolve(), args.reader.resolve(), Path(tmp).resolve())
