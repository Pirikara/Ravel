"""Single-edit experiments against the dpkg collector. Never applied in the source tree."""
from typing import NamedTuple


class Seed(NamedTuple):
    trigger: str
    before: str
    after: str


APPEND = 'packages = append(packages, current)'
EDGE = 'doc.Edges = append(doc.Edges, model.Edge{From: "root", To: p.ref, Kind: "installed", Evidence: p.evidence(p.line)})'
NAME = 'Name: p.name, Version: p.version, Platform: p.arch'
END = 'if err := flush(); err != nil {\n\t\treturn nil, err\n\t}\n\tif stanzas == 0'
SEEDS = {
    'lost-eof': Seed('reordered', END, 'if stanzas == 0'),
    'merged-architectures': Seed('multiarch', APPEND,
        'if len(packages) == 0 || packages[len(packages)-1].name != current.name { '+APPEND+' }'),
    'removed-as-installed': Seed('only-removed', 'missingState || state[2] == "installed"',
        'missingState || state[2] == "installed" || state[2] == "config-files"'),
    'held-omitted': Seed('selection-held', APPEND, 'if missingState || state[0] != "hold" { '+APPEND+' }'),
    'reinstall-omitted': Seed('unhealthy', APPEND, 'if missingState || state[1] == "ok" { '+APPEND+' }'),
    'architecture-independent-omitted': Seed('mixed', APPEND, 'if current.arch != "all" { '+APPEND+' }'),
    'plus-truncated': Seed('mixed', 'current.name = value', 'current.name, _, _ = strings.Cut(value, "+")'),
    'name-mapping': Seed('multiarch', NAME, NAME.replace('p.name', 'p.name + "-bin"')),
    'epoch-stripped': Seed('epoch', 'current.version = value',
        'current.version = value[strings.IndexByte(value, 58)+1:]'),
    'arch-folded': Seed('multiarch', NAME, NAME.replace('p.arch', '"amd64"')),
    'conflicting-id': Seed('multiarch', 'p.ref = "dpkg:" + common.ID(key+', 'p.ref = "dpkg:" + common.ID(p.name+'),
    'metadata-as-package': Seed('multiarch', 'context := "status=installed"', 'context := "metadata=dpkg"'),
    'duplicate-row': Seed('multiarch', EDGE, EDGE+'''
        duplicate := doc.Components[len(doc.Components)-1]
        duplicate.ID += "-copy"
        doc.Components = append(doc.Components, duplicate)
        doc.Edges = append(doc.Edges, model.Edge{From: "root", To: duplicate.ID, Kind: "installed", Evidence: p.evidence(p.line)})'''),
    'stanza-swapped': Seed('multiarch', 'p := &packages[i]',
        'p := &packages[i]; if i > 0 { p.line = packages[i-1].line }'),
    'wrong-path': Seed('multiarch', 'InputPath: p.source,', 'InputPath: p.source + ".old",'),
    'stale-digest': Seed('multiarch', 'hash := sha256.Sum256(data)\n\tdigest :=', 'hash := sha256.Sum256(nil)\n\tdigest :='),
    'empty-unbound': Seed('only-removed', 'if err == nil && !allowMissingStatus {',
                          'if err == nil && !allowMissingStatus && len(packages) != 0 {'),
    'missing-membership': Seed('multiarch', EDGE, ''),
    'wrong-endpoint': Seed('multiarch', EDGE, EDGE.replace('To: p.ref', 'To: packages[0].ref')),
    'conditional-membership': Seed('multiarch', EDGE, EDGE.replace('To: p.ref', 'To: p.ref, Condition: "optional"')),
    'cross-stanza-edge': Seed('multiarch', EDGE, EDGE.replace('p.evidence(p.line)', 'p.evidence(packages[0].line)')),
    'wrong-collector': Seed('multiarch', 'Collector: p.collector,', 'Collector: "dpkg-status-fragment",'),
}


def edit(source, seed):
    if source.count(seed.before) != 1 or seed.before == seed.after:
        raise ValueError('source edit must match exactly once and change the collector')
    return source.replace(seed.before, seed.after, 1)
