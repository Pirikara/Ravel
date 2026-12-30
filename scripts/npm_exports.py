"""Score emitted npm graphs, imported facts and scanner reports separately."""
from collections import Counter

from applicability_inputs import sha
from verification.npm import readers

FORMATS = {'cyclonedx-json': readers.cyclonedx, 'spdx-json': readers.spdx}


def difference(expected, actual):
    expected, actual = Counter(expected), Counter(actual)
    missing, extra = expected - actual, actual - expected
    result = dict(expected=expected.total(), reported=actual.total(), matched=(expected & actual).total())
    if missing:
        result['firstMissing'] = min(missing)
    if extra:
        result['firstExtra'] = min(extra)
    return result


def score(expected, actual):
    def select(graph, conditional):
        return [edge for edge in graph[1] if bool(edge[3]) == conditional]

    facts = dict(occurrences=difference(expected[0], actual[0]),
                 ordinary=difference(select(expected, False), select(actual, False)),
                 conditional=difference(select(expected, True), select(actual, True)))
    matches = all(d['expected'] == d['matched'] == d['reported'] for d in facts.values())
    return dict(status='match' if matches else 'mismatch', **facts)


def coverage(fmt, report, native, nodes, edges):
    # Counts describe source declarations, even when two roles project to one link.
    annotations = sum(bool(edge[3]) for edge in edges)
    counts = dict(conditional_edges_annotated=annotations, edge_kinds_omitted=len(edges)-annotations,
                  coverage_issues_omitted=len(native['issues']))
    losses = [(loss['code'], loss['count']) for loss in report.get('outputLosses', [])
              if loss['code'] in counts]
    expected = [(key, count) for key, count in counts.items() if count]
    changed = [key for key in ('manager', 'packages', 'edges', 'graphState', 'originState', 'issues')
               if type(report.get(key)) is not type(native[key]) or report[key] != native[key]]
    # A shared counting error in both reports would also preserve the native totals.
    for key, total in [('packages', len(nodes)-1), ('edges', len(edges))]:
        if key not in changed and (type(report[key]) is not int or report[key] != total):
            changed.append(key)
    if report.get('outputFormat') != fmt:
        changed.append('outputFormat')
    ok = not changed and all(type(n) is int for _, n in losses) and Counter(losses) == Counter(expected)
    return dict(status='match' if ok else 'mismatch', graphState=report.get('graphState'),
                changed=changed, expected=expected, reported=losses)


def evaluate(fmt, path, report_path, nodes, edges, native):
    """Keep failed imports distinct from comparisons that completed and disagreed."""
    expected = readers.project(fmt, nodes, edges)
    result = dict(exportSha256=sha(path.read_bytes()))
    stages = {
        'emitted': lambda: score(expected, readers.emitted(fmt, readers.read(path))),
        'imported': lambda: score(expected, FORMATS[fmt](path)),
        'coverage': lambda: coverage(fmt, readers.read(report_path), native, nodes, edges),
    }
    for name, compare in stages.items():
        try:
            result[name] = compare()
            if name == 'coverage':
                result[name]['reportSha256'] = sha(report_path.read_bytes())
        except Exception as exc:  # Library-specific parser errors must not suppress the other checks.
            result[name] = dict(status='failed', reason=f'{type(exc).__name__}: {exc}'[:500])
    statuses = {result[name]['status'] for name in stages}
    result['status'] = 'failed' if 'failed' in statuses else 'mismatch' if 'mismatch' in statuses else 'match'
    return result
