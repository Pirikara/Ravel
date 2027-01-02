"""Validate OCI model measurements from the same Go run used by CI."""
from html import escape
import json
import re
import sys

MODELS = {
    'TestOCIModelLayers': ('Final filesystem state, dependencies, and both export formats', 4**6 * 3),
    'TestOCIModelOwnership': ('Runtimes, file ownership, JARs, and architecture selection', 3**4 * 2 * 4 * 2),
    'TestOCIModelSources': ('Origins by location and their preservation in both export formats', 3**6),
    'TestOCIModelControls': ('Injected faults detected by the verifier', 12),
}
MEASUREMENT = re.compile(r'OCI_MODEL completed=(\d+) total=(\d+) case=([a-zA-Z0-9/_-]+)$')


def summary(events):
    rows = {name: [] for name in MODELS}
    results, reasons = {}, {}
    for event in events:
        name = event.get('Test')
        if name not in MODELS or event.get('Package') != 'github.com/Pirikara/Ravel/integration':
            continue
        if event['Action'] in ('pass', 'fail', 'skip'):
            results[name] = event['Action']
        if event['Action'] == 'output' and event.get('OutputType') != 'frame':
            line = event['Output'].strip()
            match = MEASUREMENT.search(line)
            if match:
                rows[name].append(match.groups())
            elif 'oci_model_' in line:
                reasons.setdefault(name, line[:320])

    lines = ['## OCI image model verification', '',
             '| Check | Completed / Expected | Status |', '| --- | ---: | --- |']
    errors = []
    for name, (label, expected) in MODELS.items():
        measurements = rows[name]
        count, total, case = measurements[0] if len(measurements) == 1 else ('', '', '')
        ok = (results.get(name) == 'pass' and count == total == str(expected) and case == 'done')
        if not ok:
            status = {'fail': 'Failed', 'skip': 'Skipped', 'pass': 'Inconsistent measurements'}.get(results.get(name), 'Incomplete')
            reason = reasons.get(name, 'Check the test logs and measurement counts.')
            location = f' <code>{case}</code>' if case and case != 'done' else ''
            errors.append(f'- `{name}`{location} <code>{escape(reason)}</code>')
        else:
            status = 'Passed'
        completed = f'{int(count):,}' if count else 'Not measured'
        lines.append(f'| {label} | {completed} / {expected:,} | {status} |')
    lines += ['', 'The first three rows count synthetic image scans, including different layer arrangements '
                  'that produce the same final state. The final row tests the verifier and does not count as scans.',
              'The Go implementation is compared with the checked-in expectations. The verifier job checks their '
              'regeneration with Lean. These tests do not measure detection rates on real images.']
    if errors:
        lines += ['', '### Checks requiring attention', '', *errors]
    return '\n'.join(lines), not errors


if __name__ == '__main__':
    with open(sys.argv[1], encoding='utf-8') as stream:
        report, complete = summary(map(json.loads, stream))
    print(report)
    sys.exit(0 if complete else 1)
