"""Report Go test costs and skips separately from the graph assertion counts."""
from collections import Counter
from html import escape
import json
import sys


def summary(events):
    elapsed = []
    counts = Counter()
    skipped = []
    image_pairs = 0
    image_mutations = Counter()
    last_message = {}
    for event in events:
        name, action = event.get('Test'), event['Action']
        if not name:
            continue
        identifier = event['Package'].removeprefix('github.com/Pirikara/Ravel/') + '/' + name
        if identifier.startswith('integration/TestOCI'):
            if action == 'output' and event['Output'].rstrip().endswith(': OCI export pair verified'):
                image_pairs += 1
            if (name.startswith('TestOCIExportOccurrencePreservation/') and name.count('/') == 2
                    and action in ('pass', 'fail', 'skip')):
                image_mutations[action] += 1
        if action == 'output' and event.get('OutputType') != 'frame':
            last_message[identifier] = event['Output'].strip()[:240]
        if action not in ('pass', 'fail', 'skip'):
            continue
        message = last_message.pop(identifier, '')
        if action == 'skip':
            skipped.append((identifier, message))
        if '/' not in name:
            counts[action] += 1
            elapsed.append((event['Elapsed'], identifier))
    if image_pairs or image_mutations:
        yield '## Exports from OCI images'
        yield ''
        yield (f'- Inputs that passed comparison with Ravel JSON and loss-count checks '
               f'in both CycloneDX and SPDX: {image_pairs}.')
        yield '- Different input formats for the same image count separately. The counts do not measure scan accuracy.'
        yield (f"- Checks with injected export faults: {image_mutations['pass']} passed, "
               f"{image_mutations['fail']} failed, {image_mutations['skip']} skipped.")
        yield ''
    yield '## Go test results'
    yield ''
    yield f"Top-level tests: {counts['pass']} passed, {counts['fail']} failed, {counts['skip']} skipped."
    yield 'Five slowest tests, including time spent in subtests:'
    yield ''
    for seconds, name in sorted(elapsed, reverse=True)[:5]:
        yield f'- {seconds:.2f} s `{name}`'
    if skipped:
        yield ''
        yield f'<details><summary>Skipped tests and subtests ({len(skipped)})</summary>'
        yield ''
        for name, message in sorted(skipped)[:50]:
            yield f'- <code>{escape(name)}</code> <code>{escape(message)}</code>'
        if len(skipped) > 50:
            yield 'Showing the first 50 entries.'
        yield ''
        yield '</details>'


if __name__ == '__main__':
    with open(sys.argv[1]) as stream:
        print('\n'.join(summary(map(json.loads, stream))))
