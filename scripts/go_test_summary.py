"""Report Go test costs and skips separately from the graph assertion counts."""
from collections import Counter
from html import escape
import json
import sys


def summary(events):
    elapsed = []
    counts = Counter()
    skipped = []
    last_message = {}
    for event in events:
        name, action = event.get('Test'), event['Action']
        if not name:
            continue
        identifier = event['Package'].removeprefix('github.com/Pirikara/Ravel/') + '/' + name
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
    yield '## Goテストの実行状況'
    yield ''
    yield f"親テスト単位で成功 {counts['pass']}、失敗 {counts['fail']}、スキップ {counts['skip']}。"
    yield '所要時間の上位5件です。子テストの時間を含みます。'
    yield ''
    for seconds, name in sorted(elapsed, reverse=True)[:5]:
        yield f'- {seconds:.2f}秒 `{name}`'
    if skipped:
        yield ''
        yield f'<details><summary>スキップしたテスト（子テストを含む {len(skipped)}件）</summary>'
        yield ''
        for name, message in sorted(skipped)[:50]:
            yield f'- <code>{escape(name)}</code> <code>{escape(message)}</code>'
        if len(skipped) > 50:
            yield '先頭50件のみ表示しています。'
        yield ''
        yield '</details>'


if __name__ == '__main__':
    with open(sys.argv[1]) as stream:
        print('\n'.join(summary(map(json.loads, stream))))
