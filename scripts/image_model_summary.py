"""Validate OCI model measurements from the same Go run used by CI."""
from html import escape
import json
import re
import sys

MODELS = {
    'TestOCIModelLayers': ('最終レイヤー・依存先・両形式への出力', 4**6 * 3),
    'TestOCIModelOwnership': ('ランタイム・ファイル所有・JAR・CPU選択', 3**4 * 2 * 4 * 2),
    'TestOCIModelSources': ('配置別の取得元と両形式への記録', 3**6),
    'TestOCIModelControls': ('検証器が検出した意図的な誤り', 12),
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

    lines = ['## OCIイメージのモデル検証', '',
             '| 検査項目 | 成功 / 予定 | 判定 |', '| --- | ---: | --- |']
    errors = []
    for name, (label, expected) in MODELS.items():
        measurements = rows[name]
        count, total, case = measurements[0] if len(measurements) == 1 else ('', '', '')
        ok = (results.get(name) == 'pass' and count == total == str(expected) and case == 'done')
        if not ok:
            status = {'fail': '失敗', 'skip': 'スキップ', 'pass': '計測不整合'}.get(results.get(name), '未完了')
            reason = reasons.get(name, '実行ログと計測件数を確認してください。')
            location = f' <code>{case}</code>' if case and case != 'done' else ''
            errors.append(f'- `{name}`{location} <code>{escape(reason)}</code>')
        else:
            status = '合格'
        completed = f'{int(count):,}' if count else '未計測'
        lines.append(f'| {label} | {completed} / {expected:,} | {status} |')
    lines += ['', '最初の3行は人工イメージの走査回数です。同じ最終状態を異なる層構成でも検証します。'
                  '最後の行は検証器のテストで、走査回数に含めません。',
              'Go 実装を保存済みの期待値と照合します。Lean による再生成は verifier ジョブで確認します。実イメージの検出率は測定していません。']
    if errors:
        lines += ['', '### 確認が必要な検査', '', *errors]
    return '\n'.join(lines), not errors


if __name__ == '__main__':
    with open(sys.argv[1], encoding='utf-8') as stream:
        report, complete = summary(map(json.loads, stream))
    print(report)
    sys.exit(0 if complete else 1)
