"""Japanese summaries for the regular and expanded graph checks."""
import argparse
import json
from pathlib import Path

import check_graph_seeds

# Test names identify measurements, not predetermined success counts.
MODES = {
    'TestDependencyClosure-npm': 'npm', 'TestDependencyClosure-bun': 'Bun',
    'TestNodeLocks-pnpm': 'pnpm', 'TestNodeLocks-yarn-classic': 'Yarn Classic',
    'TestNodeLocks-yarn-berry': 'Yarn Berry', 'TestNodeLocks-deno': 'Deno',
    'TestPackageLocks-uv': 'uv', 'TestPackageLocks-poetry': 'Poetry',
    'TestPackageLocks-cargo': 'Cargo', 'TestPackageLocks-nuget': 'NuGet',
    'TestPackageLocks-composer': 'Composer', 'TestPackageLocks-bundler': 'Bundler',
    'TestMavenTree-maven': 'Maven', 'TestResolvedGraphModel': 'Gradle',
    'TestInstalledGraphs-dpkg': 'dpkg', 'TestInstalledGraphs-apk': 'APK',
    'TestInstalledGraphs-rpm': 'RPM', 'TestGoSelection': 'Go',
}

EDIT_LABELS = {
    'uv-script-root-loss': 'uvのスクリプトでパッケージを残したまま直接依存を落とす',
    'swift-git-suffix': 'SwiftPMで .git/ で終わる取得元のPURLを落とす',
    'nuget-unlinked-project': 'NuGetで子の宣言を親の復元結果と別々に出力する',
    'poetry-ignore-fork-ranges': 'Poetryで複数候補をバージョン範囲で絞り込まない',
    'poetry-trust-sole-range': 'Poetryで候補が1件なら範囲外でも依存先にする',
    'apk-ignore-fuzzy': 'Alpineで ~ 制約による依存を落とす',
    'pnpm-dev-scope': 'pnpmで開発用の区分を消す',
    'classic-dev-scope': 'Yarn Classicで開発用の区分を消す',
    'berry-parent-binding': 'Yarn Berryでパッチ対象の親を見落とす',
    'pnpm-record-location': 'pnpmで依存関係の記録位置を取り違える',
}
for manager in ('npm', 'bun'):
    label = 'Bun' if manager == 'bun' else manager
    EDIT_LABELS[manager+'-lost-edges'] = label+'でパッケージ間の依存を落とす'
    EDIT_LABELS[manager+'-direct-only'] = label+'で直接の依存先までしかたどらない'
    EDIT_LABELS[manager+'-silent-orphans'] = label+'でルートから到達できない部品の警告を消す'


def load_graphs(directory, *, expanded):
    def read(name):
        return json.loads((directory/(name+'.json')).read_text())

    expected = set(MODES) | {'TestExportOracle'}
    if {p.stem for p in directory.glob('Test*.json')} != expected:
        raise ValueError('incomplete or unknown graph test results')
    modes = {label: read(test) for test, label in MODES.items()}
    for label, row in modes.items():
        size = 4 if expanded and label != 'Go' else 3
        if row['packages'] != size or row['graphs'] <= 0:
            raise ValueError(f'unexpected graph measurement for {label}')
    export = read('TestExportOracle')
    if export['assignments'] <= 0 or export['orders'] != 2:
        raise ValueError('incomplete export measurement')
    result = {'modes': modes, 'export': export}
    if expanded:
        edits = read('edits')
        if sorted(edits) != sorted(name for name, *_ in check_graph_seeds.model_edits()):
            raise ValueError('missing or duplicate generated graph edit')
        result['detected_edits'] = edits
    return result


def graph_rows(graphs):
    total = sum(row['graphs'] for row in graphs['modes'].values())
    modes = len(graphs['modes'])
    assignments = graphs['export']['assignments']
    lines = [
        f'| 部品と依存関係の抽出 | **{total:,}件すべて合格** | {modes}種類の解析方法で部品と依存先を照合 |',
        f'| CycloneDX・SPDXへの変換 | **{assignments:,}通りすべて合格** | 同じ依存先に複数の宣言がある場合も、正順・逆順で両形式を照合 |',
    ]
    if 'detected_edits' in graphs:
        lines.append(f"| 生成テストの検出力 | **{len(graphs['detected_edits'])}種類すべて検出** | "
                     "意図的に誤りを入れ、想定した検査で失敗することを確認 |")
    return lines


def graph_details(graphs):
    lines = ['', '<details>', '<summary>解析方法別の内訳と件数の読み方</summary>', '',
             '同じ依存構造でも、入力形式が異なれば別の入力として数えます。'
             '部品数はルートを除いた数です。', '',
             '| 解析方法 | 部品数 | 合格した入力数 |', '| --- | ---: | ---: |']
    for label, row in graphs['modes'].items():
        lines.append(f"| {label} | {row['packages']} | {row['graphs']:,} |")
    n = graphs['export']['assignments']
    orders = graphs['export']['orders']
    return lines + ['', f'出力専用の検査は {n:,} 通り × {orders} 順序 × 2 形式で計 {n*orders*2:,} 出力です。'
                    '条件付きの関係は依存元・依存先・種類・条件を注記として保持し、'
                    '無条件の宣言が複数あっても同じ依存先は一度だけ出します。', '', '</details>']


def regular_report(graphs, tables):
    def entries(name):
        _, body = (tables/(name+'.hex')).read_text().split('\n', 1)
        return len(''.join(body.split()))

    reach = entries('reach3') + entries('reach4')
    export = entries('export2')
    if export != graphs['export']['assignments']:
        raise ValueError('unexpected export table size')
    return ['## SBOMの検証結果（通常CI）', '',
            '**依存関係の抽出と出力変換の検査に合格しました。**', '',
            '| 検査 | 結果 | 確認したこと |', '| --- | --- | --- |',
            f'| 保存済みの正解表 | Go テストで使用 | 到達判定 {reach:,} 通り、出力判定 {export:,} 通り。Lean による再生成と照合は verifier ジョブで確認 |',
            *graph_rows(graphs), '',
            '通常CIの依存グラフ検査では3部品の入力を使います。'
            '4部品の入力と意図的な誤りの検出力は、[ローカルで検査できます]('
            'https://github.com/Pirikara/Ravel/blob/main/docs/benchmarks/effectiveness.md#graph-checks-and-selection)。',
            *graph_details(graphs)]


def mutation_overview(mutation, graphs=None):
    if mutation['state'] != 'completed':
        return ['**今回はツール間比較のみです。** 意図的な変更を検出できるかは未検証です。', '']
    total = mutation['operators']
    detected = mutation['detected']
    diagnostics = mutation['with_diagnostics']
    combined = mutation['combined_detected']
    missed = [f['id'] for f in mutation['faults'] if not f['detected_by']]
    lines = ['## SBOMの検証結果（拡張）' if graphs else '## 共有ベンチマークの検証結果', '',
             '**変更前のRavelは今回の対象入力すべてで期待どおりに動作しました。**', '']
    if missing := mutation['missing_required_detections']:
        lines += ['**回帰検査に失敗しました。共有ベンチマークで次の必須項目の検出を確認できませんでした。**',
                  '', ', '.join(f'`{name}`' for name in missing), '']
    if missed:
        lines.append(f'**共有ベンチマークで見逃した変更は{len(missed)}種類です。**')
        for name in missed:
            extra = '同じ変更を生成テストでは検出しました。' if graphs and name in graphs['detected_edits'] else ''
            lines.append(f'- {EDIT_LABELS.get(name, name)}（`{name}`）。{extra}')
    elif not missing:
        lines.append(f'**評価対象別の正解、診断、入力全体の部品一覧を照合し、試した {total} 種類の変更をすべて検出できました。**')
    lines += ['', 'テストの検出力を調べるため、Ravelのコードに意図的に誤りを入れました。'
              '「検出」は、その変更でテストが想定どおり失敗したことを示します。', '',
              '| 検査 | 結果 | 確認したこと |', '| --- | --- | --- |']
    if graphs:
        lines += graph_rows(graphs)
    lines += [f"| 誤りを入れる前のRavel | **{mutation['baseline_cases']:,}件すべて合格** | 共有ベンチマークのうち今回の変更に関係する入力のみ |",
              f'| 評価対象別の正解と照合 | **{detected} / {total} 種類を検出** | 誤りを1種類ずつ入れ、正解との差を検出 |',
              f'| 同じ変更に診断の照合を追加 | **{diagnostics} / {total} 種類を検出** | '
              f'依存関係と到達不能の警告を照合し、さらに {diagnostics-detected} 種類を検出 |',
              f'| 入力全体の名前・版の照合を追加 | **{combined} / {total} 種類を検出** | '
              f'宣言と復元結果をまとめて照合し、さらに {combined-diagnostics} 種類を検出 |', '']
    if graphs:
        shared = {f['id'] for f in mutation['faults']}
        generated = set(graphs['detected_edits'])
        lines += [f'生成テストと共有ベンチマークで共通の変更は{len(generated & shared)}種類、'
                  f'重複を除いた変更IDは{len(generated | shared)}種類です。', '']
        lines += ['生成テストは依存関係の組み合わせから入力を作ります。共有ベンチマークは固定の入力を使います。試した変更の範囲も異なります。'
                  '診断と入力全体の照合は同じ変更への累積結果です。', *graph_details(graphs), '']
    lines += ['**未評価**　実プロジェクトや公開イメージ全体での検出精度は、今回の検査範囲外です。', '']
    return lines


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    tables = Path(__file__).parent/'graphmodel'/'testdata'
    print('\n'.join(regular_report(load_graphs(parser.parse_args().directory, expanded=False), tables)))
