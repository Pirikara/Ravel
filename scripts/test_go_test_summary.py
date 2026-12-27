import unittest

from go_test_summary import summary


class GoSummaryTests(unittest.TestCase):
    def test_skips_and_costs_are_scoped_to_package_and_test(self):
        events = [
            dict(Package='a', Test='TestA/sub', Action='output', Output='requires <tool>'),
            dict(Package='b', Test='TestA/sub', Action='output', Output='unrelated'),
            dict(Package='a', Test='TestA/sub', Action='output', OutputType='frame', Output='--- SKIP'),
            dict(Package='a', Test='TestA/sub', Action='skip', Elapsed=0),
            dict(Package='a', Test='TestA', Action='pass', Elapsed=1.5),
            dict(Package='a', Test='TestB', Action='fail', Elapsed=2),
            dict(Package='a', Action='fail', Elapsed=5),
        ]
        text = '\n'.join(summary(events))
        self.assertIn('成功 1、失敗 1、スキップ 0', text)
        self.assertIn('子テストを含む 1件', text)
        self.assertIn('requires &lt;tool&gt;', text)
        self.assertNotIn('unrelated', text)
        self.assertLess(text.index('2.00秒'), text.index('1.50秒'))

    def test_image_export_pairs_and_mutations_are_separate(self):
        base = dict(Package='github.com/Pirikara/Ravel/integration', Test='TestOCIExportOccurrencePreservation')
        events = [
            dict(base, Action='output', Output='    sample.go:42: OCI export pair verified\n'),
            dict(base, Action='pass', Elapsed=0),
            dict(base, Action='pass', Test=base['Test'] + '/spdx-json'),
            dict(base, Action='pass', Test=base['Test'] + '/spdx-json/swap'),
            dict(base, Action='fail', Test=base['Test'] + '/cyclonedx-json/digest'),
            dict(base, Action='skip', Test=base['Test'] + '/cyclonedx-json/target'),
            dict(base, Action='output', Package='other', Output='sample.go:42: OCI export pair verified'),
        ]
        text = '\n'.join(summary(events))
        self.assertIn('入力は 1 件', text)
        self.assertIn('成功 1 件、失敗 1 件、スキップ 1 件', text)
