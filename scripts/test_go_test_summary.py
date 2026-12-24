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
