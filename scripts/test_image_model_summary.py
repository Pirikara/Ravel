import unittest

from image_model_summary import MODELS, summary


def events():
    for name, (_, count) in MODELS.items():
        base = dict(Test=name, Package='github.com/Pirikara/Ravel/integration')
        yield dict(base, Action='output', Output=f'file.go:12: OCI_MODEL completed={count} total={count} case=done\n')
        yield dict(base, Action='pass')


class ImageModelSummaryTests(unittest.TestCase):
    def test_complete(self):
        report, complete = summary(events())
        self.assertTrue(complete)
        self.assertIn('12,288 / 12,288', report)
        self.assertIn('12 / 12', report)

    def test_missing_or_inconsistent_measurements_fail(self):
        good = list(events())
        for replacement in [[], good[:1]*2, [dict(good[0], Package='another')],
                            [dict(good[0], Output='OCI_MODEL completed=2 total=2 case=done')]]:
            self.assertFalse(summary(replacement + good[1:])[1])
        for action in ['fail', 'skip']:
            self.assertFalse(summary([good[0], dict(good[1], Action=action), *good[2:]])[1])

    def test_first_failed_case_is_visible(self):
        rows = list(events())
        rows[0]['Output'] = 'oci_model_test.go:23: OCI_MODEL completed=2 total=12288 case=layered/2'
        rows[1]['Action'] = 'fail'
        rows.insert(0, dict(rows[0], Output='oci_model_test.go:31: OCI model layered/2: missing <path>'))
        report, complete = summary(rows)
        self.assertFalse(complete)
        self.assertIn('2 / 12,288', report)
        self.assertIn('layered/2', report)
        self.assertIn('missing &lt;path&gt;', report)
