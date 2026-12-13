import unittest

from advisory_observations import summarize


def sample(source, timestamp=None, finding_id="CVE-example"):
    evidence = {"source": source, "id": "GHSA-example", "publishedAt": "2026-12-01T00:00:00Z"}
    if timestamp:
        evidence["observedAt"] = timestamp
    return {"inventoryDigest": "sha256:test", "findings": [
        {"componentId": "package", "id": finding_id, "evidence": [evidence]}
    ]}


class TestAdvisoryObservations(unittest.TestCase):
    def test_first_successful_observation_per_source(self):
        direct = sample("github-repository", "2026-12-02T12:00:00Z", "GHSA-example")
        osv = sample("osv", "2026-12-03T00:00:00Z")
        later = sample("github-repository", "2026-12-03T12:00:00Z")
        report = summarize([osv, later, direct, direct, sample("osv")])
        self.assertEqual(report["untimedEvidenceRows"], 1)
        repo, osv_row = report["observations"]
        self.assertEqual(repo["firstObservedAt"], "2026-12-02T12:00:00Z")
        self.assertEqual(repo["findingIds"], ["CVE-example", "GHSA-example"])
        self.assertEqual(osv_row["firstObservedAt"], "2026-12-03T00:00:00Z")
        self.assertEqual(repo["reportedPublicationTimes"], ["2026-12-01T00:00:00Z"])

    def test_distinct_inventories_rejected(self):
        report = sample("osv")
        with self.assertRaises(ValueError):
            summarize([report, dict(report, inventoryDigest="other")])
