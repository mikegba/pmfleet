"""Unit tests for pmfleet TDigest streaming quantiles, CohortBitmapIndex, and uint64 SLI bitmasks."""

from __future__ import annotations

import unittest

from pmfleet.sketches import (
    CohortBitmapIndex,
    TDigest,
    classify_distribution_shape,
    popcnt_64,
    push_minute_bit,
)


class TestSketchesAndBitmaps(unittest.TestCase):
    def test_tdigest_exact_and_merged_quantiles(self) -> None:
        td1 = TDigest(compression=80.0, exact_threshold=64)
        td2 = TDigest(compression=80.0, exact_threshold=64)
        for i in range(1, 501):
            td1.add(float(i))
        for i in range(501, 1001):
            td2.add(float(i))

        td1.merge(td2)
        summary = td1.summary_percentiles(ceiling=950.0)
        self.assertEqual(summary["count"], 1000)
        self.assertEqual(summary["min"], 1.0)
        self.assertEqual(summary["max"], 1000.0)
        self.assertAlmostEqual(float(summary["p50"]), 500.5, delta=15.0)  # type: ignore[arg-type]
        self.assertAlmostEqual(float(summary["p95"]), 950.0, delta=15.0)  # type: ignore[arg-type]
        self.assertAlmostEqual(float(summary["p99"]), 990.0, delta=10.0)  # type: ignore[arg-type]
        self.assertGreater(int(summary["overflow_count"]), 30)  # type: ignore[arg-type]

        # Serialization round-trip
        restored = TDigest.from_dict(td1.to_dict())
        self.assertAlmostEqual(restored.quantile(0.99) or 0.0, td1.quantile(0.99) or 0.0, delta=2.0)

    def test_cohort_bitmap_index_fast_intersection(self) -> None:
        idx = CohortBitmapIndex()
        idx.assign_host("h1", {"os": "windows", "role": "sql-prod", "az": "use1-az1"})
        idx.assign_host("h2", {"os": "windows", "role": "sql-prod", "az": "use1-az2"})
        idx.assign_host("h3", {"os": "linux", "role": "k8s-worker", "az": "use1-az2"})
        idx.assign_host("h4", {"os": "darwin", "role": "macos-ci", "az": "usw2-az1"})

        m_win = idx.query_bitmap({"os": "windows"})
        self.assertEqual(idx.bitmap_to_hosts(m_win), ["h1", "h2"])

        m_win_az2 = idx.query_bitmap({"os": "windows", "az": "use1-az2"})
        self.assertEqual(idx.bitmap_to_hosts(m_win_az2), ["h2"])

        idx.set_dynamic_tag("h2", "slo_state", "bad", ["good", "bad"])
        self.assertEqual(idx.count_tag("slo_state", "bad"), 1)

    def test_uint64_minute_bitmap_and_shape_classifier(self) -> None:
        bm = 0
        for flag in [True, False, True, True, False]:
            bm = push_minute_bit(bm, flag)
        self.assertEqual(popcnt_64(bm, 5), 3)

        self.assertEqual(classify_distribution_shape(3.0, 85.0, baseline_p50=2.5, threshold=50.0), "TAIL OUTLIER SKEW")
        self.assertEqual(classify_distribution_shape(35.0, 90.0, baseline_p50=2.5, threshold=50.0), "SYSTEMIC SHIFT")
        self.assertEqual(classify_distribution_shape(2.0, 12.0, baseline_p50=2.5, threshold=50.0), "NOMINAL")


if __name__ == "__main__":
    unittest.main()
