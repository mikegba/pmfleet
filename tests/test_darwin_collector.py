"""Unit tests for macOS (darwin_collector.py) XNU VM Compressor math, modelled PSI synthesis,
and APFS shared container deduplication.
"""

from __future__ import annotations

import unittest

from pmfleet.darwin_collector import (
    DarwinHostTelemetryCollector,
    VM_PRESSURE_CRITICAL,
    VM_PRESSURE_NORMAL,
    VmStatistics64,
    compute_darwin_usable_memory,
    deduplicate_apfs_mounts,
    synthesize_darwin_psi,
)


class TestDarwinCollector(unittest.TestCase):
    def test_xnu_vm_compressor_and_usable_memory_math(self) -> None:
        page_size = 16384  # Apple Silicon 16 KB pages
        total_bytes = 32 * (1024**3)
        vm = VmStatistics64(
            free_count=100_000,
            inactive_count=200_000,
            purgeable_count=50_000,
            speculative_count=50_000,
            wire_count=150_000,
            compressor_page_count=100_000,
            total_uncompressed_pages_in_compressor=250_000,
        )
        res = compute_darwin_usable_memory(vm, page_size, total_bytes)
        # 400,000 reclaimable pages * 16384 = 6.1035 GiB out of 32 GiB = 19.07%
        self.assertAlmostEqual(res["avail_pct"], 19.07, delta=0.2)
        self.assertAlmostEqual(res["compression_ratio"], 2.5, delta=0.05)

    def test_darwin_modelled_psi_and_apfs_deduplication(self) -> None:
        psi_norm = synthesize_darwin_psi(
            vm_pressure_level=VM_PRESSURE_NORMAL,
            swapins_per_s=0.0,
            decompressions_per_s=2.0,
            runq_per_core=0.5,
            disk_await_ms=1.5,
        )
        psi_crit = synthesize_darwin_psi(
            vm_pressure_level=VM_PRESSURE_CRITICAL,
            swapins_per_s=20.0,
            decompressions_per_s=100.0,
            runq_per_core=2.5,
            disk_await_ms=40.0,
        )
        self.assertLess(psi_norm["memory.full"], 5.0)
        self.assertGreater(psi_crit["memory.full"], 45.0)

        mounts = [
            {"mount": "/", "total_bytes": 500_000_000_000, "avail_bytes": 200_000_000_000},
            {"mount": "/System/Volumes/Data", "total_bytes": 500_000_000_000, "avail_bytes": 200_000_000_000},
            {"mount": "/Volumes/ExternalNVMe", "total_bytes": 1_000_000_000_000, "avail_bytes": 800_000_000_000},
        ]
        deduped = deduplicate_apfs_mounts(mounts)
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0]["mount"], "/")

        collector = DarwinHostTelemetryCollector()
        snap = collector.collect_sample()
        self.assertEqual(snap["platform"]["os"], "darwin")  # type: ignore[index]
        self.assertFalse(snap["platform"]["psi_native"])  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
