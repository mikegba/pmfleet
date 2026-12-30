"""Unit tests for pmfleet.apfs_utils and retirement of legacy darwin_collector stub."""

from __future__ import annotations

import unittest

import pmfleet
from pmfleet.apfs_utils import (
    deduplicate_apfs_mounts,
    filter_and_deduplicate_darwin_mounts,
    is_darwin_pseudo_or_snapshot_mount,
)


class TestPmfleetApfsUtils(unittest.TestCase):
    def test_version_bumped_and_legacy_stub_retired(self) -> None:
        self.assertEqual(pmfleet.__version__, "0.4.0")
        self.assertFalse(hasattr(pmfleet, "DarwinHostTelemetryCollector"))
        self.assertTrue(hasattr(pmfleet, "deduplicate_apfs_mounts"))
        self.assertTrue(hasattr(pmfleet, "filter_and_deduplicate_darwin_mounts"))

    def test_filters_pseudo_and_time_machine_snapshots(self) -> None:
        self.assertTrue(is_darwin_pseudo_or_snapshot_mount("/dev", "devfs"))
        self.assertTrue(is_darwin_pseudo_or_snapshot_mount("/Volumes/com.apple.TimeMachine.localsnapshots/1", "apfs"))
        self.assertTrue(is_darwin_pseudo_or_snapshot_mount("/System/Volumes/VM", "apfs"))
        self.assertFalse(is_darwin_pseudo_or_snapshot_mount("/", "apfs"))
        self.assertFalse(is_darwin_pseudo_or_snapshot_mount("/System/Volumes/Data", "apfs"))

    def test_apfs_container_dedup_keeps_max_pct_and_distinct_non_apfs_drives(self) -> None:
        cap = 500 * 1024**3
        avail = 200 * 1024**3
        mounts = [
            {"mount": "/", "device": "/dev/disk3s1s1", "fs_type": "apfs", "total_bytes": cap, "avail_bytes": avail, "pct": 45.0, "used_gb": 225.0},
            {"mount": "/System/Volumes/Data", "device": "/dev/disk3s5", "fs_type": "apfs", "total_bytes": cap, "avail_bytes": avail - 10 * 1024**2, "pct": 60.0, "used_gb": 300.0},
            {"mount": "/Volumes/ExtA", "device": "/dev/disk4s1", "fs_type": "exfat", "total_bytes": cap, "avail_bytes": avail, "pct": 20.0, "used_gb": 100.0},
            {"mount": "/Volumes/ExtB", "device": "/dev/disk5s1", "fs_type": "exfat", "total_bytes": cap, "avail_bytes": avail, "pct": 25.0, "used_gb": 125.0},
        ]
        out = filter_and_deduplicate_darwin_mounts(mounts)
        self.assertEqual([m["mount"] for m in out], ["/", "/Volumes/ExtA", "/Volumes/ExtB"])
        self.assertEqual(out[0]["pct"], 60.0)
        self.assertEqual(out[0]["used_gb"], 300.0)

        # Direct call preserves single canonical root
        d2 = deduplicate_apfs_mounts(mounts[:2])
        self.assertEqual(len(d2), 1)
        self.assertEqual(d2[0]["mount"], "/")


if __name__ == "__main__":
    unittest.main()
