"""Unit tests for Track 3: Centralized CISA KEV Catalog Sync & Darwin Plane C Posture."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.kev_catalog import (
    CISA_KEV_URL,
    MAX_DOWNLOAD_BYTES,
    load_kev_catalog,
    match_kev_cves,
    sync_cisa_kev_catalog,
)


class TestKevCatalogAndDarwinPosture(unittest.TestCase):
    def test_sync_rejects_non_allowlisted_url_and_oversized_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "kev.json"
            with self.assertRaises(ValueError):
                sync_cisa_kev_catalog(cache, url="https://evil.example/kev.json")

            with self.assertRaises(ValueError):
                sync_cisa_kev_catalog(
                    cache,
                    fetcher=lambda _u, _t: b"x" * (MAX_DOWNLOAD_BYTES + 1),
                )

    def test_sync_compiles_compact_index_and_retries_windows_permission_error(self) -> None:
        sample = {
            "catalogVersion": "2026.12.21",
            "dateReleased": "2026-12-21T00:00:00Z",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-1111",
                    "vendorProject": "Microsoft",
                    "product": "Windows Kernel",
                    "dueDate": "2026-12-28",
                },
                {
                    "cveID": "CVE-2025-4444",
                    "vendorProject": "Linux",
                    "product": "Netfilter",
                    "dueDate": "2025-06-01",
                },
            ],
        }
        raw = json.dumps(sample).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "kev.json"
            real_replace = os.replace
            attempts = {"n": 0}

            def flaky_replace(src, dst):
                attempts["n"] += 1
                if attempts["n"] <= 2:
                    raise PermissionError("Simulated Windows AV lock")
                return real_replace(src, dst)

            with patch("pmfleet.kev_catalog.os.replace", side_effect=flaky_replace):
                idx = sync_cisa_kev_catalog(cache, fetcher=lambda _u, _t: raw)

            self.assertEqual(attempts["n"], 3)
            self.assertEqual(idx["count"], 2)
            loaded = load_kev_catalog(cache)
            self.assertEqual(loaded["count"], 2)
            self.assertEqual(
                match_kev_cves(["cve-2026-1111", "CVE-2099-0000"], loaded),
                ["CVE-2026-1111"],
            )

    def test_fleet_collector_centralized_kev_enrichment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            coll = FleetTelemetryCollector(state_file=Path(tmp) / "culprits.db")
            try:
                coll.kev_catalog = {
                    "schema": "pmfleet.kev_index.v1",
                    "count": 1,
                    "cves": {"CVE-2026-7777": {"vendor": "Test", "product": "Kernel", "due": "2026-12-30"}},
                }
                ok, _ = coll.ingest_edge_heartbeat(
                    "kev-central-host",
                    machine_id="mid-kev-1",
                    hostname="kev-central-host.internal",
                    os_kind="linux",
                    boot_id="boot-1",
                    metrics={"cpu.busy_pct": 12.0},
                    slis={"SLI-A4": True},
                    provenance={"psi": "measured: /proc/pressure"},
                    posture={
                        "lenses": {"software": "Current", "patch": "Patched"},
                        "patch": {"reported_cves": ["CVE-2026-7777", "CVE-2026-0001"]},
                    },
                )
                self.assertTrue(ok)
                rec = coll.get_host_snapshot("kev-central-host")
                assert rec is not None
                self.assertEqual(rec.kev_cves, ["CVE-2026-7777"])
                self.assertEqual(rec.lens3_patch, "Critically exposed")
            finally:
                coll.close()

    def test_darwin_posture_envelope_ingest_and_lifecycle_classification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            coll = FleetTelemetryCollector(state_file=Path(tmp) / "culprits.db", seed_demo_fleet=False)
            try:
                for hid, sw_state in (("mac-15", "Current"), ("mac-14", "Lagging"), ("mac-13", "End of life")):
                    ok, _ = coll.ingest_edge_heartbeat(
                        hid,
                        machine_id=f"uuid-{hid}",
                        hostname=f"{hid}.corp",
                        os_kind="darwin",
                        boot_id="boot-1",
                        metrics={"cpu.busy_pct": 10.0, "mem.avail_pct": 60.0},
                        slis={"SLI-A4": True, "SLI-A5": True, "SLI-A6": True, "SLI-A7": None},
                        provenance={"psi": "synthesized: MODELLED"},
                        posture={
                            "schema": "pmhost.plane_c.v1",
                            "lenses": {
                                "software": sw_state,
                                "patch": "Patched",
                                "config": "Sound",
                                "security": "Hardened",
                                "observability": "Partial",
                            },
                        },
                    )
                    self.assertTrue(ok)
                    rec = coll.get_host_snapshot(hid)
                    assert rec is not None
                    self.assertEqual(rec.lens2_software, sw_state)
            finally:
                coll.close()


if __name__ == "__main__":
    unittest.main()
