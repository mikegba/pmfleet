"""Integration & 1,000-host sleeping-Mac stress tests for pmfleet PmcdFleetPoller Darwin parity."""

from __future__ import annotations

import json
import time
import unittest
import urllib.request
from typing import Any, Dict

from pmfleet.fleet_collector import FLEET_METRIC_CATALOG, FleetTelemetryCollector
from pmfleet.pmcd_fleet_poller import PmcdFleetPoller, PmcdTargetSpec
from tests.mock_pmproxy_darwin import MockDarwinPmproxyServer


def _post_sim(base_url: str, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=2.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


class TestDarwinPmcdPoller(unittest.TestCase):
    def test_fleet_metric_catalog_has_no_placeholder_darwin_pmids(self) -> None:
        for key, entry in FLEET_METRIC_CATALOG.items():
            self.assertNotIn("DARWIN:", entry["pmid"], f"Placeholder PMID left in {key}")
        self.assertIn("N/A on Mach", FLEET_METRIC_CATALOG["kernel.percpu.irq.max_pct"]["os_support"])

    def test_darwin_scenarios_and_tier2_culprit_capture(self) -> None:
        with MockDarwinPmproxyServer(scenario="stock_711_arm64") as srv:
            coll = FleetTelemetryCollector(seed_demo_fleet=False)
            spec = PmcdTargetSpec(
                host_id="mac-arm64-01",
                kind="pmcd_host",
                pmcd_host="mac-arm64-01.corp:44321",
                pmproxy_url=srv.base_url,
                role="laptop",
                az="syd-az1",
                rack="R01",
            )
            poller = PmcdFleetPoller(coll, [spec], timeout_sec=2.0)
            try:
                # Pre-registration must use os_kind="unknown" (never fabricated "linux")
                self.assertEqual(coll.registry.hosts["mac-arm64-01"].os_kind, "unknown")

                for _ in range(3):
                    _post_sim(srv.base_url, "/sim/tick", {"dt_sec": 1.0, "steps": 1})
                    res = poller.poll_once()
                    self.assertTrue(res["mac-arm64-01"][0])

                rec = coll.registry.hosts["mac-arm64-01"]
                self.assertEqual(rec.os_kind, "darwin")
                self.assertNotEqual(rec.machine_id, "localmachine")
                # Stock 7.1.1 TCP_STATS_GATED -> retrans_pct honestly None and SLI-A7 None
                self.assertIsNone(rec.latest_metrics["tcp.retrans_pct"])
                self.assertIsNone(rec.latest_slis["SLI-A7"])
                self.assertTrue(rec.latest_slis["SLI-A4"])
                self.assertTrue(rec.latest_slis["SLI-A5"])
                self.assertTrue(rec.latest_slis["SLI-A6"])

                # Switch scenario to pressure_storm and advance into critical phase (tick >= 5)
                _post_sim(srv.base_url, "/sim/scenario", {"name": "pressure_storm"})
                _post_sim(srv.base_url, "/sim/tick", {"dt_sec": 1.0, "steps": 6})
                poller.poll_once()
                _post_sim(srv.base_url, "/sim/tick", {"dt_sec": 1.0, "steps": 1})
                poller.poll_once()

                rec_storm = coll.registry.hosts["mac-arm64-01"]
                self.assertFalse(rec_storm.latest_slis["SLI-A5"])
                self.assertFalse(rec_storm.latest_slis["SLI-A6"])
                # Tier 2 culprit envelope must have been recorded into CulpritStore
                env = coll.culprit_store.get_host_envelope("mac-arm64-01")
                self.assertIsNotNone(env)
                self.assertGreater(len(env["top_processes"]), 0)  # type: ignore[index]
                self.assertGreater(len(env["top_sockets"]), 0)  # type: ignore[index]
            finally:
                poller.close()

    def test_1000_host_sleeping_laptop_backoff_and_lru_pool(self) -> None:
        """Verify 1,000 targets (500 sleeping/dark) respect backoff, in-flight dedup, and <=128 LRU client cap."""
        coll = FleetTelemetryCollector(seed_demo_fleet=False)
        specs = [
            PmcdTargetSpec(
                host_id=f"mac-lap-{i:04d}",
                kind="pmcd_host",
                pmcd_host=f"mac-lap-{i:04d}.corp:44321",
                pmproxy_url="http://127.0.0.1:1",
                role="laptop",
            )
            for i in range(1000)
        ]
        poller = PmcdFleetPoller(
            coll,
            specs,
            timeout_sec=0.3,
            max_workers=16,
            max_client_pool=64,
        )
        try:
            self.assertEqual(len(coll.registry.hosts), 1000)
            self.assertTrue(all(r.os_kind == "unknown" for r in coll.registry.hosts.values()))

            # Simulate 500 sleeping laptops already in dark backoff window
            now_m = time.monotonic()
            for i in range(500):
                poller._backoff_until[f"mac-lap-{i:04d}"] = now_m + 60.0
            # Simulate 50 hosts currently in flight
            for i in range(500, 550):
                poller._in_flight.add(f"mac-lap-{i:04d}")

            # Verify LRU pool never exceeds max_client_pool (64) even when accessing 200 targets
            for i in range(200):
                poller._get_client(specs[i])
            self.assertLessEqual(len(poller._clients), 64)

            # Restrict poll_once targets to the 550 backed-off / in-flight ones -> instant return, 0 network calls!
            poller.targets = specs[:550]
            t0 = time.monotonic()
            res = poller.poll_once()
            dt = time.monotonic() - t0
            self.assertLess(dt, 0.5)
            self.assertEqual(sum(1 for _, msg in res.values() if msg == "dark_backoff"), 500)
            self.assertEqual(sum(1 for _, msg in res.values() if msg == "in_flight"), 50)
        finally:
            poller.close()


if __name__ == "__main__":
    unittest.main()
