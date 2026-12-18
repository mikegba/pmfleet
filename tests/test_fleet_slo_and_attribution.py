"""Unit tests for Fleet Good-Minute SLI/SLO Accounting, Anti-Deception Contracts F1–F10,
Common-Factor Cohort Attribution (F-SLI-B4), Directional TCP Topology, and Six-Lens Holistic Verdict.
"""

from __future__ import annotations

import time
import unittest

from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.registry import FleetRegistry, HostInventoryRecord


class TestFleetSloAndAttribution(unittest.TestCase):
    def test_dark_host_accounting_and_quorum_interlock_contracts(self) -> None:
        reg = FleetRegistry()
        now = time.time()

        # 3 fresh healthy, 1 stale (>30s), 1 dark (>300s), 1 in planned maintenance
        for i in range(1, 4):
            h = HostInventoryRecord(f"h{i}", f"h{i}.internal", "linux", f"m{i}", last_sample_ts=now - 5.0)
            h.latest_metrics = {"cpu.busy_pct": 20.0}
            h.latest_slis = {"SLI-A4": True}
            reg.register_host(h)

        h_stale = HostInventoryRecord("h4", "h4.internal", "linux", "m4", last_sample_ts=now - 45.0)
        reg.register_host(h_stale)

        h_dark = HostInventoryRecord("h5", "h5.internal", "windows", "m5", last_sample_ts=now - 600.0)
        reg.register_host(h_dark)

        h_maint = HostInventoryRecord(
            "h6", "h6.internal", "windows", "m6", maintenance_until=now + 3600.0, last_sample_ts=None
        )
        reg.register_host(h_maint)

        acct = reg.evaluate_cohort_accounting(now=now)
        self.assertEqual(acct["n_expected"], 6)
        self.assertEqual(acct["n_maintenance"], 1)
        self.assertEqual(acct["n_active_expected"], 5)
        self.assertEqual(acct["n_healthy"], 3)
        self.assertEqual(acct["n_stale"], 1)
        self.assertEqual(acct["n_dark_unexpected"], 1)
        # 3 of 5 active reporting = 60% < 80% quorum -> Quorum Interlock trips (Contract F5)
        self.assertFalse(acct["quorum_ok"])
        self.assertEqual(acct["cohort_severity"], "UNKNOWN")

    def test_six_lens_holistic_verdict_and_adjustment_rules(self) -> None:
        now = time.time()
        h = HostInventoryRecord("h-eol", "h-eol.internal", "windows", "m-eol", last_sample_ts=now - 2.0)
        h.latest_metrics = {"cpu.busy_pct": 15.0}
        h.latest_slis = {"SLI-A4": True}
        # Lens 1 is Unimpaired, but Lens 2 Software Currency is End of life -> Verdict must be "At risk"
        h.lens1_impact = "Unimpaired"
        h.lens2_software = "End of life"
        v = h.holistic_verdict(now)
        self.assertEqual(v["verdict"], "At risk")

        # Adjustment Rule 2: Hazardous Lens 4 configuration amplifies Lens 1 Degraded -> Impaired ("Unhealthy")
        h.lens1_impact = "Degraded"
        h.lens4_config = "Hazardous"
        v2 = h.holistic_verdict(now)
        self.assertEqual(v2["verdict"], "Unhealthy")

        # Adjustment Rule 1: Duration counts when require_duration=True (<5 bad minutes downgrades Impaired -> Degraded/Watch)
        h_dur = HostInventoryRecord("h-dur", "h-dur.internal", "linux", "m-dur", last_sample_ts=now - 2.0, psi_native=True)
        h_dur.latest_metrics = {"cpu.busy_pct": 98.0}
        h_dur.latest_slis = {"SLI-A4": False}
        h_dur.lens1_impact = "Impaired"
        h_dur.consecutive_bad_minutes = 2
        self.assertEqual(h_dur.holistic_verdict(now, require_duration=True)["verdict"], "Watch")
        h_dur.consecutive_bad_minutes = 5
        self.assertEqual(h_dur.holistic_verdict(now, require_duration=True)["verdict"], "Unhealthy")

    def test_common_factor_cohort_attribution_and_scenarios(self) -> None:
        coll = FleetTelemetryCollector(history_len=30)
        try:
            # 1. Live mode: 1 isolated outlier -> ISOLATED_OUTLIERS
            snap_live = coll.view_fleet_snapshot(scenario="live")
            self.assertEqual(snap_live["attribution"]["classification"], "ISOLATED_OUTLIERS")  # type: ignore[index]

            # 2. Windows DPC cohort storm: correlated incident on fltmgr=csagent.sys
            snap_dpc = coll.view_fleet_snapshot(scenario="windows_dpc_cohort")
            self.assertEqual(snap_dpc["attribution"]["classification"], "CORRELATED_COHORT_INCIDENT")  # type: ignore[index]
            top_attr = snap_dpc["attribution"]["top_factors"][0]["attribute"]  # type: ignore[index]
            self.assertIn("csagent.sys", top_attr)

            # 3. Shared remote VIP overload: directional TCP topology identifies SHARED_DOWNSTREAM_VIP_OVERLOAD
            snap_vip = coll.view_fleet_snapshot(scenario="vip_retrans")
            self.assertEqual(
                snap_vip["tcp_topology"]["primary_verdict"],  # type: ignore[index]
                "SHARED_DOWNSTREAM_VIP_OVERLOAD",
            )
        finally:
            coll.close()


if __name__ == "__main__":
    unittest.main()
