"""Unit tests for Fleet Good-Minute SLI/SLO Accounting, Anti-Deception Contracts F1–F10,
Common-Factor Cohort Attribution (F-SLI-B4), Directional TCP Topology, and Six-Lens Holistic Verdict.
"""

from __future__ import annotations

import time
import unittest

from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.registry import FleetRegistry, HostInventoryRecord
from pmfleet.vm_bridge import format_openmetrics_stream_a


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

            # 4. Roaring Bitmap Posture Filtering (F-BL-POSTURE-2) & Plane C Ingest (F-BL-POSTURE-1)
            snap_eol = coll.view_fleet_snapshot(posture_filter="eol")
            self.assertEqual(snap_eol["accounting"]["n_expected"], 1)  # type: ignore[index]
            snap_kev = coll.view_fleet_snapshot(posture_filter="kev", rbac_authorized=True)
            self.assertEqual(snap_kev["accounting"]["n_expected"], 1)  # type: ignore[index]
            self.assertIn("CVE-2024-38063", snap_kev["worst_hosts"][0]["kev_cves"])  # type: ignore[index]
            # Multi-facet posture tag check: idx==12 (KEV + pending_reboot) and idx==14 (Exposed + pending_reboot)
            snap_reboot = coll.view_fleet_snapshot(posture_filter="reboot_pending")
            self.assertEqual(snap_reboot["accounting"]["n_expected"], 2)  # type: ignore[index]

            # Dynamic Plane C ingest syncs bitmap_index and rejects invalid lens enum values
            ok, _ = coll.ingest_edge_heartbeat(
                "edge-dyn-01",
                machine_id="mach-dyn-01",
                hostname="edge-dyn-01.internal",
                os_kind="linux",
                boot_id="b-01",
                metrics={"cpu.busy_pct": 12.0},
                slis={"SLI-A4": True},
                provenance={"psi": "measured"},
                psi_native=True,
                posture={
                    "lenses": {"software": "End of life", "config": "<script>evil</script>"},
                    "patch": {"reboot_pending": True, "kev_cves": ["CVE-2025-0001"]},
                },
            )
            self.assertTrue(ok)
            rec_dyn = coll.get_host_snapshot("edge-dyn-01")
            assert rec_dyn is not None
            self.assertEqual(rec_dyn.lens2_software, "End of life")
            self.assertEqual(rec_dyn.lens4_config, "Sound", "invalid enum rejected")
            self.assertEqual(coll.view_fleet_snapshot(posture_filter="eol")["accounting"]["n_expected"], 2)  # type: ignore[index]
            self.assertEqual(coll.view_fleet_snapshot(posture_filter="kev")["accounting"]["n_expected"], 2)  # type: ignore[index]

            # 5. Weekly Posture Review Report (F-BL-POSTURE-3) & Cross-Layer Joins (F-BL-POSTURE-4)
            rep_unauth = coll.build_posture_review_report(rbac_authorized=False)
            self.assertEqual(rep_unauth["panel_p2_patch_and_kev"]["open_kev_hosts"], 2)  # type: ignore[index]
            for h_row in rep_unauth["panel_p2_patch_and_kev"]["affected_hosts"]:  # type: ignore[index]
                self.assertEqual(h_row["host_id"], "REDACTED-HOST (RBAC required)")

            rep_auth = coll.build_posture_review_report(rbac_authorized=True)
            kev_ids = [
                c
                for h_row in rep_auth["panel_p2_patch_and_kev"]["affected_hosts"]  # type: ignore[index]
                for c in h_row["kev_cves"]
            ]
            self.assertIn("CVE-2024-38063", kev_ids)
            self.assertGreaterEqual(len(rep_auth["cross_layer_infrastructure"]["vmware_esxi"]), 1)  # type: ignore[index]
            self.assertGreaterEqual(len(rep_auth["cross_layer_infrastructure"]["kubernetes_cgroups"]), 1)  # type: ignore[index]

            # 6. OpenMetrics Stream A exports Six-Lens posture exposure gauges
            om_text = format_openmetrics_stream_a(snap_live)
            self.assertIn('pmfleet_exposure_hosts{lens="software_currency",state="end_of_life"} 1', om_text)
            self.assertIn('pmfleet_exposure_hosts{lens="patch_currency",state="critically_exposed"} 1', om_text)

            # 7. Cohort-filtered build_posture_review_report & SSRF-guarded push_upstream_envelope_safe
            rep_kev_only = coll.build_posture_review_report(posture_filter="kev", rbac_authorized=True)
            self.assertEqual(rep_kev_only["panel_p5_observability_matrix"]["total_hosts"], 2)  # type: ignore[index]
            from pmfleet.edge_bridge import push_upstream_envelope_safe

            ok_push, err_push = push_upstream_envelope_safe("file:///etc/passwd", {"host_id": "h1"})
            self.assertFalse(ok_push)
            self.assertEqual(err_push, "invalid_upstream_url")
            ok_meta, err_meta = push_upstream_envelope_safe("http://169.254.169.254/latest", {"host_id": "h1"})
            self.assertFalse(ok_meta)
            self.assertEqual(err_meta, "invalid_upstream_url")
            self.assertFalse(coll.push_to_upstream_coordinator("http://169.254.169.254:8775"))
        finally:
            coll.close()


if __name__ == "__main__":
    unittest.main()
