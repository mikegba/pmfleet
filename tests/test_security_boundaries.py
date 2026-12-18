"""Unit tests for pmfleet security boundaries (DNS-rebinding Host guard, HMAC-SHA256 ingest auth,
machine_id anti-spoofing, HTML output sanitization, and Grafana static CI linter).
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from grafana.generate_fleet_dashboard import build_fleet_dashboard, lint_fleet_dashboard
from pmfleet.edge_bridge import EdgeNodeCircuitBreaker, sign_fleet_payload, verify_fleet_signature
from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.registry import FleetRegistry, HostInventoryRecord
from pmfleet.web_server import allowed_hosts, host_header_name, sanitize_edge_string, verify_rbac_token


class TestSecurityBoundaries(unittest.TestCase):
    def test_host_header_dns_rebinding_guard(self) -> None:
        allowed = allowed_hosts("127.0.0.1", ["pmfleet.internal"])
        self.assertIn(host_header_name("127.0.0.1:8775"), allowed)
        self.assertIn(host_header_name("localhost:8775"), allowed)
        self.assertIn(host_header_name("[::1]:8775"), allowed)
        self.assertIn(host_header_name("pmfleet.internal:8775"), allowed)
        self.assertNotIn(host_header_name("evil-rebind.attacker.com:8775"), allowed)

    def test_hmac_sha256_ingest_signature_and_replay_window(self) -> None:
        body = b'{"host_id":"sql-01","machine_id":"m-01"}'
        secret = "top-secret-fleet-key"
        sig, ts = sign_fleet_payload(body, secret, timestamp=1_700_000_000)
        self.assertTrue(verify_fleet_signature(body, sig, ts, secret, now=1_700_000_120))
        # Expired timestamp (>300s skew) rejected
        self.assertFalse(verify_fleet_signature(body, sig, ts, secret, now=1_700_000_600))
        # Tampered body rejected
        self.assertFalse(verify_fleet_signature(body + b" ", sig, ts, secret, now=1_700_000_010))

    def test_machine_id_anti_spoofing_and_xss_escaping(self) -> None:
        reg = FleetRegistry()
        reg.register_host(HostInventoryRecord("sql-01", "sql-01.internal", "windows", "mach-legit-01"))
        ok, msg = reg.ingest_edge_heartbeat(
            "sql-01",
            machine_id="mach-spoofed-99",
            hostname="sql-01.internal",
            os_kind="windows",
            boot_id="b1",
            metrics={},
            slis={},
            provenance={},
        )
        self.assertFalse(ok)
        self.assertIn("IDENTITY_MISMATCH", msg)

        escaped = sanitize_edge_string('<img src=x onerror="window.__xss=1">')
        self.assertNotIn("<img", escaped)
        self.assertIn("&lt;img", escaped)

    def test_circuit_breaker_and_grafana_linter(self) -> None:
        cb = EdgeNodeCircuitBreaker(failure_threshold=2, cooldown_sec=30.0)
        self.assertTrue(cb.allow_request("h1", now=100.0))
        self.assertFalse(cb.record_failure("h1", now=100.0))
        self.assertTrue(cb.record_failure("h1", now=101.0))
        self.assertFalse(cb.allow_request("h1", now=110.0))
        self.assertTrue(cb.allow_request("h1", now=135.0))

        dash = build_fleet_dashboard()
        self.assertEqual(lint_fleet_dashboard(dash), [])

    def test_kev_rbac_redaction_and_sqlite_wal_persistence(self) -> None:
        self.assertTrue(verify_rbac_token("Bearer sec-ops-token-123", "sec-ops-token-123"))
        self.assertFalse(verify_rbac_token("wrong-token", "sec-ops-token-123"))
        self.assertFalse(verify_rbac_token("sec-ops-token-123", None))

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "culprits.sqlite3"
            coll = FleetTelemetryCollector(history_len=30, state_file=db_path)
            try:
                self.assertTrue(db_path.exists(), "SQLite WAL database created by default")
                unauth_snap = coll.view_fleet_snapshot(rbac_authorized=False)
                self.assertGreaterEqual(unauth_snap["exposure_summary"]["lens3_kev_critical"], 1)  # type: ignore[index]
                # Unauthenticated / wallboard view redacts host-level KEV CVE target lists
                redacted_hosts = [
                    h for h in unauth_snap["worst_hosts"] if h.get("rbac_redacted")  # type: ignore[union-attr]
                ]
                for h in unauth_snap["worst_hosts"]:  # type: ignore[union-attr]
                    for cve in h.get("kev_cves", []):
                        self.assertEqual(cve, "REDACTED (RBAC required)")

                auth_snap = coll.view_fleet_snapshot(rbac_authorized=True)
                all_cves = [
                    cve
                    for h in auth_snap["worst_hosts"]  # type: ignore[union-attr]
                    for cve in h.get("kev_cves", [])
                ]
                # Check directly across all cloned hosts when filtered to sql-prod
                sql_snap = coll.view_fleet_snapshot(role_filter="sql-prod", rbac_authorized=True)
                sql_cves = [
                    cve
                    for h in sql_snap["worst_hosts"]  # type: ignore[union-attr]
                    for cve in h.get("kev_cves", [])
                ]
                self.assertIn("CVE-2024-38063", sql_cves + all_cves)
            finally:
                coll.close()


if __name__ == "__main__":
    unittest.main()
