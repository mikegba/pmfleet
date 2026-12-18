"""Unit tests for pmfleet security boundaries (DNS-rebinding Host guard, HMAC-SHA256 ingest auth,
machine_id anti-spoofing, HTML output sanitization, and Grafana static CI linter).
"""

from __future__ import annotations

import unittest

from grafana.generate_fleet_dashboard import build_fleet_dashboard, lint_fleet_dashboard
from pmfleet.edge_bridge import EdgeNodeCircuitBreaker, sign_fleet_payload, verify_fleet_signature
from pmfleet.registry import FleetRegistry, HostInventoryRecord
from pmfleet.web_server import allowed_hosts, host_header_name, sanitize_edge_string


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


if __name__ == "__main__":
    unittest.main()
