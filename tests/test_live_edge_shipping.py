"""Live multi-host integration tests for pmhost -> pmfleet authenticated ingestion (Track 1)."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from pmfleet.edge_bridge import _is_blocked_ssrf_host, fetch_edge_pmhost_safe, sign_fleet_payload
from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.web_server import FleetRequestHandler, ResilientFleetHTTPServer, allowed_hosts

# Allow importing pmhost's shipper in sibling workspace checkout when present
_PMHOST_ROOT = Path(__file__).resolve().parent.parent.parent / "pmhost"
if _PMHOST_ROOT.is_dir() and str(_PMHOST_ROOT) not in sys.path:
    sys.path.insert(0, str(_PMHOST_ROOT))


class TestLiveEdgeShipping(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "track1-shared-hmac-secret"
        self._tmpdir = tempfile.TemporaryDirectory()
        self.collector = FleetTelemetryCollector(state_file=Path(self._tmpdir.name) / "culprits.db")
        self.server = ResilientFleetHTTPServer(("127.0.0.1", 0), FleetRequestHandler)
        self.server.allowed_hosts = allowed_hosts("127.0.0.1")
        self.server.hmac_secret = self.secret
        self.server.collector = self.collector
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.collector.close()
        self._tmpdir.cleanup()

    def _post_ingest(self, body: bytes, headers: dict[str, str]) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3.0)
        conn.request("POST", "/api/fleet/ingest", body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
        conn.close()
        return status, json.loads(raw.decode("utf-8"))

    def test_signed_heartbeat_registers_host_posture_infra_and_culprits(self) -> None:
        payload = {
            "host_id": "live-edge-win-99",
            "machine_id": "mach-uuid-99",
            "hostname": "live-edge-win-99.internal",
            "os_kind": "windows",
            "boot_id": "boot-99",
            "role": "sql-prod",
            "az": "use1-az2",
            "rack": "R09",
            "pmhost_url": "http://127.0.0.1:8765",
            "psi_native": False,
            "metrics": {"cpu.busy_pct": 88.5, "storage.await_ms": 74.0},
            "slis": {"SLI-A4": True, "SLI-A6": False},
            "provenance": {"psi": "synthesized: windows"},
            "posture": {
                "lenses": {"software": "Lagging", "patch": "Exposed", "config": "Hazardous"},
                "patch": {"reboot_pending": True, "kev_cves": ["CVE-2026-9999"]},
                "security": {"failed_controls": ["CIS-LISTEN-01"]},
            },
            "infra_meta": {
                "vm_uuid": "vm-999",
                "esxi_host": "esxi-prod-09",
                "esxi_cpu_ready_pct": 14.2,
                "k8s_cluster": "",
            },
            "culprit_envelope": {
                "severity": "CRITICAL",
                "primary_domain": "storage",
                "breached_slis": ["SLI-A6"],
                "top_processes": [
                    {
                        "pid": 4040,
                        "comm": "sqlservr.exe",
                        "service": "sql-prod",
                        "cpu_pct": 65.0,
                        "rss_gb": 16.0,
                        "io_mb_s": 240.0,
                        "malicious_nested": {"a": [1, 2, 3]},
                    }
                ],
                "top_sockets": [],
            },
        }
        raw = json.dumps(payload).encode("utf-8")
        sig, ts = sign_fleet_payload(raw, self.secret)
        status, resp = self._post_ingest(
            raw,
            {
                "Content-Type": "application/json",
                "Content-Length": str(len(raw)),
                "X-PMFleet-Timestamp": str(ts),
                "X-PMFleet-Signature": sig,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(resp["ok"])

        rec = self.collector.get_host_snapshot("live-edge-win-99")
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec.role, "sql-prod")
        self.assertEqual(rec.az, "use1-az2")
        self.assertEqual(rec.rack, "R09")
        self.assertEqual(rec.esxi_host, "esxi-prod-09")
        self.assertEqual(rec.lens3_patch, "Critically exposed")
        env = self.collector.culprit_store.get_host_envelope("live-edge-win-99")
        self.assertIsNotNone(env)
        assert env is not None
        self.assertEqual(env["primary_domain"], "storage")
        self.assertNotIn("malicious_nested", env["top_processes"][0])

        # Replaying the exact same valid HMAC signature within 300s must be rejected (401)
        replay_status, replay_resp = self._post_ingest(
            raw,
            {
                "Content-Type": "application/json",
                "Content-Length": str(len(raw)),
                "X-PMFleet-Timestamp": str(ts),
                "X-PMFleet-Signature": sig,
            },
        )
        self.assertEqual(replay_status, 401)
        self.assertEqual(replay_resp.get("error"), "replayed_hmac_signature")

    def test_ssrf_blocks_integer_and_ipv6_mapped_metadata_ips(self) -> None:
        self.assertTrue(_is_blocked_ssrf_host("2852039166"))
        self.assertTrue(_is_blocked_ssrf_host("[::ffff:169.254.169.254]"))
        self.assertTrue(_is_blocked_ssrf_host("0.0.0.0"))
        data, err = fetch_edge_pmhost_safe("http://2852039166:80")
        self.assertIsNone(data)
        self.assertIsNotNone(err)

    def test_rejects_replay_and_oversized_payload_413(self) -> None:
        raw = json.dumps({"host_id": "replay-host", "machine_id": "m1"}).encode("utf-8")
        old_ts = int(time.time()) - 900
        sig, _ = sign_fleet_payload(raw, self.secret, timestamp=old_ts)
        status, _ = self._post_ingest(
            raw,
            {
                "Content-Type": "application/json",
                "Content-Length": str(len(raw)),
                "X-PMFleet-Timestamp": str(old_ts),
                "X-PMFleet-Signature": sig,
            },
        )
        self.assertEqual(status, 401)

        # Oversized Content-Length (> 256 KiB) rejected with 413 before reading
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3.0)
        conn.putrequest("POST", "/api/fleet/ingest")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(300 * 1024))
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        conn.close()

    def test_pmhost_shipper_end_to_end_when_sibling_present(self) -> None:
        if not _PMHOST_ROOT.is_dir():
            self.skipTest("Sibling pmhost checkout not present")
        from pmhost.fleet_shipper import FleetEdgeShipper

        shipper = FleetEdgeShipper(
            lambda: {
                "hostname": "e2e-shipper-host",
                "platform": {"os": "linux", "provenance": {"psi": "measured: /proc/pressure"}},
                "cpu": {"total_pct": 15.0},
                "memory": {"total_gb": 16.0, "avail_gb": 10.0},
                "disk": {"read_await_ms": 2.0, "write_await_ms": 3.0, "active_pct": 5.0, "volumes": []},
                "network": {"retrans_pct": 0.0, "rtt_p50_ms": 1.0, "state_counts": {}, "sockets": []},
                "psi": {"memory.full": [0.0]},
                "slo": {"slis": [{"id": "SLI-A4", "good": True}]},
                "processes": {"top_cpu": []},
            },
            pmfleet_url=f"http://127.0.0.1:{self.port}",
            host_id="e2e-shipper-host",
            machine_id="e2e-mid-01",
            role="k8s-worker",
            az="apse2-az1",
            hmac_secret=self.secret,
        )
        ok, err = shipper.ship_once()
        self.assertTrue(ok, f"Expected live ship_once to succeed, got {err}")
        rec = self.collector.get_host_snapshot("e2e-shipper-host")
        self.assertIsNotNone(rec)
        assert rec is not None
        self.assertEqual(rec.role, "k8s-worker")
        self.assertEqual(rec.az, "apse2-az1")


if __name__ == "__main__":
    unittest.main()
