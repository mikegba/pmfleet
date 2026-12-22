"""Unit & integration tests for pmfleet v0.3.0:
- Track C: `kind="pmcd_archive"` inventory containment & PMAPI replay via pmproxy
- Track D: Stateless HMAC-SHA256 webhook emitter (SSRF guard, no redirects, 2xx vs non-2xx,
  cooldown dedup, bounded drop-oldest saturation, state transitions, no KEV host leakage)
  + self-monitoring watchdog block in `/api/fleet/summary` & `/metrics` OpenMetrics export
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

import pytest

from pmfleet.edge_bridge import verify_fleet_signature
from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.pmcd_fleet_poller import PmcdFleetPoller, load_pmcd_inventory
from pmfleet.vm_bridge import format_openmetrics_stream_a
from pmfleet.webhook_emitter import StatelessWebhookEmitter


def _start_webhook_receiver(status_code: int = 202, redirect_to: str = "") -> tuple[ThreadingHTTPServer, int, List[Dict[str, Any]]]:
    received: List[Dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length)
            received.append(
                {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw": body,
                    "json": json.loads(body.decode("utf-8")) if body else {},
                }
            )
            self.send_response(status_code)
            if redirect_to:
                self.send_header("Location", redirect_to)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1], received


def test_webhook_hmac_delivery_and_transitions() -> None:
    srv, port, received = _start_webhook_receiver(status_code=202)
    secret = "super-secret-v030"
    now = [1000.0]
    emitter = StatelessWebhookEmitter(
        f"http://127.0.0.1:{port}/alerts",
        secret=secret,
        cooldown_sec=300.0,
        clock=lambda: now[0],
    ).start()
    try:
        # Baseline nominal snapshot (establishes baseline KEV=1, quorum=True, burn=0)
        base_snap = {
            "slo_summary": {"burn_rate_1h": 0.5, "burn_rate_6h": 0.2},
            "accounting": {"quorum_ok": True, "completeness_pct": 100.0, "n_dark_unexpected": 0},
            "attribution": {"classification": "NOMINAL", "findings": []},
            "exposure_summary": {"lens3_kev_critical": 1},
        }
        assert emitter.evaluate_snapshot_transitions(base_snap) == []

        # Trigger all 4 transitions simultaneously
        bad_snap = {
            "slo_summary": {"burn_rate_1h": 18.0, "burn_rate_6h": 7.5},
            "accounting": {"quorum_ok": False, "completeness_pct": 75.0, "n_dark_unexpected": 12},
            "attribution": {
                "classification": "CORRELATED_COHORT_INCIDENT",
                "findings": [{"dimension": "az", "value": "use1-az1", "domain": "storage"}],
            },
            "exposure_summary": {"lens3_kev_critical": 4},
        }
        fired = emitter.evaluate_snapshot_transitions(bad_snap)
        assert len(fired) == 4
        event_types = {e["event_type"] for e in fired}
        assert event_types == {
            "COHORT_BURN_RATE_PAGE",
            "DARK_HOST_QUORUM_LOSS",
            "CORRELATED_COHORT_INCIDENT",
            "KEV_EXPOSURE_INCREASED",
        }

        # Re-evaluating same bad state must NOT re-fire (transition + cooldown deduplication)
        assert emitter.evaluate_snapshot_transitions(bad_snap) == []

        # Wait briefly for async worker to deliver all 4 signed payloads
        deadline = time.monotonic() + 3.0
        while len(received) < 4 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(received) == 4
        for item in received:
            sig = item["headers"].get("x-pmfleet-signature", "")
            ts = int(item["headers"].get("x-pmfleet-timestamp", "0"))
            assert verify_fleet_signature(item["raw"], sig, ts, secret)
            # KEV payload must never contain host_ids
            if item["json"].get("event_type") == "KEV_EXPOSURE_INCREASED":
                assert "host_id" not in item["json"]["metadata"]
                assert item["json"]["metadata"]["current_count"] == 4
        assert emitter.stats()["sent_total"] == 4
        assert emitter.stats()["failures_total"] == 0
    finally:
        emitter.stop()
        srv.shutdown()
        srv.server_close()


def test_webhook_ssrf_block_no_redirect_and_queue_drop_oldest() -> None:
    # 1. SSRF metadata IP blocked synchronously
    ssrf_em = StatelessWebhookEmitter("http://169.254.169.254/latest/meta-data")
    ok, err = ssrf_em.deliver_once(b'{"test":1}')
    assert not ok
    assert "ssrf_blocked" in err
    assert ssrf_em.stats()["failures_total"] == 1

    # 2. HTTP 302 redirect is NOT followed and increments failures_total
    srv, port, received = _start_webhook_receiver(status_code=302, redirect_to="http://169.254.169.254/evil")
    try:
        redir_em = StatelessWebhookEmitter(f"http://127.0.0.1:{port}/redir")
        ok2, err2 = redir_em.deliver_once(b'{"test":2}')
        assert not ok2
        assert err2 == "http_302"
        assert redir_em.stats()["failures_total"] == 1
        assert len(received) == 1
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. Bounded deque drop-oldest without deadlock (worker not started)
    now = [10.0]
    q_em = StatelessWebhookEmitter("http://127.0.0.1:9/noop", max_queue=3, cooldown_sec=0.0, clock=lambda: now[0])
    for i in range(6):
        q_em.emit(f"k-{i}", "TEST", "INFO", f"msg-{i}")
    st = q_em.stats()
    assert st["queued"] == 3
    assert st["dropped_total"] == 3


def test_pmcd_archive_inventory_containment_and_replay(tmp_path: Path) -> None:
    arc_root = tmp_path / "archives"
    arc_root.mkdir()
    arc_file = arc_root / "sql-01-20261222"
    arc_file.write_text("stub", encoding="utf-8")

    # Fake pmproxy verifying archivefile= context creation
    queries: List[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/pmapi/context":
                queries.append(parsed.query)
                self._send({"context": 99, "labels": {"hostname": "sql-archive-01"}})
                return
            if parsed.path == "/pmapi/metric":
                names = [n for n in qs.get("names", [""])[0].split(",") if n]
                avail = {"hinv.ncpu": "u32", "kernel.uname.sysname": "string", "kernel.uname.nodename": "string"}
                self._send({"metrics": [{"name": n, "type": avail[n], "units": "none"} for n in names if n in avail]})
                return
            if parsed.path == "/pmapi/fetch":
                self._send(
                    {
                        "timestamp": 1700000100.0,
                        "values": [
                            {"name": "hinv.ncpu", "instances": [{"instance": None, "value": 8}]},
                            {"name": "kernel.uname.sysname", "instances": [{"instance": None, "value": "Linux"}]},
                            {"name": "kernel.uname.nodename", "instances": [{"instance": None, "value": "sql-archive-01"}]},
                        ],
                    }
                )

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    try:
        inv_path = tmp_path / "inventory.json"
        inv_path.write_text(
            json.dumps(
                {
                    "schema": "pmfleet.inventory.v1",
                    "default_pmproxy_url": f"http://127.0.0.1:{port}",
                    "targets": [
                        {
                            "host_id": "sql-arc-01",
                            "kind": "pmcd_archive",
                            "archivefile": str(arc_file),
                            "role": "sql-prod",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        # Fail-closed when allowed_archive_root is omitted!
        with pytest.raises(ValueError, match="PMFLEET_ARCHIVE_ROOT"):
            load_pmcd_inventory(inv_path)

        specs = load_pmcd_inventory(inv_path, allowed_archive_root=arc_root)
        assert len(specs) == 1 and specs[0].kind == "pmcd_archive"

        coll = FleetTelemetryCollector(seed_demo_fleet=False, state_file=tmp_path / "culprits.db")
        poller = PmcdFleetPoller(coll, specs, allowed_archive_root=arc_root)
        try:
            res = poller.poll_once()
            assert res["sql-arc-01"][0] is True
            assert any("archivefile=" in q for q in queries)
            snap = coll.view_fleet_snapshot()
            assert "watchdog" in snap
            assert snap["watchdog"]["pmcd_failures_total"] == 0
            # Verify OpenMetrics watchdog gauges/counters
            coll.record_pmcd_failure()
            wh = StatelessWebhookEmitter("http://169.254.169.254/blocked")
            wh.deliver_once(b"{}")
            coll.attach_webhook_emitter(wh)
            snap2 = coll.view_fleet_snapshot()
            assert snap2["watchdog"]["pmcd_failures_total"] == 1
            assert snap2["watchdog"]["webhook_failures_total"] == 1
            om = format_openmetrics_stream_a(snap2)
            assert "pmfleet_watchdog_poll_age_seconds" in om
            assert "pmfleet_watchdog_pmcd_failures_total 1" in om
            assert "pmfleet_watchdog_webhook_failures_total 1" in om
        finally:
            poller.close()
            coll.close()
    finally:
        srv.shutdown()
        srv.server_close()
