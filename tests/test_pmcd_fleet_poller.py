"""Unit & mock-PMAPI integration tests for pmfleet multi-target pmcd & hierarchical aggregator poller."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse

from pmfleet.fleet_collector import FleetTelemetryCollector
from pmfleet.pmcd_fleet_poller import (
    PmcdFleetPoller,
    PmcdTargetSpec,
    load_pmcd_inventory,
    parse_pmcd_targets_arg,
)


def _start_mock_pmproxy_and_relay() -> ThreadingHTTPServer:
    fetch_count = {"n": 0}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/pmapi/context":
                hs = qs.get("hostspec", ["node"])[0]
                self._send_json(
                    200,
                    {
                        "context": 42,
                        "hostspec": hs,
                        "labels": {"hostname": f"host-{hs}", "machineid": f"mid-{hs}"},
                    },
                )
                return

            if parsed.path == "/pmapi/metric":
                names = (qs.get("names", [""])[0]).split(",")
                known = {
                    "hinv.ncpu": {"type": "u32", "sem": "discrete", "units": "count", "indom": None},
                    "hinv.physmem": {"type": "u32", "sem": "discrete", "units": "Mbyte", "indom": None},
                    "kernel.uname.sysname": {"type": "string", "sem": "discrete", "units": "none", "indom": None},
                    "kernel.uname.nodename": {"type": "string", "sem": "discrete", "units": "none", "indom": None},
                    "kernel.all.cpu.user": {"type": "u64", "sem": "counter", "units": "millisec", "indom": None},
                    "kernel.all.cpu.sys": {"type": "u64", "sem": "counter", "units": "millisec", "indom": None},
                    "kernel.all.cpu.idle": {"type": "u64", "sem": "counter", "units": "millisec", "indom": None},
                    "mem.util.available": {"type": "u64", "sem": "instant", "units": "Kbyte", "indom": None},
                    "filesys.full": {"type": "double", "sem": "instant", "units": "none", "indom": "60.5"},
                    "fleet.host.cpu.busy_pct": {"type": "double", "sem": "instant", "units": "none", "indom": "99.1"},
                    "fleet.host.mem.avail_pct": {"type": "double", "sem": "instant", "units": "none", "indom": "99.1"},
                }
                self._send_json(200, {"context": 42, "metrics": [{"name": n, **known[n]} for n in names if n in known]})
                return

            if parsed.path == "/pmapi/indom":
                self._send_json(
                    200,
                    {
                        "context": 42,
                        "instances": [
                            {"instance": 1, "name": "leaf-db-01"},
                            {"instance": 2, "name": "leaf-web-02"},
                        ],
                    },
                )
                return

            if parsed.path == "/pmapi/fetch":
                fetch_count["n"] += 1
                step = fetch_count["n"]
                self._send_json(
                    200,
                    {
                        "context": 42,
                        "timestamp": 1700000000.0 + step,
                        "values": [
                            {"name": "hinv.ncpu", "instances": [{"instance": None, "value": 4}]},
                            {"name": "hinv.physmem", "instances": [{"instance": None, "value": 16384}]},
                            {"name": "kernel.uname.sysname", "instances": [{"instance": None, "value": "Windows"}]},
                            {"name": "kernel.uname.nodename", "instances": [{"instance": None, "value": "WIN-EDGE-01"}]},
                            {"name": "kernel.all.cpu.user", "instances": [{"instance": None, "value": step * 1000}]},
                            {"name": "kernel.all.cpu.sys", "instances": [{"instance": None, "value": step * 500}]},
                            {"name": "kernel.all.cpu.idle", "instances": [{"instance": None, "value": step * 2500}]},
                            {"name": "mem.util.available", "instances": [{"instance": None, "value": 8 * 1024 * 1024}]},
                            {"name": "filesys.full", "instances": [{"instance": 0, "value": 61.5}]},
                            {"name": "fleet.host.cpu.busy_pct", "instances": [{"instance": 1, "value": 42.0}, {"instance": 2, "value": 88.0}]},
                            {"name": "fleet.host.mem.avail_pct", "instances": [{"instance": 1, "value": 55.0}, {"instance": 2, "value": 25.0}]},
                        ],
                    },
                )
                return

            if parsed.path == "/api/fleet/summary":
                self._send_json(
                    200,
                    {
                        "worst_hosts": [
                            {"host_id": "prod-core-01", "hostname": "prod-core-01.internal", "os": "linux", "bucket": "FRESH_GOOD", "role": "k8s-worker", "az": "use1-az1", "rack": "R02", "cpu_busy_pct": 35.0, "mem_avail_pct": 60.0},
                            {"host_id": "allowed-host", "hostname": "allowed-host.internal", "os": "darwin", "bucket": "FRESH_GOOD", "role": "macos-ci", "az": "use1-az1", "rack": "R03", "cpu_busy_pct": 22.0, "mem_avail_pct": 70.0},
                        ]
                    },
                )
                return

            self._send_json(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    return srv


class TestPmcdFleetPollerAndHierarchy(unittest.TestCase):
    def test_inventory_parsing_hierarchy_and_validation(self) -> None:
        specs = parse_pmcd_targets_arg("127.0.0.1:44321,sql-02.internal:44321")
        self.assertEqual(len(specs), 2)
        self.assertEqual(specs[0].pmcd_host, "127.0.0.1:44321")

        with tempfile.TemporaryDirectory() as tmp:
            inv_p = Path(tmp) / "inv.json"
            inv_p.write_text(
                json.dumps(
                    {
                        "schema": "pmfleet.inventory.v1",
                        "default_pmproxy_url": "http://127.0.0.1:44322",
                        "targets": [
                            {
                                "host_id": "agg-az1",
                                "kind": "pmcd_aggregator",
                                "pmcd_host": "agg-az1.internal:44321",
                                "pmproxy_url": "http://pmproxy-az1.internal:44322",
                                "region": "ap-southeast-2",
                                "az": "apse2-az1",
                                "children": [
                                    {"host_id": "child-win-01", "kind": "pmcd_host", "pmcd_host": "win01.internal:44321", "role": "sql-prod"}
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_pmcd_inventory(inv_p)
            self.assertEqual(len(loaded), 2)
            self.assertEqual(loaded[1].host_id, "child-win-01")
            self.assertEqual(loaded[1].parent_aggregator, "agg-az1")
            self.assertEqual(loaded[1].pmproxy_url, "http://pmproxy-az1.internal:44322")
            self.assertEqual(loaded[1].az, "apse2-az1")

            # Duplicate/cyclic host_id rejected
            bad_p = Path(tmp) / "dup.json"
            bad_p.write_text(
                json.dumps({"targets": [{"host_id": "dup", "pmcd_host": "a:44321"}, {"host_id": "dup", "pmcd_host": "b:44321"}]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_pmcd_inventory(bad_p)

    def test_auto_no_seed_dark_accounting_and_live_hierarchy_polling(self) -> None:
        srv = _start_mock_pmproxy_and_relay()
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                coll = FleetTelemetryCollector(state_file=Path(tmp) / "c.db", seed_demo_fleet=False)
                try:
                    self.assertEqual(len(coll.registry.hosts), 0)
                    specs = [
                        PmcdTargetSpec(
                            host_id="agg-tier-1",
                            kind="pmcd_aggregator",
                            pmcd_host="127.0.0.1:44321",
                            pmproxy_url=f"http://127.0.0.1:{port}",
                            role="aggregator",
                            az="apse2-az1",
                            metrics_prefix="fleet.host",
                        ),
                        PmcdTargetSpec(
                            host_id="relay-us-east",
                            kind="pmfleet_relay",
                            url=f"http://127.0.0.1:{port}",
                            role="relay",
                            az="use1-az1",
                            allowed_child_hosts=("allowed-host",),
                        ),
                        PmcdTargetSpec(
                            host_id="unreachable-node",
                            kind="pmcd_host",
                            pmcd_host="127.0.0.1:44321",
                            pmproxy_url="http://127.0.0.1:1",  # refused -> DARK
                            role="sql-prod",
                            az="apse2-az2",
                        ),
                    ]
                    poller = PmcdFleetPoller(coll, specs, timeout_sec=0.5)
                    try:
                        # Before polling: pre-registered pmcd targets are DARK (zero fake hosts)
                        pre_acct = coll.registry.evaluate_cohort_accounting()
                        self.assertEqual(pre_acct["n_expected"], 2)
                        self.assertEqual(pre_acct["n_dark_unexpected"], 2)

                        # Poll twice to produce counter deltas
                        poller.poll_once()
                        res = poller.poll_once()
                        self.assertTrue(res["agg-tier-1"][0])
                        self.assertTrue(res["relay-us-east"][0])
                        self.assertFalse(res["unreachable-node"][0])

                        # Aggregator host itself hydrated real Windows uname & CPU rate
                        agg_rec = coll.get_host_snapshot("agg-tier-1")
                        assert agg_rec is not None
                        self.assertEqual(agg_rec.hostname, "WIN-EDGE-01")
                        self.assertEqual(agg_rec.os_kind, "windows")
                        self.assertAlmostEqual(float(agg_rec.latest_metrics["cpu.busy_pct"]), 37.5, places=1)

                        # Aggregator instance-domain children namespaced safely
                        self.assertIsNotNone(coll.get_host_snapshot("agg-tier-1:leaf-db-01"))
                        self.assertIsNotNone(coll.get_host_snapshot("agg-tier-1:leaf-web-02"))

                        # Relay children: non-allowlisted namespaced, allowlisted kept unprefixed
                        self.assertIsNone(coll.get_host_snapshot("prod-core-01"))
                        self.assertIsNotNone(coll.get_host_snapshot("relay-us-east:prod-core-01"))
                        self.assertIsNotNone(coll.get_host_snapshot("allowed-host"))

                        # Unreachable target remains DARK honestly
                        down_rec = coll.get_host_snapshot("unreachable-node")
                        assert down_rec is not None
                        self.assertEqual(down_rec.accounting_bucket(), "DARK")
                    finally:
                        poller.close()
                finally:
                    coll.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
