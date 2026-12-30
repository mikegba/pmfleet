"""Hardened Dual-App HTTP Server for pmfleet (http://127.0.0.1:8775/).

Serves:
- App 1 ('/' and '/index.html'): Fleet Control Tower Pill Bar + 3-Across Widescreen Diagnostic Flyouts + Fleet PCP -T Inspector
- App 2 ('/slo'): 24-Column 4K 16:9 9-Band Fleet Good-Minute SLO & Blast-Radius Cockpit + Inline 50% pmhost Drawer
- Fleet Telemetry JSON API ('/api/fleet/summary'): Lock-free Roaring Bitmap filtered fleet snapshot
- Edge Ingest API ('POST /api/fleet/ingest'): Authenticated (HMAC-SHA256) edge heartbeat & culprit receiver
- Live Edge Proxy ('/api/fleet/host/<host_id>/live'): SSRF-guarded on-demand proxy to registered edge pmhost
- OpenMetrics Stream A ('/metrics'): Low-cardinality VictoriaMetrics/Prometheus exposition endpoint

Security Boundaries:
1. Strict `Host`-header allowlist validation (DNS-rebinding protection -> 403 Forbidden)
2. Offline bundled Tailwind CSS (`/static/tailwind.css`) with strict `Content-Security-Policy`
3. SSRF-safe edge lookup strictly via `registry.hosts[host_id]` (never accepts arbitrary URLs)
4. Defensive output sanitization (`html.escape`)
"""

from __future__ import annotations

import argparse
import hmac
import html
import json
import os
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, Optional
from urllib.parse import parse_qs, urlparse

from .edge_bridge import (
    HmacReplayCache,
    build_client_ssl_context,
    build_server_ssl_context,
    fetch_edge_pmhost_safe,
    verify_fleet_signature,
)
from .fleet_collector import FleetTelemetryCollector
from .pmcd_fleet_poller import PmcdFleetPoller, load_pmcd_inventory, parse_pmcd_targets_arg
from .vm_bridge import format_openmetrics_stream_a

_COLLECTOR = FleetTelemetryCollector()
_UI_DIR = Path(__file__).resolve().parent / "ui"
_UI_PILL_PATH = _UI_DIR / "index.html"
_UI_SLO_PATH = _UI_DIR / "slo.html"
_UI_POSTURE_PATH = _UI_DIR / "posture.html"
_UI_TAILWIND_PATH = _UI_DIR / "tailwind.css"
_UI_SHARED_UX_PATH = _UI_DIR / "shared_ux.js"

_HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-src 'self' http://127.0.0.1:8765 http://localhost:8765; "
    "object-src 'none'; "
    "base-uri 'self'"
)

LOOPBACK_HOSTS: FrozenSet[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_WILDCARD_BINDS = frozenset({"", "0.0.0.0", "::"})


def allowed_hosts(bind_host: str, extra: Iterable[str] = ()) -> FrozenSet[str]:
    names = set(LOOPBACK_HOSTS) | {h.strip().lower().strip("[]") for h in extra if h.strip()}
    if bind_host not in _WILDCARD_BINDS:
        names.add(bind_host.lower().strip("[]"))
    return frozenset(names)


def host_header_name(value: str) -> str:
    value = value.strip().lower()
    if value.startswith("["):
        return value[1 : value.find("]")] if "]" in value else value
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def sanitize_edge_string(val: object, max_len: int = 128) -> str:
    s = str(val or "")[:max_len]
    return html.escape(s, quote=True)


def verify_rbac_token(provided: Optional[str], expected: Optional[str]) -> bool:
    """Verify RBAC bearer/header token in constant time (F-BL-POSTURE-5)."""
    if not expected:
        return False
    prov = (provided or "").strip()
    if prov.lower().startswith("bearer "):
        prov = prov[7:].strip()
    if not prov:
        return False
    return hmac.compare_digest(prov.encode("utf-8"), expected.strip().encode("utf-8"))


class ResilientFleetHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    allowed_hosts: Optional[FrozenSet[str]] = None
    hmac_secret: Optional[str] = None
    rbac_token: Optional[str] = None
    tls_context: Optional[ssl.SSLContext] = None
    tls_handshake_timeout: float = 5.0
    edge_ssl_context: Optional[ssl.SSLContext] = None
    collector: FleetTelemetryCollector = _COLLECTOR

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self.replay_cache = HmacReplayCache(max_entries=8192, ttl_sec=300)

    def get_request(self):  # type: ignore[override]
        conn, addr = super().get_request()
        if self.tls_context is not None:
            conn.settimeout(self.tls_handshake_timeout)
            try:
                conn = self.tls_context.wrap_socket(conn, server_side=True)
            except Exception:
                try:
                    conn.close()
                except OSError:
                    pass
                raise
            conn.settimeout(None)
        return conn, addr


class FleetRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass

    def _safe_write(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
            pass

    def _host_allowed(self) -> bool:
        host = self.headers.get("Host")
        if host is None:
            return True
        names = getattr(self.server, "allowed_hosts", None)
        if names is None:
            names = allowed_hosts(str(self.server.server_address[0]))
        return host_header_name(host) in names

    def _is_rbac_authorized(self, qs: Dict[str, list[str]]) -> bool:
        if qs.get("wallboard", ["0"])[0] in ("1", "true", "yes"):
            return False
        expected = getattr(self.server, "rbac_token", None) or os.environ.get("PMFLEET_RBAC_TOKEN")
        hdr = self.headers.get("X-PMFleet-RBAC-Token") or self.headers.get("Authorization")
        return verify_rbac_token(hdr, expected)

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._safe_write(
                403,
                "text/plain; charset=utf-8",
                b"Host not allowed (use 127.0.0.1, localhost or --allow-host)\n",
            )
            return

        parsed = urlparse(self.path)
        clean_path = parsed.path
        qs = parse_qs(parsed.query)
        coll: FleetTelemetryCollector = getattr(self.server, "collector", _COLLECTOR)

        try:
            if clean_path in ("/api/fleet/summary", "/api/stats"):
                os_f = qs.get("os", ["all"])[0]
                role_f = qs.get("role", ["all"])[0]
                az_f = qs.get("az", ["all"])[0]
                slo_f = qs.get("slo", ["all"])[0]
                posture_f = qs.get("posture", ["all"])[0]
                search_q = qs.get("search", [""])[0]
                scenario = qs.get("scenario", ["live"])[0]
                try:
                    win_sec = int(qs.get("window", ["300"])[0])
                except (ValueError, IndexError):
                    win_sec = 300
                rbac_ok = self._is_rbac_authorized(qs)
                snap = coll.view_fleet_snapshot(
                    os_filter=os_f,
                    role_filter=role_f,
                    az_filter=az_f,
                    slo_filter=slo_f,
                    posture_filter=posture_f,
                    search_regex=search_q,
                    scenario=scenario,
                    window_sec=win_sec,
                    rbac_authorized=rbac_ok,
                )
                payload = json.dumps(snap).encode("utf-8")
                self._safe_write(200, "application/json; charset=utf-8", payload)
            elif clean_path.startswith("/api/fleet/host/") and clean_path.endswith("/live"):
                # SSRF-guarded on-demand edge pull: resolves host_id strictly via thread-safe snapshot
                parts = clean_path.strip("/").split("/")
                host_id = parts[3] if len(parts) >= 5 else ""
                rec = coll.get_host_snapshot(host_id)
                if rec is None:
                    self._safe_write(
                        404,
                        "application/json; charset=utf-8",
                        json.dumps({"error": "unknown_host_id", "host_id": sanitize_edge_string(host_id)}).encode("utf-8"),
                    )
                    return
                rbac_ok = self._is_rbac_authorized(qs)
                edge_ssl_ctx = getattr(self.server, "edge_ssl_context", None)
                live_data, err = fetch_edge_pmhost_safe(
                    rec.pmhost_url, window_sec=60, timeout_sec=0.8, ssl_context=edge_ssl_ctx
                )
                out = {
                    "host_id": rec.host_id,
                    "hostname": rec.hostname,
                    "os": rec.os_kind,
                    "role": rec.role,
                    "az": rec.az,
                    "rack": rec.rack,
                    "bucket": rec.accounting_bucket(),
                    "holistic_verdict": rec.holistic_verdict(),
                    "kev_cves": (
                        list(rec.kev_cves)
                        if rbac_ok
                        else (["REDACTED (RBAC required)"] if rec.kev_cves else [])
                    ),
                    "failed_controls": (
                        list(rec.failed_controls)
                        if rbac_ok
                        else (["REDACTED (RBAC required)"] if rec.failed_controls else [])
                    ),
                    "rbac_redacted": (not rbac_ok) and bool(rec.kev_cves or rec.failed_controls),
                    "latest_metrics": rec.latest_metrics,
                    "latest_slis": rec.latest_slis,
                    "culprit_envelope": coll.culprit_store.get_host_envelope(rec.host_id),
                    "live_edge_reachable": live_data is not None,
                    "live_edge_error": err,
                    "deep_link_url": f"http://127.0.0.1:8765/slo?host={rec.hostname}&window=300",
                }
                self._safe_write(200, "application/json; charset=utf-8", json.dumps(out).encode("utf-8"))
            elif clean_path == "/api/fleet/posture":
                os_f = qs.get("os", ["all"])[0]
                role_f = qs.get("role", ["all"])[0]
                az_f = qs.get("az", ["all"])[0]
                slo_f = qs.get("slo", ["all"])[0]
                posture_f = qs.get("posture", ["all"])[0]
                lens_f = qs.get("lens", ["all"])[0]
                search_q = qs.get("search", [""])[0]
                scenario = qs.get("scenario", ["live"])[0]
                rbac_ok = self._is_rbac_authorized(qs)
                provided_hdr = bool(
                    (self.headers.get("X-PMFleet-RBAC-Token") or self.headers.get("Authorization") or "").strip()
                )
                report = coll.build_posture_review_report(
                    os_filter=os_f,
                    role_filter=role_f,
                    az_filter=az_f,
                    slo_filter=slo_f,
                    posture_filter=posture_f,
                    lens_filter=lens_f,
                    search_regex=search_q,
                    scenario=scenario,
                    rbac_authorized=rbac_ok,
                )
                report["redacted"] = not rbac_ok
                report["token_rejected"] = provided_hdr and not rbac_ok
                report["wallboard_locked"] = qs.get("wallboard", ["0"])[0] in ("1", "true", "yes")
                self._safe_write(200, "application/json; charset=utf-8", json.dumps(report).encode("utf-8"))
            elif clean_path in ("/posture", "/posture.html"):
                html_bytes = _UI_POSTURE_PATH.read_bytes()
                self._safe_write(
                    200,
                    "text/html; charset=utf-8",
                    html_bytes,
                    extra_headers={"Content-Security-Policy": _HTML_CSP},
                )
            elif clean_path == "/metrics":
                snap = coll.view_fleet_snapshot()
                body = format_openmetrics_stream_a(snap).encode("utf-8")
                self._safe_write(200, "text/plain; version=0.0.4; charset=utf-8", body)
            elif clean_path == "/static/tailwind.css":
                css_bytes = _UI_TAILWIND_PATH.read_bytes()
                self._safe_write(200, "text/css; charset=utf-8", css_bytes)
            elif clean_path in ("/static/shared_ux.js", "/shared_ux.js"):
                js_bytes = _UI_SHARED_UX_PATH.read_bytes()
                self._safe_write(200, "application/javascript; charset=utf-8", js_bytes)
            elif clean_path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
            elif clean_path in ("/slo", "/slo.html", "/health"):
                html_bytes = _UI_SLO_PATH.read_bytes()
                self._safe_write(
                    200,
                    "text/html; charset=utf-8",
                    html_bytes,
                    extra_headers={"Content-Security-Policy": _HTML_CSP},
                )
            elif clean_path in ("/", "/index.html"):
                html_bytes = _UI_PILL_PATH.read_bytes()
                self._safe_write(
                    200,
                    "text/html; charset=utf-8",
                    html_bytes,
                    extra_headers={"Content-Security-Policy": _HTML_CSP},
                )
            else:
                self._safe_write(404, "text/plain; charset=utf-8", b"Not Found")
        except Exception as exc:
            err_payload = json.dumps({"error": str(exc)}).encode("utf-8")
            self._safe_write(500, "application/json; charset=utf-8", err_payload)

    def do_POST(self) -> None:
        if not self._host_allowed():
            self._safe_write(403, "text/plain; charset=utf-8", b"Host not allowed\n")
            return
        parsed = urlparse(self.path)
        if parsed.path != "/api/fleet/ingest":
            self._safe_write(404, "text/plain; charset=utf-8", b"Not Found")
            return

        try:
            content_len = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            self._safe_write(400, "application/json; charset=utf-8", b'{"error":"invalid_content_length"}')
            return
        if content_len <= 0:
            self._safe_write(400, "application/json; charset=utf-8", b'{"error":"invalid_content_length"}')
            return
        if content_len > 256 * 1024:
            self._safe_write(413, "application/json; charset=utf-8", b'{"error":"payload_too_large"}')
            return
        raw_body = self.rfile.read(content_len)

        secret: Optional[str] = getattr(self.server, "hmac_secret", None)
        if secret:
            sig = self.headers.get("X-PMFleet-Signature", "")
            try:
                ts_hdr = int(self.headers.get("X-PMFleet-Timestamp", "0"))
            except ValueError:
                ts_hdr = 0
            if not verify_fleet_signature(raw_body, sig, ts_hdr, secret):
                self._safe_write(401, "application/json; charset=utf-8", b'{"error":"invalid_hmac_signature"}')
                return
            replay_cache = getattr(self.server, "replay_cache", None)
            if replay_cache is not None and not replay_cache.check_and_record(sig, ts_hdr):
                self._safe_write(401, "application/json; charset=utf-8", b'{"error":"replayed_hmac_signature"}')
                return

        try:
            data = json.loads(raw_body.decode("utf-8"))
            host_id = sanitize_edge_string(data.get("host_id", ""))
            machine_id = sanitize_edge_string(data.get("machine_id", ""))
            hostname = sanitize_edge_string(data.get("hostname", host_id))
            os_kind = sanitize_edge_string(data.get("os_kind", "linux"), max_len=16)
            boot_id = sanitize_edge_string(data.get("boot_id", "boot-0"), max_len=64)
            metrics = data.get("metrics") or {}
            slis = data.get("slis") or {}
            provenance = data.get("provenance") or {}
            posture = data.get("posture") if isinstance(data.get("posture"), dict) else None
            role = sanitize_edge_string(data.get("role", ""), max_len=32) or None
            az = sanitize_edge_string(data.get("az", ""), max_len=32) or None
            rack = sanitize_edge_string(data.get("rack", ""), max_len=16) or None
            pmhost_url = str(data.get("pmhost_url") or "")[:128].strip() or None
            infra_meta = data.get("infra_meta") if isinstance(data.get("infra_meta"), dict) else None
            culprit_envelope = data.get("culprit_envelope") if isinstance(data.get("culprit_envelope"), dict) else None

            coll: FleetTelemetryCollector = getattr(self.server, "collector", _COLLECTOR)
            ok, msg = coll.ingest_edge_heartbeat(
                host_id,
                machine_id=machine_id,
                hostname=hostname,
                os_kind=os_kind,
                boot_id=boot_id,
                metrics=metrics,
                slis=slis,
                provenance=provenance,
                psi_native=bool(data.get("psi_native", False)),
                posture=posture,
                role=role,
                az=az,
                rack=rack,
                pmhost_url=pmhost_url,
                infra_meta=infra_meta,
                culprit_envelope=culprit_envelope,
            )
            status_code = 200 if ok else 409
            self._safe_write(
                status_code,
                "application/json; charset=utf-8",
                json.dumps({"ok": ok, "status": msg}).encode("utf-8"),
            )
        except Exception as exc:
            self._safe_write(
                400,
                "application/json; charset=utf-8",
                json.dumps({"error": str(exc)}).encode("utf-8"),
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="pmfleet — Tri-OS Fleet Good-Minute SLO & Blast-Radius Control Tower")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8775, help="Port to listen on (default: 8775)")
    parser.add_argument(
        "--role",
        choices=["standalone", "relay", "global"],
        default="standalone",
        help="Deployment topology role (default: standalone)",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="Additional Host header name allowed by the DNS-rebinding guard",
    )
    parser.add_argument(
        "--hmac-secret",
        default=os.environ.get("PMFLEET_HMAC_SECRET"),
        help="Optional HMAC-SHA256 secret for edge ingest (or set PMFLEET_HMAC_SECRET)",
    )
    parser.add_argument(
        "--hmac-secret-file",
        default=os.environ.get("PMFLEET_HMAC_SECRET_FILE"),
        help="Path to mode <= 0600 file containing HMAC-SHA256 secret (preferred over plaintext env/plist)",
    )
    parser.add_argument(
        "--rbac-token",
        default=os.environ.get("PMFLEET_RBAC_TOKEN"),
        help="Optional RBAC token required to view host-level KEV CVE & security control details (F-BL-POSTURE-5)",
    )
    parser.add_argument(
        "--rbac-token-file",
        default=os.environ.get("PMFLEET_RBAC_TOKEN_FILE"),
        help="Path to mode <= 0600 file containing RBAC elevation token (preferred over plaintext env/plist)",
    )
    parser.add_argument(
        "--upstream-url",
        default=os.environ.get("PMFLEET_UPSTREAM_URL"),
        help="Optional upstream global coordinator URL when running with --role=relay",
    )
    parser.add_argument(
        "--tls-cert",
        default=os.environ.get("PMFLEET_TLS_CERT"),
        help="Server TLS certificate PEM file (enables HTTPS TLS 1.2+)",
    )
    parser.add_argument(
        "--tls-key",
        default=os.environ.get("PMFLEET_TLS_KEY"),
        help="Server TLS private key PEM file (POSIX permissions must be <= 0600)",
    )
    parser.add_argument(
        "--tls-ca-cert",
        default=os.environ.get("PMFLEET_TLS_CA_CERT"),
        help="Optional CA certificate PEM file to require client certificates (mTLS)",
    )
    parser.add_argument(
        "--upstream-ca-cert",
        default=os.environ.get("PMFLEET_UPSTREAM_CA_CERT"),
        help="Optional CA bundle PEM for verifying upstream/edge HTTPS peers",
    )
    parser.add_argument(
        "--upstream-client-cert",
        default=os.environ.get("PMFLEET_UPSTREAM_CLIENT_CERT"),
        help="Optional client certificate PEM for mTLS relay/edge calls",
    )
    parser.add_argument(
        "--upstream-client-key",
        default=os.environ.get("PMFLEET_UPSTREAM_CLIENT_KEY"),
        help="Optional client private key PEM for mTLS relay/edge calls",
    )
    parser.add_argument(
        "--pmcd-targets",
        default=os.environ.get("PMFLEET_PMCD_TARGETS", ""),
        help="Comma-separated list of host[:port] pmcd targets to poll via pmproxy (disables synthetic demo fleet)",
    )
    parser.add_argument(
        "--pmcd-inventory",
        default=os.environ.get("PMFLEET_PMCD_INVENTORY", ""),
        help="Path to pmfleet.inventory.v1 JSON file listing pmcd hosts and hierarchical aggregators (disables synthetic demo fleet)",
    )
    parser.add_argument(
        "--pmproxy-url",
        default=os.environ.get("PMFLEET_PMPROXY", "http://127.0.0.1:44322"),
        help="Default pmproxy HTTP/HTTPS PMAPI base URL for polling pmcd targets (default: http://127.0.0.1:44322)",
    )
    parser.add_argument(
        "--pmcd-interval",
        type=float,
        default=5.0,
        help="Polling interval in seconds for pmcd/aggregator targets (default: 5.0)",
    )
    parser.add_argument(
        "--allow-archive-dir",
        default=os.environ.get("PMFLEET_ARCHIVE_ROOT"),
        help="Mandatory root directory bounding allowed kind='pmcd_archive' inventory paths (env PMFLEET_ARCHIVE_ROOT)",
    )
    parser.add_argument(
        "--webhook-url",
        default=os.environ.get("PMFLEET_WEBHOOK_URL"),
        help="Optional outbound HTTP/HTTPS webhook URL for stateless state-transition alerts (env PMFLEET_WEBHOOK_URL)",
    )
    parser.add_argument(
        "--webhook-secret",
        default=os.environ.get("PMFLEET_WEBHOOK_SECRET"),
        help="Optional HMAC-SHA256 signing secret for outbound webhooks (env PMFLEET_WEBHOOK_SECRET)",
    )
    parser.add_argument(
        "--webhook-cooldown",
        type=float,
        default=float(os.environ.get("PMFLEET_WEBHOOK_COOLDOWN", "300.0")),
        help="Per-alert-key deduplication cooldown in seconds for outbound webhooks (default: 300.0)",
    )
    parser.add_argument(
        "--no-seed",
        action="store_true",
        default=os.environ.get("PMFLEET_NO_SEED", "").lower() in ("1", "true", "yes"),
        help="Disable synthetic 48-host demo fleet (also auto-disabled whenever --pmcd-targets or --pmcd-inventory is supplied)",
    )
    args = parser.parse_args()

    def _read_secret_file(path_str: Optional[str]) -> Optional[str]:
        if not path_str:
            return None
        from .edge_bridge import check_private_key_permissions

        p = Path(path_str)
        check_private_key_permissions(p)
        val = p.read_text(encoding="utf-8").strip()
        if not val:
            raise ValueError(f"Secret file is empty: {p}")
        return val

    if args.hmac_secret_file:
        args.hmac_secret = _read_secret_file(args.hmac_secret_file)
    if args.rbac_token_file:
        args.rbac_token = _read_secret_file(args.rbac_token_file)

    archive_root = Path(args.allow_archive_dir) if args.allow_archive_dir else None
    pmcd_specs = []
    if args.pmcd_inventory:
        pmcd_specs.extend(
            load_pmcd_inventory(
                Path(args.pmcd_inventory),
                default_pmproxy_url=args.pmproxy_url,
                allowed_archive_root=archive_root,
            )
        )
    if args.pmcd_targets:
        pmcd_specs.extend(parse_pmcd_targets_arg(args.pmcd_targets, default_pmproxy_url=args.pmproxy_url))

    real_targets_configured = bool(pmcd_specs) or bool(args.no_seed)
    collector = FleetTelemetryCollector(seed_demo_fleet=False) if real_targets_configured else _COLLECTOR

    server_tls_ctx: Optional[ssl.SSLContext] = None
    if args.tls_cert or args.tls_key:
        if not (args.tls_cert and args.tls_key):
            parser.error("--tls-cert and --tls-key must be supplied together")
        server_tls_ctx = build_server_ssl_context(args.tls_cert, args.tls_key, ca_file=args.tls_ca_cert)

    client_tls_ctx: Optional[ssl.SSLContext] = None
    if args.upstream_ca_cert or args.upstream_client_cert:
        client_tls_ctx = build_client_ssl_context(
            ca_file=args.upstream_ca_cert,
            cert_file=args.upstream_client_cert,
            key_file=args.upstream_client_key,
        )

    webhook_emitter = None
    if args.webhook_url:
        from .webhook_emitter import StatelessWebhookEmitter

        webhook_emitter = StatelessWebhookEmitter(
            args.webhook_url,
            secret=args.webhook_secret,
            cooldown_sec=args.webhook_cooldown,
            ssl_context=client_tls_ctx,
        ).start()
        collector.attach_webhook_emitter(webhook_emitter)

    collector.start_sampler(
        interval_sec=1.0,
        upstream_url=args.upstream_url if args.role == "relay" else None,
        hmac_secret=args.hmac_secret,
        ssl_context=client_tls_ctx,
    )
    pmcd_poller: Optional[PmcdFleetPoller] = None
    if pmcd_specs:
        pmcd_poller = PmcdFleetPoller(
            collector,
            pmcd_specs,
            ssl_context=client_tls_ctx,
            rbac_token=args.rbac_token,
            allowed_archive_root=archive_root,
        ).start(interval_sec=args.pmcd_interval)
    server = ResilientFleetHTTPServer((args.host, args.port), FleetRequestHandler)
    server.allowed_hosts = allowed_hosts(args.host, args.allow_host)
    server.hmac_secret = args.hmac_secret
    server.rbac_token = args.rbac_token
    server.upstream_url = args.upstream_url
    server.tls_context = server_tls_ctx
    server.edge_ssl_context = client_tls_ctx
    server.collector = collector
    scheme = "https" if server_tls_ctx is not None else "http"
    mtls_note = " + mTLS" if (server_tls_ctx is not None and args.tls_ca_cert) else ""
    print(f"[pmfleet] Three-Route Fleet Control Tower ({args.role} mode, {scheme.upper()}{mtls_note}) running:")
    if pmcd_specs:
        print(f"  -> Live PMCD / Aggregator Targets:        {len(pmcd_specs)} configured via {args.pmproxy_url} (synthetic demo disabled)")
    print(f"  -> App 1 (Fleet Pill & 3-Across Flyouts): {scheme}://{args.host}:{args.port}/")
    print(f"  -> App 2 (4K 16:9 9-Band Fleet SLO):      {scheme}://{args.host}:{args.port}/slo")
    print(f"  -> App 3 (Weekly Six-Lens Posture):       {scheme}://{args.host}:{args.port}/posture")
    print(f"  -> Fleet Summary API:                     {scheme}://{args.host}:{args.port}/api/fleet/summary")
    print(f"  -> OpenMetrics Stream A:                  {scheme}://{args.host}:{args.port}/metrics")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if webhook_emitter is not None:
            webhook_emitter.stop()
        if pmcd_poller is not None:
            pmcd_poller.close()
        server.server_close()
        collector.close()


if __name__ == "__main__":
    main()
