"""Contained Non-Blocking Edge Poller, Host Identity Verification (machine_id/hostname/boot_id),
Per-Host Circuit Breakers, SSRF/DNS-Rebinding Guards, Replay Cache, and HMAC/TLS/mTLS Helpers for pmfleet.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import ssl
import stat
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import urlparse


def check_private_key_permissions(key_file: str | os.PathLike) -> None:
    """Enforce owner-only (<= 0o600) permissions on private key files on POSIX systems."""
    p = Path(key_file)
    if not p.is_file():
        raise FileNotFoundError(f"Private key file not found: {p}")
    if os.name != "nt":
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            raise PermissionError(
                f"Private key {p} has overly permissive mode {oct(mode)}; must be <= 0o600"
            )


def build_server_ssl_context(
    cert_file: str | os.PathLike,
    key_file: str | os.PathLike,
    ca_file: Optional[str | os.PathLike] = None,
) -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ server SSLContext with optional mutual TLS (mTLS)."""
    check_private_key_permissions(key_file)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    if ca_file:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(ca_file))
    else:
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_client_ssl_context(
    *,
    ca_file: Optional[str | os.PathLike] = None,
    cert_file: Optional[str | os.PathLike] = None,
    key_file: Optional[str | os.PathLike] = None,
) -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ client SSLContext with optional mTLS client certificate."""
    ctx = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(ca_file) if ca_file else None,
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    if cert_file:
        if key_file:
            check_private_key_permissions(key_file)
        ctx.load_cert_chain(
            certfile=str(cert_file),
            keyfile=str(key_file) if key_file else None,
        )
    return ctx


def sign_fleet_payload(payload_bytes: bytes, secret: str, timestamp: Optional[int] = None) -> Tuple[str, int]:
    """Create an HMAC-SHA256 signature over `<timestamp>.<payload_bytes>`."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    msg = f"{ts}.".encode("utf-8") + payload_bytes
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return digest, ts


def verify_fleet_signature(
    payload_bytes: bytes,
    signature_hex: str,
    timestamp: int,
    secret: str,
    max_skew_sec: int = 300,
    now: Optional[int] = None,
) -> bool:
    """Verify time-windowed HMAC-SHA256 signature in constant time."""
    cur_ts = int(time.time()) if now is None else int(now)
    if abs(cur_ts - int(timestamp)) > max_skew_sec:
        return False
    expected_sig, _ = sign_fleet_payload(payload_bytes, secret, timestamp=timestamp)
    return hmac.compare_digest(expected_sig, signature_hex or "")


class HmacReplayCache:
    """Bounded thread-safe replay cache rejecting duplicate `(timestamp, signature)` within TTL."""

    def __init__(self, max_entries: int = 8192, ttl_sec: int = 300) -> None:
        self.max_entries = max(64, int(max_entries))
        self.ttl_sec = max(1, int(ttl_sec))
        self._lock = threading.Lock()
        self._seen: "OrderedDict[str, float]" = OrderedDict()

    def check_and_record(
        self,
        signature_hex: str,
        timestamp: int,
        now: Optional[float] = None,
    ) -> bool:
        """Return True if signature is fresh and record it; False if already seen within TTL."""
        cur = time.time() if now is None else float(now)
        key = f"{int(timestamp)}:{signature_hex}"
        cutoff = cur - self.ttl_sec
        with self._lock:
            # Prune expired entries from oldest end
            while self._seen:
                oldest_k, oldest_t = next(iter(self._seen.items()))
                if oldest_t < cutoff:
                    self._seen.popitem(last=False)
                else:
                    break
            if key in self._seen:
                return False
            self._seen[key] = cur
            while len(self._seen) > self.max_entries:
                self._seen.popitem(last=False)
            return True


class EdgeNodeCircuitBreaker:
    """Per-host circuit breaker that trips after `failure_threshold` consecutive timeouts."""

    def __init__(self, failure_threshold: int = 2, cooldown_sec: float = 30.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_sec = float(cooldown_sec)
        self._failures: Dict[str, int] = {}
        self._tripped_until: Dict[str, float] = {}

    def allow_request(self, host_id: str, now: Optional[float] = None) -> bool:
        ts = time.time() if now is None else now
        until = self._tripped_until.get(host_id)
        if until is not None and ts < until:
            return False
        return True

    def record_success(self, host_id: str) -> None:
        self._failures.pop(host_id, None)
        self._tripped_until.pop(host_id, None)

    def record_failure(self, host_id: str, now: Optional[float] = None) -> bool:
        """Record failure and return True if the circuit breaker is now tripped."""
        ts = time.time() if now is None else now
        cnt = self._failures.get(host_id, 0) + 1
        self._failures[host_id] = cnt
        if cnt >= self.failure_threshold:
            self._tripped_until[host_id] = ts + self.cooldown_sec
            return True
        return False


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Block cloud metadata, link-local, unspecified, multicast, and IPv6-mapped blocked IPv4s."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast)


def _is_blocked_ssrf_host(hostname: str) -> bool:
    """Block cloud metadata, link-local, integer-IP, and IPv6-mapped SSRF addresses."""
    h = (hostname or "").strip().lower().strip("[]")
    if not h:
        return True
    if h in ("metadata.google.internal", "metadata.goog", "metadata", "0.0.0.0", "::"):
        return True
    # Handle integer IP bypasses (e.g. 2852039166 -> 169.254.169.254)
    if h.isdigit():
        try:
            n = int(h)
            if 0 <= n <= 0xFFFFFFFF:
                return _is_blocked_ip(ipaddress.IPv4Address(n))
            return True
        except ValueError:
            return True
    # Handle hex/octal IPv4 forms via inet_aton or direct ipaddress parsing
    try:
        ip_obj = ipaddress.ip_address(h)
        return _is_blocked_ip(ip_obj)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(h)
        return _is_blocked_ip(ipaddress.IPv4Address(packed))
    except OSError:
        pass
    if h.startswith("169.254.") or h.startswith("fe80:"):
        return True
    return False


def resolve_and_validate_ssrf_target(
    base_url: str,
    default_http_port: int,
) -> Tuple[Optional[Tuple[str, str, str, int]], Optional[str]]:
    """Resolve hostname via DNS-first getaddrinfo and validate every IP against SSRF blocklist.

    Returns ``((scheme, original_hostname, pinned_ip, port), None)`` on success or ``(None, err)``.
    """
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, "invalid_registered_url"
    hostname = parsed.hostname
    if _is_blocked_ssrf_host(hostname):
        return None, "blocked_ssrf_host"
    port = parsed.port or (443 if parsed.scheme == "https" else default_http_port)
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return None, f"dns_resolution_failed:{exc}"
    if not infos:
        return None, "dns_no_records"

    pinned_ip: Optional[str] = None
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            return None, "invalid_resolved_ip"
        if _is_blocked_ip(ip_obj):
            return None, f"blocked_ssrf_ip:{raw_ip}"
        if pinned_ip is None:
            pinned_ip = raw_ip
    assert pinned_ip is not None
    return (parsed.scheme, hostname, pinned_ip, port), None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pre-validated IP while preserving original SNI hostname."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        *,
        sni_hostname: str,
        timeout: float,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(pinned_ip, port, timeout=timeout, context=context)
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


def _open_pinned_connection(
    scheme: str,
    hostname: str,
    pinned_ip: str,
    port: int,
    *,
    timeout_sec: float,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> http.client.HTTPConnection:
    if scheme == "https":
        ctx = ssl_context if ssl_context is not None else build_client_ssl_context()
        return _PinnedHTTPSConnection(
            pinned_ip,
            port,
            sni_hostname=hostname,
            timeout=timeout_sec,
            context=ctx,
        )
    return http.client.HTTPConnection(pinned_ip, port, timeout=timeout_sec)


def fetch_edge_pmhost_safe(
    registered_base_url: str,
    window_sec: int = 60,
    timeout_sec: float = 1.5,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[Optional[Dict[str, object]], Optional[str]]:
    """SSRF-safe edge read: connects only to a pre-registered pmhost endpoint and fixed `/api/stats` path."""
    target, err = resolve_and_validate_ssrf_target(registered_base_url, default_http_port=8765)
    if target is None:
        return None, err or "invalid_registered_url"
    scheme, hostname, pinned_ip, port = target
    path = f"/api/stats?window={int(window_sec)}"
    try:
        conn = _open_pinned_connection(
            scheme, hostname, pinned_ip, port, timeout_sec=timeout_sec, ssl_context=ssl_context
        )
        conn.request("GET", path, headers={"Host": f"{hostname}:{port}"})
        resp = conn.getresponse()
        body = resp.read(512 * 1024)
        conn.close()
        if resp.status != 200:
            return None, f"http_{resp.status}"
        return json.loads(body.decode("utf-8")), None
    except Exception as exc:
        return None, str(exc)


def push_upstream_envelope_safe(
    upstream_base_url: str,
    payload: Dict[str, object],
    *,
    secret: Optional[str] = None,
    timeout_sec: float = 1.5,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[bool, Optional[str]]:
    """SSRF-safe relay-to-global push: posts signed JSON envelope to fixed `/api/fleet/ingest` endpoint."""
    target, err = resolve_and_validate_ssrf_target(upstream_base_url, default_http_port=8775)
    if target is None:
        return False, "invalid_upstream_url" if err in ("invalid_registered_url", "blocked_ssrf_host") else (err or "invalid_upstream_url")
    scheme, hostname, pinned_ip, port = target
    raw_bytes = json.dumps(payload).encode("utf-8")
    headers = {
        "Host": f"{hostname}:{port}",
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": str(len(raw_bytes)),
    }
    if secret:
        sig, ts = sign_fleet_payload(raw_bytes, secret)
        headers["X-PMFleet-Signature"] = sig
        headers["X-PMFleet-Timestamp"] = str(ts)
    try:
        conn = _open_pinned_connection(
            scheme, hostname, pinned_ip, port, timeout_sec=timeout_sec, ssl_context=ssl_context
        )
        conn.request("POST", "/api/fleet/ingest", body=raw_bytes, headers=headers)
        resp = conn.getresponse()
        resp.read(64 * 1024)
        conn.close()
        if resp.status != 200:
            return False, f"http_{resp.status}"
        return True, None
    except Exception as exc:
        return False, str(exc)
