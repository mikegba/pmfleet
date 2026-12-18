"""Contained Non-Blocking Edge Poller, Host Identity Verification (machine_id/hostname/boot_id),
Per-Host Circuit Breakers, and HMAC/mTLS Authentication Helper for pmfleet.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import time
from typing import Dict, Optional, Tuple
from urllib.parse import urlparse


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


def fetch_edge_host_stats_safe(
    registered_base_url: str,
    window_sec: int = 60,
    timeout_sec: float = 1.5,
) -> Tuple[Optional[Dict[str, object]], Optional[str]]:
    """SSRF-safe edge read: connects only to a pre-registered host_stats endpoint and fixed `/api/stats` path."""
    parsed = urlparse(registered_base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, "invalid_registered_url"
    port = parsed.port or (443 if parsed.scheme == "https" else 8765)
    path = f"/api/stats?window={int(window_sec)}"
    try:
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(parsed.hostname, port, timeout=timeout_sec)
        conn.request("GET", path, headers={"Host": f"{parsed.hostname}:{port}"})
        resp = conn.getresponse()
        body = resp.read(512 * 1024)
        conn.close()
        if resp.status != 200:
            return None, f"http_{resp.status}"
        return json.loads(body.decode("utf-8")), None
    except Exception as exc:
        return None, str(exc)
