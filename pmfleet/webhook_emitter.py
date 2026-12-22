"""Stateless, SSRF-Guarded, HMAC-Signed Outbound Webhook Alert Emitter for pmfleet.

Design & Security Contracts:
- Fires strictly on state transitions with per-alert-key `cooldown_sec` deduplication.
- Reuses `resolve_and_validate_ssrf_target()` + `_open_pinned_connection()` from `edge_bridge.py`:
  connects directly to the pre-validated IP (blocking metadata/link-local/unspecified/multicast
  and DNS rebinding) with `Host` header + TLS SNI, and NEVER follows HTTP 301/302 redirects.
- Signs every JSON payload with HMAC-SHA256 (`X-PMFleet-Timestamp`, `X-PMFleet-Signature`) when
  a secret is configured.
- Uses a bounded `collections.deque(maxlen=max_queue)` + `threading.Condition` for O(1) atomic
  drop-oldest enqueue semantics so slow webhook endpoints never stall or deadlock fleet polling.
- HTTP `200 <= status <= 299` counts as delivery success; any non-2xx status or transport error
  increments `webhook_failures_total` without blocking retries.
- Never leaks unredacted KEV host lists in webhook payloads (emits aggregate counts only).
"""

from __future__ import annotations

import json
import ssl
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .edge_bridge import (
    _open_pinned_connection,
    resolve_and_validate_ssrf_target,
    sign_fleet_payload,
)


class StatelessWebhookEmitter:
    """Bounded async HMAC-SHA256 state-transition webhook emitter for pmfleet."""

    def __init__(
        self,
        webhook_url: str,
        *,
        secret: Optional[str] = None,
        cooldown_sec: float = 300.0,
        timeout_sec: float = 3.0,
        max_queue: int = 256,
        ssl_context: Optional[ssl.SSLContext] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        parsed = urlparse((webhook_url or "").strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid webhook_url: {webhook_url!r}")
        self.webhook_url = webhook_url.strip()
        self._path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        self.secret = secret
        self.cooldown_sec = max(0.0, float(cooldown_sec))
        self.timeout_sec = max(0.2, float(timeout_sec))
        self.max_queue = max(1, int(max_queue))
        self.ssl_context = ssl_context
        self._clock = clock

        self._cond = threading.Condition()
        self._queue: Deque[bytes] = deque(maxlen=self.max_queue)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._state_lock = threading.Lock()
        self._last_fired: Dict[str, float] = {}
        self._prev_burn_firing: bool = False
        self._prev_quorum_ok: bool = True
        self._prev_correlated_keys: set[str] = set()
        self._prev_kev_critical: Optional[int] = None

        self._sent_total: int = 0
        self._failures_total: int = 0
        self._dropped_total: int = 0
        self._last_error: Optional[str] = None

    def start(self) -> "StatelessWebhookEmitter":
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._worker_loop, name="pmfleet-webhook", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        with self._cond:
            self._cond.notify_all()
        t = self._thread
        if t is not None and t.is_alive() and threading.current_thread() is not t:
            t.join(timeout=2.0)

    def emit(
        self,
        alert_key: str,
        event_type: str,
        severity: str,
        summary: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Enqueue a compact JSON alert if outside per-key cooldown; drops oldest on saturation."""
        now = float(self._clock())
        key = (alert_key or event_type).strip()[:128]
        with self._state_lock:
            prev_ts = self._last_fired.get(key)
            if prev_ts is not None and (now - prev_ts) < self.cooldown_sec:
                return False
            self._last_fired[key] = now

        payload_obj: Dict[str, Any] = {
            "schema": "pmfleet.webhook.v1",
            "timestamp": int(now),
            "alert_key": key,
            "event_type": str(event_type)[:64],
            "severity": str(severity)[:16],
            "summary": str(summary)[:256],
            "metadata": dict(metadata or {}),
        }
        payload_bytes = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")

        with self._cond:
            if len(self._queue) >= self.max_queue:
                self._dropped_total += 1
            self._queue.append(payload_bytes)
            self._cond.notify()
        return True

    def evaluate_snapshot_transitions(self, snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluate state transitions on a fleet snapshot and emit deduplicated transition alerts."""
        fired: List[Dict[str, Any]] = []
        slo = snapshot.get("slo_summary") if isinstance(snapshot.get("slo_summary"), dict) else {}
        acct = snapshot.get("accounting") if isinstance(snapshot.get("accounting"), dict) else {}
        attr = snapshot.get("attribution") if isinstance(snapshot.get("attribution"), dict) else {}
        exp = snapshot.get("exposure_summary") if isinstance(snapshot.get("exposure_summary"), dict) else {}

        # 1. Multi-window burn-rate page transition (fast >= 14.4x or slow >= 6.0x)
        b1 = float(slo.get("burn_rate_1h") or 0.0)
        b6 = float(slo.get("burn_rate_6h") or 0.0)
        burn_firing = (b1 >= 14.4) or (b6 >= 6.0)
        with self._state_lock:
            was_burn = self._prev_burn_firing
            self._prev_burn_firing = burn_firing
        if burn_firing and not was_burn:
            evt = {
                "alert_key": "burn_rate:cohort_page",
                "event_type": "COHORT_BURN_RATE_PAGE",
                "severity": "CRITICAL",
                "summary": f"Fleet error budget burn rate breached page threshold (1h={b1}x, 6h={b6}x)",
                "metadata": {"burn_rate_1h": b1, "burn_rate_6h": b6},
            }
            if self.emit(**evt):
                fired.append(evt)

        # 2. Dark-host quorum loss transition (True -> False)
        quorum_ok = bool(acct.get("quorum_ok", True))
        with self._state_lock:
            was_quorum = self._prev_quorum_ok
            self._prev_quorum_ok = quorum_ok
        if (not quorum_ok) and was_quorum:
            dark_n = int(acct.get("n_dark_unexpected") or 0)
            comp = float(acct.get("completeness_pct") or 0.0)
            evt = {
                "alert_key": "quorum:loss",
                "event_type": "DARK_HOST_QUORUM_LOSS",
                "severity": "CRITICAL",
                "summary": f"Fleet telemetry quorum lost (completeness={comp}%, dark_hosts={dark_n})",
                "metadata": {"completeness_pct": comp, "n_dark_unexpected": dark_n},
            }
            if self.emit(**evt):
                fired.append(evt)

        # 3. Correlated G-test cohort incident transition
        cur_corr: set[str] = set()
        if str(attr.get("classification") or "") == "CORRELATED_COHORT_INCIDENT":
            findings = attr.get("findings") if isinstance(attr.get("findings"), list) else []
            for f in findings[:4]:
                if not isinstance(f, dict):
                    continue
                ckey = f"{f.get('dimension', 'cohort')}={f.get('value', 'unknown')}:{f.get('domain', 'any')}"
                cur_corr.add(ckey)
        with self._state_lock:
            new_corr = cur_corr - self._prev_correlated_keys
            self._prev_correlated_keys = cur_corr
        for ck in sorted(new_corr):
            evt = {
                "alert_key": f"correlated:{ck}",
                "event_type": "CORRELATED_COHORT_INCIDENT",
                "severity": "CRITICAL",
                "summary": f"Correlated G-test cohort incident detected on {ck}",
                "metadata": {"cohort": ck},
            }
            if self.emit(**evt):
                fired.append(evt)

        # 4. New KEV critical exposure increase (aggregate counts ONLY — never leaking host IDs)
        kev_cnt = int(exp.get("lens3_kev_critical") or 0)
        with self._state_lock:
            prev_kev = self._prev_kev_critical
            self._prev_kev_critical = kev_cnt
        if prev_kev is not None and kev_cnt > prev_kev:
            evt = {
                "alert_key": "posture:kev_increase",
                "event_type": "KEV_EXPOSURE_INCREASED",
                "severity": "WARNING",
                "summary": f"Aggregate KEV critically exposed host count increased from {prev_kev} to {kev_cnt}",
                "metadata": {"previous_count": prev_kev, "current_count": kev_cnt},
            }
            if self.emit(**evt):
                fired.append(evt)

        return fired

    def deliver_once(self, payload_bytes: bytes) -> Tuple[bool, str]:
        """Synchronously send one IP-pinned, no-redirect HTTP/HTTPS POST webhook."""
        resolved, err = resolve_and_validate_ssrf_target(self.webhook_url, default_http_port=80)
        if err is not None or resolved is None:
            self._record_failure(f"ssrf_blocked:{err}")
            return False, f"ssrf_blocked:{err}"
        scheme, orig_host, pinned_ip, port = resolved
        headers: Dict[str, str] = {
            "Host": f"{orig_host}:{port}",
            "Content-Type": "application/json",
            "Content-Length": str(len(payload_bytes)),
            "User-Agent": "pmfleet-webhook/0.3.0",
        }
        if self.secret:
            sig, ts = sign_fleet_payload(payload_bytes, self.secret)
            headers["X-PMFleet-Timestamp"] = str(ts)
            headers["X-PMFleet-Signature"] = sig

        conn = None
        try:
            conn = _open_pinned_connection(
                scheme,
                orig_host,
                pinned_ip,
                port,
                timeout_sec=self.timeout_sec,
                ssl_context=self.ssl_context,
            )
            # http.client never auto-follows HTTP 301/302 redirects
            conn.request("POST", self._path, body=payload_bytes, headers=headers)
            resp = conn.getresponse()
            resp.read(4096)
            if 200 <= resp.status <= 299:
                with self._state_lock:
                    self._sent_total += 1
                    self._last_error = None
                return True, f"http_{resp.status}"
            self._record_failure(f"http_{resp.status}")
            return False, f"http_{resp.status}"
        except Exception as exc:
            self._record_failure(str(exc))
            return False, str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _record_failure(self, err: str) -> None:
        with self._state_lock:
            self._failures_total += 1
            self._last_error = err[:160]

    def _worker_loop(self) -> None:
        while True:
            payload: Optional[bytes] = None
            with self._cond:
                while not self._queue and not self._stop_event.is_set():
                    self._cond.wait(timeout=0.5)
                if self._queue:
                    payload = self._queue.popleft()
                elif self._stop_event.is_set():
                    return
            if payload is not None:
                self.deliver_once(payload)

    def stats(self) -> Dict[str, Any]:
        with self._cond:
            queued = len(self._queue)
            dropped = self._dropped_total
        with self._state_lock:
            return {
                "queued": queued,
                "sent_total": self._sent_total,
                "failures_total": self._failures_total,
                "dropped_total": dropped,
                "last_error": self._last_error,
            }
