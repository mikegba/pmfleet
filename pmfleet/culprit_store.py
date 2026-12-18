"""Bounded SQLite WAL + In-Memory LRU Ring Buffer for Conditional Top-K Culprit Envelopes (Plane B).

Stores same-minute Top-5 process/service/unit/launchd culprits and Top-5 breaching TCP sockets
only when a host enters WATCH, WARNING, or CRITICAL (or breaches an SLI minute), preventing
O(hosts * processes * sockets) cardinality explosion in central TSDBs.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import OrderedDict
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional


def default_culprit_db_path() -> Path:
    """Return the default persistent SQLite WAL path for Plane B culprit envelopes."""
    env_override = os.environ.get("PMFLEET_CULPRIT_DB_PATH", "").strip()
    if env_override:
        return Path(env_override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~\\AppData\\Local")
        return Path(base) / "pmfleet" / "culprits.sqlite3"
    state_home = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return Path(state_home) / "pmfleet" / "culprits.sqlite3"


class CulpritStore:
    """Thread-safe in-memory LRU ring + optional SQLite WAL backing store for Plane B culprits."""

    def __init__(self, db_path: Optional[Path] = None, max_hosts_in_memory: int = 2048) -> None:
        self._lock = threading.Lock()
        self._max_hosts = max(64, int(max_hosts_in_memory))
        self._latest_by_host: "OrderedDict[str, Dict[str, object]]" = OrderedDict()
        self._db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS culprit_envelopes (
                    host_id TEXT PRIMARY KEY,
                    ts REAL NOT NULL,
                    severity TEXT NOT NULL,
                    primary_domain TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def record_envelope(
        self,
        host_id: str,
        *,
        severity: str,
        primary_domain: str,
        top_processes: List[Dict[str, object]],
        top_sockets: List[Dict[str, object]],
        breached_slis: List[str],
        ts: Optional[float] = None,
    ) -> Dict[str, object]:
        now = time.time() if ts is None else float(ts)
        envelope: Dict[str, object] = {
            "host_id": host_id,
            "timestamp": now,
            "severity": severity,
            "primary_domain": primary_domain,
            "breached_slis": list(breached_slis),
            "top_processes": list(top_processes[:5]),
            "top_sockets": list(top_sockets[:5]),
        }
        with self._lock:
            if host_id in self._latest_by_host:
                self._latest_by_host.move_to_end(host_id)
            self._latest_by_host[host_id] = envelope
            while len(self._latest_by_host) > self._max_hosts:
                self._latest_by_host.popitem(last=False)

            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT INTO culprit_envelopes (host_id, ts, severity, primary_domain, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(host_id) DO UPDATE SET
                        ts=excluded.ts,
                        severity=excluded.severity,
                        primary_domain=excluded.primary_domain,
                        payload_json=excluded.payload_json
                    """,
                    (host_id, now, severity, primary_domain, json.dumps(envelope)),
                )
                self._conn.commit()
        return envelope

    def get_host_envelope(self, host_id: str) -> Optional[Dict[str, object]]:
        with self._lock:
            env = self._latest_by_host.get(host_id)
            if env is not None:
                return dict(env)
            if self._conn is not None:
                cur = self._conn.execute(
                    "SELECT payload_json FROM culprit_envelopes WHERE host_id = ?", (host_id,)
                )
                row = cur.fetchone()
                if row:
                    return json.loads(row[0])
        return None

    def get_cohort_envelopes(self, host_ids: Optional[List[str]] = None) -> List[Dict[str, object]]:
        with self._lock:
            if host_ids is None:
                return [dict(v) for v in reversed(self._latest_by_host.values())]
            allowed = set(host_ids)
            return [
                dict(v)
                for k, v in reversed(self._latest_by_host.items())
                if k in allowed
            ]

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
