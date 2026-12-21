"""Centralized Opt-In CISA KEV Catalog Sync & Matcher for pmfleet (Track 3).

Design Contract:
- Edge `pmhost` nodes NEVER fetch directly from cisa.gov (avoids fleet thundering herd
  and keeps edge hosts zero-egress).
- `pmfleet` centralizes explicit opt-in CISA KEV catalog synchronization into a local
  compact JSON index (<= 512 KiB) and matches reported host CVEs centrally.
- Enforces strict URL allowlist, <= 10 MiB download cap, schema validation, and
  Windows-safe atomic replacement with 3-retry PermissionError backoff.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap
MAX_INDEX_BYTES = 512 * 1024  # 512 KiB compact index cap


def default_kev_cache_path() -> Path:
    """Resolve default local cache path for the compact CISA KEV index."""
    env_p = os.environ.get("PMFLEET_KEV_CACHE_PATH", "").strip()
    if env_p:
        return Path(env_p)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "pmfleet" / "cisa_kev_index.json"
    return Path.home() / ".local" / "state" / "pmfleet" / "cisa_kev_index.json"


def _atomic_write_json(target: Path, payload_bytes: bytes) -> None:
    """Atomically write bytes via same-directory temp file + 3-retry PermissionError backoff (Windows AV safe)."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".kev_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        last_err: Optional[OSError] = None
        for delay in (0.0, 0.05, 0.15, 0.30):
            if delay > 0:
                time.sleep(delay)
            try:
                os.replace(tmp_path, target)
                return
            except PermissionError as exc:
                last_err = exc
        if last_err is not None:
            raise last_err
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def build_compact_kev_index(raw_catalog: Dict[str, object]) -> Dict[str, object]:
    """Validate raw CISA KEV JSON and compile a compact CVE lookup index (<= 512 KiB)."""
    vulns = raw_catalog.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Invalid CISA KEV JSON: missing 'vulnerabilities' list")

    cves: Dict[str, Dict[str, str]] = {}
    for entry in vulns:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cveID") or "").strip().upper()
        if not cve_id.startswith("CVE-") or len(cve_id) > 32:
            continue
        cves[cve_id] = {
            "vendor": str(entry.get("vendorProject") or "")[:48],
            "product": str(entry.get("product") or "")[:48],
            "due": str(entry.get("dueDate") or "")[:16],
        }

    index: Dict[str, object] = {
        "schema": "pmfleet.kev_index.v1",
        "catalog_version": str(raw_catalog.get("catalogVersion") or "")[:32],
        "date_released": str(raw_catalog.get("dateReleased") or "")[:32],
        "synced_at": round(time.time(), 1),
        "count": len(cves),
        "cves": cves,
    }
    encoded = json.dumps(index, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_INDEX_BYTES:
        # Trim metadata fields if catalog ever exceeds 512 KiB while preserving CVE ID set
        index["cves"] = {k: {"due": v["due"]} for k, v in cves.items()}
        encoded = json.dumps(index, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_INDEX_BYTES:
            raise ValueError(f"Compact KEV index exceeds {MAX_INDEX_BYTES} byte cap")
    return index


def sync_cisa_kev_catalog(
    cache_path: Optional[Path] = None,
    *,
    timeout_sec: float = 10.0,
    url: str = CISA_KEV_URL,
    fetcher: Optional[Callable[[str, float], bytes]] = None,
) -> Dict[str, object]:
    """Explicit opt-in fetch of the official CISA KEV catalog, compiled & atomically cached locally.

    Strict security invariants:
    - Only allows ``CISA_KEV_URL`` (blocks arbitrary SSRF targets).
    - Caps response read at ``MAX_DOWNLOAD_BYTES`` (10 MiB).
    - Atomic write with Windows ``PermissionError`` retry loop.
    """
    if url != CISA_KEV_URL:
        raise ValueError("Refusing to fetch KEV catalog from non-allowlisted URL")

    if fetcher is not None:
        raw_bytes = fetcher(url, float(timeout_sec))
        if len(raw_bytes) > MAX_DOWNLOAD_BYTES:
            raise ValueError("CISA KEV payload exceeds 10 MiB cap")
    else:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "pmfleet-kev-sync/0.2.0", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=float(timeout_sec)) as resp:
            raw_bytes = resp.read(MAX_DOWNLOAD_BYTES + 1)
        if len(raw_bytes) > MAX_DOWNLOAD_BYTES:
            raise ValueError("CISA KEV payload exceeds 10 MiB cap")

    raw_catalog = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw_catalog, dict):
        raise ValueError("Invalid CISA KEV JSON: root must be an object")

    index = build_compact_kev_index(raw_catalog)
    target = cache_path if cache_path is not None else default_kev_cache_path()
    encoded = json.dumps(index, separators=(",", ":")).encode("utf-8")
    _atomic_write_json(target, encoded)
    return index


def load_kev_catalog(cache_path: Optional[Path] = None) -> Dict[str, object]:
    """Safely load the cached compact CISA KEV index (returns empty catalog on missing/corrupt file)."""
    target = cache_path if cache_path is not None else default_kev_cache_path()
    try:
        with target.open("rb") as fh:
            raw = fh.read(MAX_INDEX_BYTES + 1)
        if len(raw) > MAX_INDEX_BYTES:
            return {"schema": "pmfleet.kev_index.v1", "count": 0, "cves": {}}
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, dict) and isinstance(data.get("cves"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"schema": "pmfleet.kev_index.v1", "count": 0, "cves": {}}


def match_kev_cves(candidate_cves: Iterable[str], catalog: Dict[str, object]) -> List[str]:
    """Return sorted unique CVE IDs from ``candidate_cves`` present in the cached CISA KEV catalog."""
    cves_map = catalog.get("cves")
    if not isinstance(cves_map, dict) or not cves_map:
        return []
    matched = []
    seen = set()
    for raw in candidate_cves:
        if not isinstance(raw, str):
            continue
        cid = raw.strip().upper()
        if cid in cves_map and cid not in seen:
            seen.add(cid)
            matched.append(cid)
    matched.sort()
    return matched
