"""Multi-Target PCP pmcd & Hierarchical Aggregator Poller for pmfleet.

Polls:
1. Direct host `pmcd` daemons (`kind="pmcd_host"`) via `pmproxy` HTTP/HTTPS PMAPI
   (`/pmapi/context?hostspec=...`, `/pmapi/metric`, `/pmapi/fetch`).
2. Aggregator `pmcd` / `pmproxy` gateway nodes (`kind="pmcd_aggregator"`): expands
   configured downstream child `pmcd` targets routed through the aggregator's `pmproxy`,
   and polls the aggregator `pmcd` itself (plus optional instance-domain child metrics).
3. Lower-tier `pmfleet` relay coordinators (`kind="pmfleet_relay"`): pulls `/api/fleet/summary`
   with DNS-first SSRF protection, strict `<relay_id>:<child>` namespace isolation, and
   ancestor cycle detection.

Auto-disables the 48-host synthetic demo fleet whenever real targets are configured and
pre-registers all expected targets in `FleetRegistry` so unreachable targets surface
honestly as `DARK` / `STALE` (Contracts F1/F2/F5).
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import json
import math
import re
import ssl
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .apfs_utils import filter_and_deduplicate_darwin_mounts
from .darwin_quirks import DarwinQuirkDetector
from .edge_bridge import _open_pinned_connection, resolve_and_validate_ssrf_target
from .pmcd_client import (
    DEFAULT_PMPROXY_URL,
    CounterRateTracker,
    PmcdPmapiClient,
    scale_space_to_bytes,
    scale_time_to_seconds,
    validate_archivefile,
    validate_hostspec,
)
from .registry import HostInventoryRecord

MAX_INVENTORY_BYTES = 1024 * 1024  # 1 MiB cap
MAX_RELAY_SUMMARY_BYTES = 2 * 1024 * 1024  # 2 MiB cap
TIER2_MAX_RESPONSE_BYTES = 512 * 1024  # 512 KiB Tier 2 culprit cap
TIER2_MAX_HOSTS_PER_CYCLE = 16
TIER2_COOLDOWN_SEC = 30.0
POSTURE_TTL_SEC = 900.0
MAX_CLIENT_POOL = 128
DARK_BACKOFF_BASE_SEC = 30.0
DARK_BACKOFF_MAX_SEC = 120.0
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._:-]")

FLEET_PMCD_METRICS: Tuple[str, ...] = (
    "hinv.ncpu",
    "hinv.physmem",
    "kernel.uname.sysname",
    "kernel.uname.release",
    "kernel.uname.nodename",
    "kernel.uname.machine",
    "kernel.all.cpu.user",
    "kernel.all.cpu.nice",
    "kernel.all.cpu.sys",
    "kernel.all.cpu.idle",
    "kernel.all.cpu.dpc",
    "kernel.all.cpu.intr",
    "kernel.all.cpu.irq.soft",
    "kernel.all.cpu.irq.hard",
    "kernel.all.cpu.steal",
    "kernel.all.runnable",
    "proc.runq.runnable",
    "kernel.all.load",
    "kernel.all.nprocs",
    "thermal.pressure.level",
    "kernel.all.pressure.cpu.some.avg",
    "kernel.all.pressure.memory.full.avg",
    "kernel.all.pressure.io.full.avg",
    "darwin.pressure.cpu.some",
    "darwin.pressure.memory.full",
    "darwin.pressure.io.full",
    "mem.physmem",
    "mem.util.used",
    "mem.util.free",
    "mem.util.inactive",
    "mem.util.available",
    "mem.available",
    "mem.pressure.level",
    "mem.pressure.available",
    "mem.compressor.thrashing_detected",
    "mem.pageins",
    "swap.used",
    "swap.pagesin",
    "vfs.files.count",
    "vfs.files.max",
    "disk.all.read",
    "disk.all.write",
    "disk.all.read_time",
    "disk.all.write_time",
    "disk.all.total_read_time",
    "disk.all.total_write_time",
    "disk.dev.await",
    "darwin.disk.all.await",
    "filesys.full",
    "filesys.capacity",
    "filesys.avail",
    "filesys.mountdir",
    "filesys.type",
    "network.all.total.packets",
    "network.tcp.activeopens",
    "network.tcp.passiveopens",
    "network.tcp.insegs",
    "network.tcp.outsegs",
    "network.tcp.retranssegs",
    "network.tcpconn.established",
    "network.tcpconn.close_wait",
)

FLEET_TIER2_PROC_METRICS: Tuple[str, ...] = (
    "proc.psinfo.pid",
    "proc.psinfo.cmd",
    "proc.psinfo.utime",
    "proc.psinfo.stime",
    "proc.memory.rss",
    "process.psinfo.pid",
    "process.psinfo.cpu_time",
    "process.memory.rss",
)

FLEET_TIER2_SOCKET_METRICS: Tuple[str, ...] = (
    "network.persocket.state",
    "network.persocket.src",
    "network.persocket.dst",
    "network.persocket.round_trip.rtt",
    "network.persocket.sendq",
    "network.persocket.pid",
    "network.persocket.backoff",
)

FLEET_POSTURE_METRICS: Tuple[str, ...] = (
    "json.pmhost_posture.lens2_software_rung",
    "json.pmhost_posture.lens3_patch_rung",
    "json.pmhost_posture.lens4_config_rung",
    "json.pmhost_posture.lens5_security_rung",
    "json.pmhost_posture.lens6_observability_rung",
    "json.pmhost_posture.days_to_eos",
    "json.pmhost_posture.reboot_pending",
    "json.pmhost_posture.kev_count",
    "json.pmhost_posture.patch_latency_days",
    "json.pmhost_posture.failed_controls_count",
    "mmv.pmhost_posture.lens2_software_rung",
    "mmv.pmhost_posture.lens3_patch_rung",
    "mmv.pmhost_posture.lens4_config_rung",
    "mmv.pmhost_posture.lens5_security_rung",
    "mmv.pmhost_posture.lens6_observability_rung",
    "mmv.pmhost_posture.days_to_eos",
    "mmv.pmhost_posture.reboot_pending",
    "mmv.pmhost_posture.kev_count",
    "mmv.pmhost_posture.patch_latency_days",
    "mmv.pmhost_posture.failed_controls_count",
)

_POSTURE_RUNGS: Dict[str, Tuple[str, str, str]] = {
    "software": ("Current", "Lagging", "End of life"),
    "patch": ("Patched", "Exposed", "Critically exposed"),
    "config": ("Sound", "Fragile", "Hazardous"),
    "security": ("Hardened", "Baseline", "Weak"),
    "observability": ("Diagnosable", "Partial", "Blind"),
}


def _posture_rung_to_state(lens_key: str, rung: Optional[float]) -> Optional[str]:
    if rung is None:
        return None
    rungs = _POSTURE_RUNGS[lens_key]
    idx = max(0, min(len(rungs) - 1, int(round(rung))))
    return rungs[idx]


def _pick_posture_num(raw: Dict[str, List[Tuple[Optional[int], Any]]], suffix: str) -> Optional[float]:
    for prefix in ("json.pmhost_posture.", "mmv.pmhost_posture."):
        v = _first_num(raw, prefix + suffix)
        if v is not None:
            return v
    return None


def _clean_id(raw: str, max_len: int = 96) -> str:
    cleaned = _SAFE_ID_RE.sub("-", (raw or "").strip())
    return cleaned.strip("-")[:max_len] or "host-unknown"


def _detect_os(sysname: str) -> str:
    s = (sysname or "").strip().lower()
    if "darwin" in s or "macos" in s or s.startswith("mac"):
        return "darwin"
    if "linux" in s:
        return "linux"
    if s.startswith("win") or "windows" in s or "mingw" in s or "msys" in s:
        return "windows"
    return "unknown"


def _first_num(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> Optional[float]:
    rows = values.get(name)
    if not rows:
        return None
    v = rows[0][1]
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _first_int(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> Optional[int]:
    rows = values.get(name)
    if not rows:
        return None
    v = rows[0][1]
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, float) and math.isfinite(v):
        return int(v)
    return None


def _first_str(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> str:
    rows = values.get(name)
    if not rows:
        return ""
    v = rows[0][1]
    return str(v).strip() if v is not None else ""


@dataclass(frozen=True)
class PmcdTargetSpec:
    """Configuration for a single host pmcd, pmlogger archive, aggregator tier, or lower-tier pmfleet relay."""

    host_id: str
    kind: str = "pmcd_host"  # "pmcd_host" | "pmcd_archive" | "pmcd_aggregator" | "pmfleet_relay"
    pmcd_host: str = ""
    archivefile: str = ""
    pmproxy_url: str = DEFAULT_PMPROXY_URL
    url: str = ""
    role: str = "general"
    region: str = "local"
    az: str = "local-az1"
    rack: str = "R01"
    parent_aggregator: str = ""
    metrics_prefix: str = ""
    allowed_child_hosts: Tuple[str, ...] = field(default_factory=tuple)


def parse_pmcd_targets_arg(
    targets_csv: str,
    *,
    default_pmproxy_url: str = DEFAULT_PMPROXY_URL,
) -> List[PmcdTargetSpec]:
    """Parse comma-separated `host[:port]` pmcd targets from CLI `--pmcd-targets`."""
    out: List[PmcdTargetSpec] = []
    seen: Set[str] = set()
    for raw_item in (targets_csv or "").split(","):
        tok = raw_item.strip()
        if not tok:
            continue
        hs = validate_hostspec(tok)
        hid = _clean_id(hs.replace(":", "-"))
        if hid in seen:
            continue
        seen.add(hid)
        out.append(
            PmcdTargetSpec(
                host_id=hid,
                kind="pmcd_host",
                pmcd_host=hs,
                pmproxy_url=default_pmproxy_url,
            )
        )
    return out


def _expand_inventory_entries(
    entries: Sequence[Dict[str, Any]],
    *,
    default_pmproxy_url: str,
    allowed_archive_root: Optional[Path] = None,
    parent_id: str = "",
    parent_region: str = "local",
    parent_az: str = "local-az1",
    parent_rack: str = "R01",
    depth: int = 0,
    seen_ids: Optional[Set[str]] = None,
) -> List[PmcdTargetSpec]:
    if depth > 3:
        raise ValueError("pmfleet inventory hierarchy exceeds maximum nesting depth (3)")
    seen = seen_ids if seen_ids is not None else set()
    specs: List[PmcdTargetSpec] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        kind = str(entry.get("kind") or "pmcd_host").strip().lower()
        if kind not in ("pmcd_host", "pmcd_archive", "pmcd_aggregator", "pmfleet_relay"):
            raise ValueError(f"Unsupported inventory target kind: {kind!r}")
        pmproxy_url = str(entry.get("pmproxy_url") or default_pmproxy_url).strip()
        region = str(entry.get("region") or parent_region)[:32]
        az = str(entry.get("az") or parent_az)[:32]
        rack = str(entry.get("rack") or parent_rack)[:16]
        role = str(entry.get("role") or ("aggregator" if kind in ("pmcd_aggregator", "pmfleet_relay") else "general"))[:32]
        pmcd_host_raw = str(entry.get("pmcd_host") or "").strip()
        pmcd_host = validate_hostspec(pmcd_host_raw) if pmcd_host_raw else ""
        archive_raw = str(entry.get("archivefile") or "").strip()
        archive_path = ""
        if kind == "pmcd_archive":
            if not archive_raw:
                raise ValueError("pmcd_archive target requires non-empty 'archivefile'")
            if allowed_archive_root is None:
                raise ValueError("pmcd_archive targets require --allow-archive-dir (PMFLEET_ARCHIVE_ROOT)")
            archive_path = validate_archivefile(archive_raw, allowed_archive_root)
        relay_url = str(entry.get("url") or "").strip()
        raw_hid = str(entry.get("host_id") or pmcd_host or archive_path or relay_url or "target")
        hid = _clean_id(raw_hid)
        if hid in seen:
            raise ValueError(f"Duplicate or cyclic target host_id in inventory: {hid!r}")
        seen.add(hid)

        if kind == "pmcd_host" and not pmcd_host:
            raise ValueError(f"pmcd_host target {hid!r} requires non-empty 'pmcd_host'")
        if kind == "pmfleet_relay" and not relay_url:
            raise ValueError(f"pmfleet_relay target {hid!r} requires non-empty 'url'")

        allowed_children = tuple(
            _clean_id(str(c))
            for c in (entry.get("allowed_child_hosts") or [])
            if isinstance(c, str) and c.strip()
        )
        metrics_prefix = str(entry.get("metrics_prefix") or "").strip()[:64]
        if metrics_prefix and not re.match(r"^[A-Za-z0-9_.]+$", metrics_prefix):
            raise ValueError(f"Invalid metrics_prefix for {hid!r}: {metrics_prefix!r}")

        specs.append(
            PmcdTargetSpec(
                host_id=hid,
                kind=kind,
                pmcd_host=pmcd_host,
                archivefile=archive_path,
                pmproxy_url=pmproxy_url,
                url=relay_url,
                role=role,
                region=region,
                az=az,
                rack=rack,
                parent_aggregator=parent_id,
                metrics_prefix=metrics_prefix,
                allowed_child_hosts=allowed_children,
            )
        )
        children = entry.get("children")
        if isinstance(children, list) and children:
            specs.extend(
                _expand_inventory_entries(
                    children,
                    default_pmproxy_url=pmproxy_url,
                    allowed_archive_root=allowed_archive_root,
                    parent_id=hid,
                    parent_region=region,
                    parent_az=az,
                    parent_rack=rack,
                    depth=depth + 1,
                    seen_ids=seen,
                )
            )
    return specs


def load_pmcd_inventory(
    inventory_path: Path,
    *,
    default_pmproxy_url: str = DEFAULT_PMPROXY_URL,
    allowed_archive_root: Optional[Path] = None,
) -> List[PmcdTargetSpec]:
    """Load and validate a `pmfleet.inventory.v1` JSON file (<= 1 MiB)."""
    with inventory_path.open("rb") as fh:
        raw = fh.read(MAX_INVENTORY_BYTES + 1)
    if len(raw) > MAX_INVENTORY_BYTES:
        raise ValueError(f"Inventory file exceeds {MAX_INVENTORY_BYTES} byte limit")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
        raise ValueError("Inventory JSON must be an object with a 'targets' list")
    eff_pmproxy = str(data.get("default_pmproxy_url") or default_pmproxy_url).strip()
    return _expand_inventory_entries(
        data["targets"],
        default_pmproxy_url=eff_pmproxy,
        allowed_archive_root=allowed_archive_root,
    )


class PmcdFleetPoller:
    """Concurrent off-hot-path poller ingesting live pmcd daemons and aggregator tiers into pmfleet."""

    def __init__(
        self,
        collector: Any,
        targets: Sequence[PmcdTargetSpec],
        *,
        timeout_sec: float = 4.0,
        ssl_context: Optional[ssl.SSLContext] = None,
        auth_token: Optional[str] = None,
        allow_insecure_pmproxy: bool = False,
        rbac_token: Optional[str] = None,
        allowed_archive_root: Optional[Path] = None,
        max_workers: Optional[int] = None,
        max_client_pool: int = MAX_CLIENT_POOL,
        tier2_max_hosts_per_cycle: int = TIER2_MAX_HOSTS_PER_CYCLE,
        tier2_cooldown_sec: float = TIER2_COOLDOWN_SEC,
        posture_ttl_sec: float = POSTURE_TTL_SEC,
    ) -> None:
        self.collector = collector
        self.targets: List[PmcdTargetSpec] = list(targets)
        self.timeout_sec = max(0.3, float(timeout_sec))
        self.ssl_context = ssl_context
        self.auth_token = (auth_token or "").strip() or None
        self.allow_insecure_pmproxy = bool(allow_insecure_pmproxy)
        self.rbac_token = rbac_token
        self.allowed_archive_root = allowed_archive_root
        self._max_client_pool = max(8, int(max_client_pool))
        self._tier2_max_hosts_per_cycle = max(1, int(tier2_max_hosts_per_cycle))
        self._tier2_cooldown_sec = max(2.0, float(tier2_cooldown_sec))
        self._posture_ttl_sec = max(60.0, float(posture_ttl_sec))

        workers = max_workers if max_workers is not None else min(32, max(2, len(self.targets)))
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="pmfleet-pmcd"
        )
        self._clients_lock = threading.Lock()
        self._clients: "OrderedDict[Tuple[str, str], PmcdPmapiClient]" = OrderedDict()
        self._client_refs: Dict[Tuple[str, str], int] = {}
        self._rates: Dict[str, CounterRateTracker] = {}
        self._discovered: Dict[str, List[str]] = {}
        self._quirks: Dict[str, DarwinQuirkDetector] = {}
        self._prev_thrash: Dict[str, float] = {}
        self._in_flight: Set[str] = set()
        self._backoff_until: Dict[str, float] = {}
        self._fail_streaks: Dict[str, int] = {}
        self._tier2_last: Dict[str, float] = {}
        self._posture_last: Dict[str, float] = {}
        self._posture_cache: Dict[str, Dict[str, Any]] = {}
        self._cycle_breaches: List[Tuple[float, PmcdTargetSpec, List[str]]] = []
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._closed = False
        self.register_expected_targets()

    def register_expected_targets(self) -> None:
        """Pre-register configured pmcd targets with `os_kind='unknown'` and `last_sample_ts=0.0` so down hosts show as DARK."""
        with self.collector._lock:
            for spec in self.targets:
                if spec.kind == "pmfleet_relay":
                    continue
                if spec.kind == "pmcd_aggregator" and not spec.pmcd_host:
                    continue
                if spec.host_id in self.collector.registry.hosts:
                    continue
                rec = HostInventoryRecord(
                    host_id=spec.host_id,
                    hostname=spec.pmcd_host or spec.host_id,
                    os_kind="unknown",
                    machine_id="",
                    boot_id="pending",
                    role=spec.role,
                    region=spec.region,
                    az=spec.az,
                    rack=spec.rack,
                    last_sample_ts=0.0,
                )
                self.collector.registry.register_host(rec)
                self.collector.bitmap_index.assign_host(
                    spec.host_id,
                    {
                        "os": rec.os_kind,
                        "role": rec.role,
                        "region": rec.region,
                        "az": rec.az,
                        "rack": rec.rack,
                    },
                )
                self.collector._sync_posture_bitmaps(rec)

    def _get_quirks(self, host_id: str) -> DarwinQuirkDetector:
        with self._clients_lock:
            det = self._quirks.get(host_id)
            if det is None:
                det = DarwinQuirkDetector(is_local_target=False)
                self._quirks[host_id] = det
            return det

    def _get_rates(self, host_id: str) -> CounterRateTracker:
        """Per-host CounterRateTracker decoupled from pooled HTTP client eviction."""
        with self._clients_lock:
            tracker = self._rates.get(host_id)
            if tracker is None:
                tracker = CounterRateTracker()
                self._rates[host_id] = tracker
            return tracker

    def _evict_idle_clients_unlocked(self) -> List[PmcdPmapiClient]:
        evicted: List[PmcdPmapiClient] = []
        if len(self._clients) <= self._max_client_pool:
            return evicted
        for k in list(self._clients.keys()):
            if len(self._clients) <= self._max_client_pool:
                break
            if self._client_refs.get(k, 0) <= 0:
                evicted.append(self._clients.pop(k))
                self._client_refs.pop(k, None)
        return evicted

    def _get_client(self, spec: PmcdTargetSpec) -> PmcdPmapiClient:
        """Acquire (and LRU-maintain) a pooled PMAPI client for `spec`."""
        with self._borrow_client(spec) as client:
            return client

    @contextlib.contextmanager
    def _borrow_client(self, spec: PmcdTargetSpec) -> Iterator[PmcdPmapiClient]:
        """Borrow a pooled PMAPI client with in-use refcounting so LRU eviction never closes an active socket."""
        evicted: List[PmcdPmapiClient] = []
        pool_key = (spec.pmproxy_url, spec.host_id)
        with self._clients_lock:
            client = self._clients.get(pool_key)
            if client is not None:
                self._clients.move_to_end(pool_key)
            else:
                if spec.kind == "pmcd_archive":
                    client = PmcdPmapiClient(
                        pmproxy_url=spec.pmproxy_url,
                        archivefile=spec.archivefile,
                        allowed_archive_root=self.allowed_archive_root,
                        timeout_sec=self.timeout_sec,
                        ssl_context=self.ssl_context,
                        auth_token=self.auth_token,
                        allow_insecure_pmproxy=self.allow_insecure_pmproxy,
                    )
                else:
                    client = PmcdPmapiClient(
                        pmproxy_url=spec.pmproxy_url,
                        hostspec=spec.pmcd_host,
                        timeout_sec=self.timeout_sec,
                        ssl_context=self.ssl_context,
                        auth_token=self.auth_token,
                        allow_insecure_pmproxy=self.allow_insecure_pmproxy,
                    )
                self._clients[pool_key] = client
            self._client_refs[pool_key] = self._client_refs.get(pool_key, 0) + 1
            evicted = self._evict_idle_clients_unlocked()
        for old_c in evicted:
            try:
                old_c.close()
            except Exception:
                pass
        try:
            yield client
        finally:
            post_evicted: List[PmcdPmapiClient] = []
            with self._clients_lock:
                cur = self._client_refs.get(pool_key, 1) - 1
                if cur <= 0:
                    self._client_refs.pop(pool_key, None)
                else:
                    self._client_refs[pool_key] = cur
                post_evicted = self._evict_idle_clients_unlocked()
            for old_c in post_evicted:
                try:
                    old_c.close()
                except Exception:
                    pass

    def _poll_pmcd_target(self, spec: PmcdTargetSpec) -> Tuple[str, bool, str]:
        if spec.kind != "pmcd_archive" and not spec.pmcd_host:
            return spec.host_id, True, "gateway_only"
        now = time.time()
        breaker_key = f"pmcd:{spec.host_id}"
        if not self.collector.edge_circuit_breaker.allow_request(breaker_key, now=now):
            return spec.host_id, False, "circuit_open"

        rates = self._get_rates(spec.host_id)
        with self._borrow_client(spec) as client:
            try:
                with self._clients_lock:
                    names = list(self._discovered.get(spec.host_id) or [])
                if not names:
                    cands = list(FLEET_PMCD_METRICS)
                    if spec.kind == "pmcd_aggregator" and spec.metrics_prefix:
                        pfx = spec.metrics_prefix.rstrip(".")
                        cands.extend(
                            [
                                f"{pfx}.cpu.busy_pct",
                                f"{pfx}.mem.avail_pct",
                                f"{pfx}.storage.await_ms",
                                f"{pfx}.filesys.full_pct",
                            ]
                        )
                    meta = client.discover_metrics(cands)
                    names = list(meta.keys())
                    if not names:
                        raise RuntimeError("No supported PCP metrics discovered")
                    with self._clients_lock:
                        self._discovered[spec.host_id] = names

                ts, raw = client.fetch(names)
                meta = client.metric_meta
                self._ingest_pmcd_sample(spec, client, rates, ts, raw, meta)
                self.collector.edge_circuit_breaker.record_success(breaker_key)
                with self._clients_lock:
                    self._fail_streaks.pop(spec.host_id, None)
                    self._backoff_until.pop(spec.host_id, None)
                return spec.host_id, True, "ok"
            except Exception as exc:
                self.collector.edge_circuit_breaker.record_failure(breaker_key, now=now)
                if hasattr(self.collector, "record_pmcd_failure"):
                    self.collector.record_pmcd_failure()
                with self._clients_lock:
                    self._discovered.pop(spec.host_id, None)
                    streak = self._fail_streaks.get(spec.host_id, 0) + 1
                    self._fail_streaks[spec.host_id] = streak
                    # Exponential dark-host backoff: 30s -> 60s -> 120s for sleeping laptops
                    backoff = min(DARK_BACKOFF_MAX_SEC, DARK_BACKOFF_BASE_SEC * (2 ** min(streak - 1, 2)))
                    self._backoff_until[spec.host_id] = time.monotonic() + backoff
                    det = self._quirks.get(spec.host_id)
                    if det is not None:
                        det.reset()
                rates.clear()
                return spec.host_id, False, str(exc)

    def _maybe_fetch_posture(self, spec: PmcdTargetSpec, client: PmcdPmapiClient) -> Optional[Dict[str, Any]]:
        now_m = time.monotonic()
        with self._clients_lock:
            last_p = self._posture_last.get(spec.host_id)
            cached = self._posture_cache.get(spec.host_id)
        if last_p is not None and (now_m - last_p) < self._posture_ttl_sec:
            return cached
        try:
            p_meta = client.discover_metrics(FLEET_POSTURE_METRICS)
            p_names = [m for m in FLEET_POSTURE_METRICS if m in p_meta]
            parsed: Optional[Dict[str, Any]] = None
            if p_names:
                _ts, raw_p = client.fetch(p_names, max_bytes=65536)
                r2 = _posture_rung_to_state("software", _pick_posture_num(raw_p, "lens2_software_rung"))
                r3 = _posture_rung_to_state("patch", _pick_posture_num(raw_p, "lens3_patch_rung"))
                r4 = _posture_rung_to_state("config", _pick_posture_num(raw_p, "lens4_config_rung"))
                r5 = _posture_rung_to_state("security", _pick_posture_num(raw_p, "lens5_security_rung"))
                r6 = _posture_rung_to_state("observability", _pick_posture_num(raw_p, "lens6_observability_rung"))
                lenses = {
                    k: v
                    for k, v in (
                        ("software", r2),
                        ("patch", r3),
                        ("config", r4),
                        ("security", r5),
                        ("observability", r6),
                    )
                    if v is not None
                }
                if lenses:
                    days_eos = _pick_posture_num(raw_p, "days_to_eos")
                    reb_v = _pick_posture_num(raw_p, "reboot_pending")
                    kev_n = max(0, int(round(_pick_posture_num(raw_p, "kev_count") or 0.0)))
                    lat_d = _pick_posture_num(raw_p, "patch_latency_days")
                    fail_n = max(0, int(round(_pick_posture_num(raw_p, "failed_controls_count") or 0.0)))
                    reb_bool = bool(reb_v is not None and reb_v >= 0.5)
                    parsed = {
                        "schema": "pmhost.plane_c.v1",
                        "lenses": lenses,
                        "software": {"days_to_eos": int(round(days_eos)) if days_eos is not None else None},
                        "patch": {
                            "reboot_pending": reb_bool,
                            "pending_reboot": reb_bool,
                            "kev_cves": [f"REMOTE-KEV-{i + 1}" for i in range(min(kev_n, 10))],
                            "patch_latency_days": round(lat_d, 1) if lat_d is not None else None,
                        },
                        "security": {
                            "failed_controls": [f"remote_control_{i + 1}" for i in range(min(fail_n, 10))],
                        },
                    }
            with self._clients_lock:
                self._posture_last[spec.host_id] = now_m
                if parsed is not None:
                    self._posture_cache[spec.host_id] = parsed
                return parsed or cached
        except Exception:
            with self._clients_lock:
                self._posture_last[spec.host_id] = now_m - max(0.0, self._posture_ttl_sec - 60.0)
            return cached

    def _poll_tier2_culprit_host(self, spec: PmcdTargetSpec, breached_slis: List[str]) -> None:
        """Bounded Tier 2 culprit collection (<= 512 KiB response cap) for a single breaching host -> CulpritStore."""
        rates = self._get_rates(spec.host_id)
        try:
            with self._borrow_client(spec) as client:
                t2_meta = client.discover_metrics(FLEET_TIER2_PROC_METRICS + FLEET_TIER2_SOCKET_METRICS)
                proc_names = [m for m in FLEET_TIER2_PROC_METRICS if m in t2_meta]
                sock_names = [m for m in FLEET_TIER2_SOCKET_METRICS if m in t2_meta]
                top_procs: List[Dict[str, object]] = []
                top_socks: List[Dict[str, object]] = []
                pid_map: Dict[int, str] = {}

                if proc_names:
                    ts_p, raw_p = client.fetch(proc_names, max_bytes=TIER2_MAX_RESPONSE_BYTES)
                    is_win = "process.psinfo.pid" in raw_p
                    pid_m = "process.psinfo.pid" if is_win else "proc.psinfo.pid"
                    rss_m = "process.memory.rss" if is_win else "proc.memory.rss"
                    rss_u = str((t2_meta.get(rss_m) or {}).get("units") or "Kbyte")
                    pids = {i: int(v) for i, v in raw_p.get(pid_m, []) if i is not None and isinstance(v, (int, float))}
                    cmds = {i: str(v) for i, v in raw_p.get("proc.psinfo.cmd", []) if i is not None and v is not None}
                    rss = {i: float(v) for i, v in raw_p.get(rss_m, []) if i is not None and isinstance(v, (int, float))}
                    utimes = {i: float(v) for i, v in raw_p.get("proc.psinfo.utime", []) if i is not None and isinstance(v, (int, float))}
                    stimes = {i: float(v) for i, v in raw_p.get("proc.psinfo.stime", []) if i is not None and isinstance(v, (int, float))}
                    wcpu = {i: float(v) for i, v in raw_p.get("process.psinfo.cpu_time", []) if i is not None and isinstance(v, (int, float))}
                    u_units = str((t2_meta.get("proc.psinfo.utime") or {}).get("units") or "millisec")
                    w_units = str((t2_meta.get("process.psinfo.cpu_time") or {}).get("units") or "millisec")
                    rows = []
                    for inst in set(pids.keys()) | set(rss.keys()):
                        pid = pids.get(inst, inst)
                        comm = (cmds.get(inst) or f"pid-{pid}")[:64]
                        pid_map[pid] = comm
                        rss_gb = round(scale_space_to_bytes(rss.get(inst, 0.0), rss_u) / (1024.0**3), 2)
                        cpu_pct = 0.0
                        if is_win and inst in wcpu:
                            r_c = rates.update("t2:process.psinfo.cpu_time", inst, wcpu[inst], ts_p)
                            if r_c is not None:
                                cpu_pct = round(max(0.0, scale_time_to_seconds(r_c, w_units) * 100.0), 1)
                        elif inst in utimes or inst in stimes:
                            tot_t = utimes.get(inst, 0.0) + stimes.get(inst, 0.0)
                            r_c = rates.update("t2:proc.psinfo.cpu_tot", inst, tot_t, ts_p)
                            if r_c is not None:
                                cpu_pct = round(max(0.0, scale_time_to_seconds(r_c, u_units) * 100.0), 1)
                        rows.append({"pid": pid, "comm": comm, "service": spec.role[:32], "cpu_pct": cpu_pct, "rss_gb": rss_gb, "io_mb_s": 0.0})
                    rows.sort(key=lambda r: (-float(r["cpu_pct"]), -float(r["rss_gb"])))
                    top_procs = rows[:5]

                if sock_names:
                    _ts_s, raw_s = client.fetch(sock_names, max_bytes=TIER2_MAX_RESPONSE_BYTES)
                    states = {i: str(v) for i, v in raw_s.get("network.persocket.state", []) if i is not None and v is not None}
                    srcs = {i: str(v) for i, v in raw_s.get("network.persocket.src", []) if i is not None and v is not None}
                    dsts = {i: str(v) for i, v in raw_s.get("network.persocket.dst", []) if i is not None and v is not None}
                    rtts = {i: float(v) for i, v in raw_s.get("network.persocket.round_trip.rtt", []) if i is not None and isinstance(v, (int, float))}
                    sendqs = {i: float(v) for i, v in raw_s.get("network.persocket.sendq", []) if i is not None and isinstance(v, (int, float))}
                    backoffs = {i: int(v) for i, v in raw_s.get("network.persocket.backoff", []) if i is not None and isinstance(v, (int, float))}
                    pids_s = {i: int(v) for i, v in raw_s.get("network.persocket.pid", []) if i is not None and isinstance(v, (int, float))}
                    srows = []
                    for inst in states:
                        pid = pids_s.get(inst, 0)
                        rtt_v = round(rtts[inst], 2) if inst in rtts else None
                        srows.append({
                            "pid": pid,
                            "comm": "kernel" if pid == 0 else pid_map.get(pid, f"pid-{pid}"),
                            "local": srcs.get(inst, "")[:64],
                            "remote": dsts.get(inst, "")[:64],
                            "state": states.get(inst, "")[:16],
                            "rtt_ms": rtt_v,
                            "srtt_ms": rtt_v,
                            "sendq_kb": round(sendqs[inst] / 1024.0, 2) if inst in sendqs else 0.0,
                            "backoff": backoffs.get(inst, 0),
                        })
                    srows.sort(key=lambda r: (-(int(r["backoff"])), -(float(r["srtt_ms"]) if r["srtt_ms"] is not None else 0.0)))
                    top_socks = srows[:5]

                if top_procs or top_socks:
                    primary = "storage" if "SLI-A6" in breached_slis else ("memory" if "SLI-A5" in breached_slis else ("network" if "SLI-A7" in breached_slis else "cpu"))
                    self.collector.culprit_store.record_envelope(
                        spec.host_id,
                        severity="CRITICAL" if len(breached_slis) >= 2 else "WARNING",
                        primary_domain=primary,
                        top_processes=top_procs,
                        top_sockets=top_socks,
                        breached_slis=breached_slis[:8],
                    )
        except Exception:
            pass
        finally:
            with self._clients_lock:
                self._tier2_last[spec.host_id] = time.monotonic()

    def _ingest_pmcd_sample(
        self,
        spec: PmcdTargetSpec,
        client: PmcdPmapiClient,
        rates: CounterRateTracker,
        ts: float,
        raw: Dict[str, List[Tuple[Optional[int], Any]]],
        meta: Dict[str, Dict[str, Any]],
    ) -> None:
        os_kind = _detect_os(_first_str(raw, "kernel.uname.sysname"))
        arch = _first_str(raw, "kernel.uname.machine")
        hostname = _first_str(raw, "kernel.uname.nodename") or str(
            client.context_labels.get("hostname") or spec.pmcd_host
        )
        raw_mid = str(client.context_labels.get("machineid") or "").strip()
        if not raw_mid or raw_mid.lower() == "localmachine":
            machine_id = f"pmcd-{spec.host_id}"
        else:
            machine_id = raw_mid
        ncpu = max(1, int(_first_num(raw, "hinv.ncpu") or 1))

        quirks = self._get_quirks(spec.host_id)
        quirks.configure_target(os_kind, arch, meta)

        def _rate_s(mname: str) -> Optional[float]:
            v = _first_num(raw, mname)
            if v is None:
                return None
            m = meta.get(mname) or {}
            r = rates.update(mname, None, v, ts, metric_type=str(m.get("type") or "u64"))
            if r is None:
                return None
            return max(0.0, scale_time_to_seconds(r, str(m.get("units") or "millisec")))

        u_r = _rate_s("kernel.all.cpu.user")
        n_r = _rate_s("kernel.all.cpu.nice") or 0.0
        s_r = _rate_s("kernel.all.cpu.sys")
        i_r = _rate_s("kernel.all.cpu.idle")
        dpc_r = _rate_s("kernel.all.cpu.dpc")
        if dpc_r is None:
            dpc_r = _rate_s("kernel.all.cpu.irq.soft")
        intr_r = _rate_s("kernel.all.cpu.intr")
        if intr_r is None:
            intr_r = _rate_s("kernel.all.cpu.irq.hard")
        steal_r = _rate_s("kernel.all.cpu.steal") or 0.0
        tot_r = (u_r or 0.0) + n_r + (s_r or 0.0) + (i_r or 0.0) + steal_r
        cpu_busy: Optional[float] = (
            round(min(100.0, max(0.0, 100.0 - (i_r * 100.0 / tot_r))), 1)
            if (tot_r > 0 and i_r is not None)
            else None
        )
        irq_pct: Optional[float] = (
            round(min(100.0, ((dpc_r or 0.0) + (intr_r or 0.0)) * 100.0 / tot_r), 2)
            if tot_r > 0
            else None
        )
        runnable = _first_num(raw, "kernel.all.runnable")
        if runnable is None:
            runnable = _first_num(raw, "proc.runq.runnable")
        if runnable is None:
            runnable = _first_num(raw, "kernel.all.load")
        runq = round((runnable or 0.0) / ncpu, 2)
        therm_lvl = _first_num(raw, "thermal.pressure.level")

        def _bytes(mname: str) -> Optional[float]:
            v = _first_num(raw, mname)
            if v is None:
                return None
            return max(0.0, scale_space_to_bytes(v, str((meta.get(mname) or {}).get("units") or "Kbyte")))

        tot_mem = _bytes("hinv.physmem") or _bytes("mem.physmem")
        mem_press_avail = _first_num(raw, "mem.pressure.available")
        mem_press_level = _first_num(raw, "mem.pressure.level")
        avail_mem = _bytes("mem.util.available")
        if avail_mem is None:
            avail_mem = _bytes("mem.available")
        if avail_mem is None and tot_mem is not None and mem_press_avail is not None and 0.0 <= mem_press_avail <= 100.0:
            avail_mem = tot_mem * (mem_press_avail / 100.0)
        if avail_mem is None:
            free_m = _bytes("mem.util.free")
            inact_m = _bytes("mem.util.inactive")
            if free_m is not None and inact_m is not None:
                avail_mem = min(tot_mem, free_m + inact_m) if tot_mem is not None else (free_m + inact_m)
            elif free_m is not None:
                avail_mem = free_m
        if avail_mem is None and tot_mem is not None:
            used_m = _bytes("mem.util.used")
            if used_m is not None:
                avail_mem = max(0.0, tot_mem - used_m)
        if tot_mem is not None and avail_mem is not None:
            avail_pct: Optional[float] = round(min(100.0, max(0.0, avail_mem * 100.0 / max(1.0, tot_mem))), 1)
        elif mem_press_avail is not None and 0.0 <= mem_press_avail <= 100.0:
            avail_pct = round(mem_press_avail, 1)
        else:
            avail_pct = None

        # Q5 swap paging alias check
        swap_used_b = _bytes("swap.used")
        swap_aliased = quirks.observe_swap_paging(
            swap_pagesin=_first_num(raw, "swap.pagesin"),
            mem_pageins=_first_num(raw, "mem.pageins"),
            swap_used_bytes=swap_used_b,
        )
        if swap_aliased:
            swap_in_s: Optional[float] = None
        else:
            sw_raw = _first_num(raw, "swap.pagesin")
            r_sw = rates.update("swap.pagesin", None, sw_raw, ts) if sw_raw is not None else None
            swap_in_s = round(max(0.0, r_sw), 2) if r_sw is not None else None

        # Compressor thrashing interval delta
        thrash_raw = _first_num(raw, "mem.compressor.thrashing_detected")
        thrash_delta = 0
        if thrash_raw is not None:
            with self._clients_lock:
                prev_t = self._prev_thrash.get(spec.host_id)
                self._prev_thrash[spec.host_id] = thrash_raw
            if prev_t is not None and thrash_raw >= prev_t:
                thrash_delta = int(round(thrash_raw - prev_t))

        vfs_count = _first_num(raw, "vfs.files.count")
        vfs_max = _first_num(raw, "vfs.files.max")
        fd_util_pct: Optional[float] = (
            round(min(100.0, max(0.0, (vfs_count * 100.0) / vfs_max)), 2)
            if (vfs_count is not None and vfs_max is not None and vfs_max > 0)
            else None
        )

        # PSI / Darwin MODELLED pressure
        if os_kind == "darwin":
            mem_psi = min(100.0, max(0.0, _first_num(raw, "darwin.pressure.memory.full") or 0.0))
            cpu_psi = min(100.0, max(0.0, _first_num(raw, "darwin.pressure.cpu.some") or 0.0))
            io_psi = min(100.0, max(0.0, _first_num(raw, "darwin.pressure.io.full") or 0.0))
            psi_native = False
        else:
            mem_psi = _first_num(raw, "kernel.all.pressure.memory.full.avg") or 0.0
            cpu_psi = _first_num(raw, "kernel.all.pressure.cpu.some.avg") or 0.0
            io_psi = _first_num(raw, "kernel.all.pressure.io.full.avg") or 0.0
            psi_native = (os_kind == "linux") and ("kernel.all.pressure.memory.full.avg" in raw)

        # Disk latency (prefer darwin.disk.all.await / combined total_{read,write}_time on macOS)
        r_ops_raw = _first_num(raw, "disk.all.read")
        w_ops_raw = _first_num(raw, "disk.all.write")
        r_ops_s = rates.update("disk.all.read", None, r_ops_raw, ts) if r_ops_raw is not None else None
        w_ops_s = rates.update("disk.all.write", None, w_ops_raw, ts) if w_ops_raw is not None else None
        iops = max(0.0, (r_ops_s or 0.0) + (w_ops_s or 0.0))
        darwin_await = _first_num(raw, "darwin.disk.all.await")
        if os_kind == "darwin" and darwin_await is not None:
            await_ms: Optional[float] = round(min(5000.0, max(0.0, darwin_await)), 2)
        else:
            rt_name = "disk.all.total_read_time" if (os_kind == "darwin" and "disk.all.total_read_time" in raw) else "disk.all.read_time"
            wt_name = "disk.all.total_write_time" if (os_kind == "darwin" and "disk.all.total_write_time" in raw) else "disk.all.write_time"
            r_time_s = _rate_s(rt_name) if _first_num(raw, rt_name) is not None else None
            w_time_s = _rate_s(wt_name) if _first_num(raw, wt_name) is not None else None
            if (r_time_s is not None or w_time_s is not None) and iops > 0.1:
                tot_time_s = (r_time_s or 0.0) + (w_time_s or 0.0)
                await_ms = round(min(5000.0, tot_time_s * 1000.0 / iops), 2)
            elif r_ops_s is not None or w_ops_s is not None:
                await_ms = 0.0
            else:
                await_ms = None

        # Filesystems with APFS deduplication on Darwin
        if os_kind == "darwin":
            fs_indom = str((meta.get("filesys.full") or {}).get("indom") or "")
            fs_names = client.get_indom(fs_indom) if fs_indom else {}
            fs_cap = {i: float(v) for i, v in raw.get("filesys.capacity", []) if isinstance(v, (int, float)) and math.isfinite(v)}
            fs_avail = {i: float(v) for i, v in raw.get("filesys.avail", []) if isinstance(v, (int, float)) and math.isfinite(v)}
            fs_mnt = {i: str(v).strip() for i, v in raw.get("filesys.mountdir", []) if v is not None}
            fs_typ = {i: str(v).strip() for i, v in raw.get("filesys.type", []) if v is not None}
            cap_u = str((meta.get("filesys.capacity") or {}).get("units") or "Kbyte")
            raw_vols = []
            for inst, pct_v in raw.get("filesys.full", []):
                if not isinstance(pct_v, (int, float)) or not math.isfinite(pct_v):
                    continue
                raw_vols.append({
                    "mount": fs_mnt.get(inst) or fs_names.get(inst, f"vol{inst}"),
                    "device": fs_names.get(inst, "") if inst is not None else "",
                    "fs_type": fs_typ.get(inst, ""),
                    "total_bytes": int(scale_space_to_bytes(fs_cap.get(inst, 0.0), cap_u)),
                    "avail_bytes": int(scale_space_to_bytes(fs_avail.get(inst, 0.0), cap_u)),
                    "pct": round(min(100.0, max(0.0, float(pct_v))), 1),
                })
            deduped = filter_and_deduplicate_darwin_mounts(raw_vols)
            max_fs = max((float(v["pct"]) for v in deduped), default=0.0)
        else:
            fs_vals = [float(v) for _, v in raw.get("filesys.full", []) if isinstance(v, (int, float)) and math.isfinite(v)]
            max_fs = round(min(100.0, max(fs_vals)), 1) if fs_vals else 0.0

        # TCP stats with Q2/Q3 physical-invariant quirk mitigation
        close_wait = float(_first_num(raw, "network.tcpconn.close_wait") or 0.0)
        estab = _first_num(raw, "network.tcpconn.established")
        tcp_raw: Dict[str, Optional[int]] = {
            k: _first_int(raw, k)
            for k in (
                "network.tcp.activeopens",
                "network.tcp.passiveopens",
                "network.tcp.insegs",
                "network.tcp.outsegs",
                "network.tcp.retranssegs",
            )
        }
        was_q2 = quirks.tcpstat_u32_bleed
        out_clean, ret_clean = quirks.observe_tcp_stats(
            raw_values=tcp_raw,
            metric_meta=meta,
            tcpconn_established=estab,
            net_all_packets=_first_num(raw, "network.all.total.packets"),
        )
        if not was_q2 and quirks.tcpstat_u32_bleed:
            rates.clear_metric("network.tcp.outsegs")
            rates.clear_metric("network.tcp.retranssegs")

        if quirks.tcp_stats_gated:
            ret_pct: Optional[float] = None
            out_s: Optional[float] = None
        else:
            tcp_mt = "u32" if quirks.tcpstat_u32_bleed else str((meta.get("network.tcp.outsegs") or {}).get("type") or "u64")
            ret_s = rates.update("network.tcp.retranssegs", None, float(ret_clean), ts, metric_type=tcp_mt) if ret_clean is not None else None
            out_s = rates.update("network.tcp.outsegs", None, float(out_clean), ts, metric_type=tcp_mt) if out_clean is not None else None
            ret_pct = round(min(100.0, (ret_s / out_s) * 100.0), 3) if (ret_s is not None and out_s and out_s > 0.0) else (0.0 if out_s is not None else None)

        metrics: Dict[str, Optional[float]] = {
            "cpu.busy_pct": cpu_busy,
            "cpu.irq_max_pct": irq_pct if os_kind != "darwin" else None,
            "cpu.runq_per_core": runq,
            "psi.mem_full_pct": round(mem_psi, 2),
            "mem.avail_pct": avail_pct,
            "mem.swap_in_s": swap_in_s,
            "storage.await_ms": await_ms,
            "filesys.full_pct": max_fs,
            "tcp.retrans_pct": ret_pct,
            "socket.close_wait": close_wait,
            "fd.util_pct": fd_util_pct,
        }
        if os_kind == "darwin":
            a4_ok: Optional[bool] = (
                None
                if cpu_busy is None
                else ((cpu_busy < 95.0) and (runq < 2.0) and (therm_lvl is None or int(therm_lvl) < 3))
            )
            a5_ok: Optional[bool] = (
                (
                    int(mem_press_level) < 4
                    if mem_press_level is not None
                    else (avail_pct >= 5.0 if avail_pct is not None else True)
                )
                and (thrash_delta == 0)
                and (fd_util_pct is None or fd_util_pct < 80.0)
            )
            a6_ok: Optional[bool] = (max_fs < 90.0) and (
                (await_ms < 50.0) if (await_ms is not None and iops >= 10.0) else True
            )
            if close_wait > 50.0:
                a7_ok: Optional[bool] = False
            elif ret_pct is None:
                a7_ok = None
            else:
                a7_ok = (ret_pct < 2.0) or (out_s is not None and out_s <= 50.0)
            slis: Dict[str, Optional[bool]] = {
                "SLI-A4": a4_ok,
                "SLI-A5": a5_ok,
                "SLI-A6": a6_ok,
                "SLI-A7": a7_ok,
            }
        else:
            slis = {
                "SLI-A4": (
                    None
                    if cpu_busy is None
                    else (not (cpu_busy >= 95.0 and runq >= 2.0) and (cpu_psi < 25.0))
                ),
                "SLI-A5": ((avail_pct >= 5.0) if avail_pct is not None else True) and (mem_psi < 10.0),
                "SLI-A6": (max_fs < 95.0) and ((await_ms < 50.0) if await_ms is not None else True) and (io_psi < 25.0),
                "SLI-A7": not (out_s is not None and out_s > 50.0 and ret_pct is not None and ret_pct >= 5.0),
            }

        tcp_source = (
            "DARWIN_PCBLIST_N"
            if os_kind == "darwin"
            else ("NETLINK_INET_DIAG" if os_kind == "linux" else "ESTATS")
        )
        provenance = {
            "source": f"pmcd:{spec.pmcd_host}",
            "psi": (
                f"measured: pmcd ({spec.pmcd_host})"
                if psi_native
                else (
                    f"synthesized: MODELLED (XNU verdict via {spec.pmcd_host})"
                    if os_kind == "darwin"
                    else f"synthesized: pmcd ({spec.pmcd_host})"
                )
            ),
            "parent_aggregator": spec.parent_aggregator,
            "quirks": ",".join(quirks.active_quirks()),
        }
        posture = self._maybe_fetch_posture(spec, client)
        self.collector.ingest_edge_heartbeat(
            spec.host_id,
            machine_id=machine_id,
            hostname=hostname,
            os_kind=os_kind,
            boot_id="pmcd-live",
            metrics=metrics,
            slis=slis,
            provenance=provenance,
            psi_native=psi_native,
            tcp_telemetry_source=tcp_source,
            posture=posture,
            role=spec.role,
            az=spec.az,
            rack=spec.rack,
            now=time.time(),
        )

        # Record Tier 2 breach candidate for global post-cycle culprit budget (<= 16 worst hosts)
        tier2_trigger = (
            (cpu_busy is not None and cpu_busy >= 85.0)
            or (avail_pct is not None and avail_pct <= 15.0)
            or (await_ms is not None and await_ms >= 20.0)
            or (ret_pct is not None and ret_pct >= 2.0)
            or (mem_press_level is not None and int(mem_press_level) >= 2)
        )
        if tier2_trigger:
            breached = [sid for sid, good in slis.items() if good is False] or ["SLI-A4"]
            severity_score = max(
                (cpu_busy or 0.0) / 100.0,
                (100.0 - (avail_pct if avail_pct is not None else 100.0)) / 100.0,
                min(1.0, (await_ms or 0.0) / 50.0),
                min(1.0, (ret_pct or 0.0) / 5.0),
                1.0 if (mem_press_level is not None and int(mem_press_level) >= 4) else (0.7 if (mem_press_level is not None and int(mem_press_level) >= 2) else 0.0),
            )
            with self._clients_lock:
                self._cycle_breaches.append((severity_score, spec, breached))

        # Optional multi-host instance-domain aggregation on a pmcd_aggregator
        if spec.kind == "pmcd_aggregator" and spec.metrics_prefix:
            pfx = spec.metrics_prefix.rstrip(".")
            cpu_m = f"{pfx}.cpu.busy_pct"
            if cpu_m in raw:
                indom = str((meta.get(cpu_m) or {}).get("indom") or "")
                inst_names = client.get_indom(indom) if indom else {}
                mem_by_i = {i: float(v) for i, v in raw.get(f"{pfx}.mem.avail_pct", []) if isinstance(v, (int, float))}
                await_by_i = {i: float(v) for i, v in raw.get(f"{pfx}.storage.await_ms", []) if isinstance(v, (int, float))}
                fs_by_i = {i: float(v) for i, v in raw.get(f"{pfx}.filesys.full_pct", []) if isinstance(v, (int, float))}
                for inst_id, val in raw.get(cpu_m, []):
                    if not isinstance(val, (int, float)):
                        continue
                    cname = inst_names.get(inst_id, f"inst-{inst_id}") if inst_id is not None else "child"
                    safe_c = _clean_id(cname, max_len=48)
                    child_hid = (
                        safe_c
                        if safe_c in spec.allowed_child_hosts
                        else _clean_id(f"{spec.host_id}:{safe_c}")
                    )
                    if child_hid == spec.host_id:
                        continue
                    c_cpu = round(float(val), 1)
                    c_mem = round(mem_by_i.get(inst_id, 50.0), 1)
                    c_await = round(await_by_i.get(inst_id, 1.0), 2)
                    c_fs = round(fs_by_i.get(inst_id, 40.0), 1)
                    self.collector.ingest_edge_heartbeat(
                        child_hid,
                        machine_id=f"agg-{spec.host_id}-{safe_c}",
                        hostname=cname,
                        os_kind="linux",
                        boot_id="pmcd-agg",
                        metrics={
                            "cpu.busy_pct": c_cpu,
                            "mem.avail_pct": c_mem,
                            "storage.await_ms": c_await,
                            "filesys.full_pct": c_fs,
                        },
                        slis={
                            "SLI-A4": c_cpu < 95.0,
                            "SLI-A5": c_mem >= 5.0,
                            "SLI-A6": c_fs < 95.0 and c_await < 50.0,
                            "SLI-A7": True,
                        },
                        provenance={"source": f"pmcd_aggregator:{spec.host_id}", "parent_aggregator": spec.host_id},
                        role=spec.role,
                        az=spec.az,
                        rack=spec.rack,
                        now=time.time(),
                    )

    def _poll_pmfleet_relay(self, spec: PmcdTargetSpec) -> Tuple[str, bool, str]:
        now = time.time()
        breaker_key = f"relay:{spec.host_id}"
        if not self.collector.edge_circuit_breaker.allow_request(breaker_key, now=now):
            return spec.host_id, False, "circuit_open"

        target, err = resolve_and_validate_ssrf_target(spec.url, default_http_port=8775)
        if target is None:
            self.collector.edge_circuit_breaker.record_failure(breaker_key, now=now)
            return spec.host_id, False, err or "invalid_relay_url"

        scheme, hostname, pinned_ip, port = target
        try:
            conn = _open_pinned_connection(
                scheme, hostname, pinned_ip, port, timeout_sec=self.timeout_sec, ssl_context=self.ssl_context
            )
            hdrs = {"Host": f"{hostname}:{port}", "Accept": "application/json"}
            if self.rbac_token:
                hdrs["X-PMFleet-RBAC-Token"] = self.rbac_token
            conn.request("GET", "/api/fleet/summary?scenario=live", headers=hdrs)
            resp = conn.getresponse()
            raw_bytes = resp.read(MAX_RELAY_SUMMARY_BYTES + 1)
            conn.close()
            if resp.status != 200 or len(raw_bytes) > MAX_RELAY_SUMMARY_BYTES:
                raise RuntimeError(f"relay_http_{resp.status}")
            snap = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(snap, dict):
                raise RuntimeError("relay_invalid_json")

            # Fold worst_hosts (and/or cohort summary) under strict namespace isolation & cycle check
            for row in (snap.get("worst_hosts") or [])[:64]:
                if not isinstance(row, dict):
                    continue
                raw_cid = _clean_id(str(row.get("host_id") or ""), max_len=64)
                if not raw_cid or raw_cid == spec.host_id or raw_cid.startswith(f"{spec.host_id}:"):
                    continue
                # Prevent identity spoofing unless explicitly allowlisted
                child_hid = (
                    raw_cid
                    if raw_cid in spec.allowed_child_hosts
                    else _clean_id(f"{spec.host_id}:{raw_cid}")
                )
                os_k = str(row.get("os") or "linux")[:16]
                is_bad = str(row.get("bucket") or "") == "FRESH_BAD"
                self.collector.ingest_edge_heartbeat(
                    child_hid,
                    machine_id=f"relay-{spec.host_id}-{raw_cid}",
                    hostname=str(row.get("hostname") or raw_cid)[:96],
                    os_kind=os_k,
                    boot_id="relay-sync",
                    metrics={
                        "cpu.busy_pct": float(row.get("cpu_busy_pct") or 0.0) if isinstance(row.get("cpu_busy_pct"), (int, float)) else 0.0,
                        "mem.avail_pct": float(row.get("mem_avail_pct") or 50.0) if isinstance(row.get("mem_avail_pct"), (int, float)) else 50.0,
                    },
                    slis={"SLI-A4": not is_bad, "SLI-A5": True, "SLI-A6": True, "SLI-A7": True},
                    provenance={"source": f"pmfleet_relay:{spec.host_id}", "parent_aggregator": spec.host_id},
                    role=str(row.get("role") or spec.role)[:32],
                    az=str(row.get("az") or spec.az)[:32],
                    rack=str(row.get("rack") or spec.rack)[:16],
                    now=time.time(),
                )
            self.collector.edge_circuit_breaker.record_success(breaker_key)
            return spec.host_id, True, "ok"
        except Exception as exc:
            self.collector.edge_circuit_breaker.record_failure(breaker_key, now=now)
            return spec.host_id, False, str(exc)

    def _poll_one(self, spec: PmcdTargetSpec) -> Tuple[str, bool, str]:
        try:
            if spec.kind == "pmfleet_relay":
                return self._poll_pmfleet_relay(spec)
            return self._poll_pmcd_target(spec)
        finally:
            with self._clients_lock:
                self._in_flight.discard(spec.host_id)

    def poll_once(self) -> Dict[str, Tuple[bool, str]]:
        """Poll due targets concurrently with in-flight deduplication, dark-host backoff, and Tier 2 culprit budget."""
        if not self.targets or self._closed:
            return {}
        now_m = time.monotonic()
        results: Dict[str, Tuple[bool, str]] = {}
        to_submit: List[PmcdTargetSpec] = []
        with self._clients_lock:
            self._cycle_breaches.clear()
            for spec in self.targets:
                if spec.host_id in self._in_flight:
                    results[spec.host_id] = (False, "in_flight")
                    continue
                until = self._backoff_until.get(spec.host_id)
                if until is not None and now_m < until:
                    results[spec.host_id] = (False, "dark_backoff")
                    continue
                self._in_flight.add(spec.host_id)
                to_submit.append(spec)

        if to_submit:
            futures = {self._executor.submit(self._poll_one, spec): spec.host_id for spec in to_submit}
            try:
                for fut in concurrent.futures.as_completed(futures, timeout=max(5.0, self.timeout_sec * 3.0)):
                    hid = futures[fut]
                    try:
                        _, ok, msg = fut.result()
                        results[hid] = (ok, msg)
                    except Exception as exc:
                        results[hid] = (False, str(exc))
            except concurrent.futures.TimeoutError:
                for fut, hid in futures.items():
                    if hid not in results:
                        if fut.cancel():
                            with self._clients_lock:
                                self._in_flight.discard(hid)
                        results[hid] = (False, "poll_cycle_timeout")

        # Global Tier 2 culprit budget: at most <= 16 worst breaching hosts per cycle with 30s per-host cooldown
        now_t2 = time.monotonic()
        with self._clients_lock:
            candidates = list(self._cycle_breaches)
            self._cycle_breaches.clear()
        if candidates:
            candidates.sort(key=lambda item: -item[0])
            t2_chosen: List[Tuple[PmcdTargetSpec, List[str]]] = []
            for _score, spec, breached in candidates:
                if len(t2_chosen) >= self._tier2_max_hosts_per_cycle:
                    break
                with self._clients_lock:
                    last_t2 = self._tier2_last.get(spec.host_id)
                if last_t2 is not None and (now_t2 - last_t2) < self._tier2_cooldown_sec:
                    continue
                t2_chosen.append((spec, breached))
            if t2_chosen:
                t2_futs = [self._executor.submit(self._poll_tier2_culprit_host, s, b) for s, b in t2_chosen]
                concurrent.futures.wait(t2_futs, timeout=max(3.0, self.timeout_sec * 2.0))

        return results

    def start(self, interval_sec: float = 5.0) -> "PmcdFleetPoller":
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        step = max(1.0, float(interval_sec))

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.poll_once()
                except Exception:
                    pass
                if self._stop_event.wait(step):
                    break

        self._thread = threading.Thread(target=_loop, name="pmfleet-pmcd-poller", daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        self._closed = True
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            if threading.current_thread() is not self._thread:
                self._thread.join(timeout=2.0)
        self._executor.shutdown(wait=False, cancel_futures=True)
        with self._clients_lock:
            for c in self._clients.values():
                try:
                    c.close()
                except Exception:
                    pass
            self._clients.clear()
