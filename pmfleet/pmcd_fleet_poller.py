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
import json
import re
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .edge_bridge import _open_pinned_connection, resolve_and_validate_ssrf_target
from .pmcd_client import (
    DEFAULT_PMPROXY_URL,
    PmcdPmapiClient,
    scale_space_to_bytes,
    scale_time_to_seconds,
    validate_archivefile,
    validate_hostspec,
)
from .registry import HostInventoryRecord

MAX_INVENTORY_BYTES = 1024 * 1024  # 1 MiB cap
MAX_RELAY_SUMMARY_BYTES = 2 * 1024 * 1024  # 2 MiB cap
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._:-]")

FLEET_PMCD_METRICS: Tuple[str, ...] = (
    "hinv.ncpu",
    "hinv.physmem",
    "kernel.uname.sysname",
    "kernel.uname.release",
    "kernel.uname.nodename",
    "kernel.all.cpu.user",
    "kernel.all.cpu.sys",
    "kernel.all.cpu.idle",
    "kernel.all.cpu.dpc",
    "kernel.all.cpu.intr",
    "kernel.all.cpu.irq.soft",
    "kernel.all.cpu.irq.hard",
    "kernel.all.cpu.steal",
    "kernel.all.runnable",
    "kernel.all.pressure.cpu.some.avg",
    "kernel.all.pressure.memory.full.avg",
    "kernel.all.pressure.io.full.avg",
    "mem.util.used",
    "mem.util.free",
    "mem.util.available",
    "mem.available",
    "disk.all.read",
    "disk.all.write",
    "disk.all.read_time",
    "disk.all.write_time",
    "filesys.full",
    "network.tcp.retranssegs",
    "network.tcp.outsegs",
)


def _clean_id(raw: str, max_len: int = 96) -> str:
    cleaned = _SAFE_ID_RE.sub("-", (raw or "").strip())
    return cleaned.strip("-")[:max_len] or "host-unknown"


def _detect_os(sysname: str) -> str:
    s = (sysname or "").strip().lower()
    if "win" in s or "mingw" in s or "msys" in s:
        return "windows"
    if "darwin" in s or "mac" in s:
        return "darwin"
    return "linux"


def _first_num(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> Optional[float]:
    rows = values.get(name)
    if not rows:
        return None
    v = rows[0][1]
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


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
        rbac_token: Optional[str] = None,
        allowed_archive_root: Optional[Path] = None,
        max_workers: Optional[int] = None,
    ) -> None:
        self.collector = collector
        self.targets: List[PmcdTargetSpec] = list(targets)
        self.timeout_sec = max(0.3, float(timeout_sec))
        self.ssl_context = ssl_context
        self.rbac_token = rbac_token
        self.allowed_archive_root = allowed_archive_root
        workers = max_workers if max_workers is not None else min(32, max(2, len(self.targets)))
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="pmfleet-pmcd"
        )
        self._clients_lock = threading.Lock()
        self._clients: Dict[str, PmcdPmapiClient] = {}
        self._discovered: Dict[str, List[str]] = {}
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._closed = False
        self.register_expected_targets()

    def register_expected_targets(self) -> None:
        """Pre-register configured pmcd targets with `last_sample_ts=0.0` so down hosts show as DARK."""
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
                    os_kind="linux",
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

    def _get_client(self, spec: PmcdTargetSpec) -> PmcdPmapiClient:
        with self._clients_lock:
            client = self._clients.get(spec.host_id)
            if client is None:
                if spec.kind == "pmcd_archive":
                    client = PmcdPmapiClient(
                        pmproxy_url=spec.pmproxy_url,
                        archivefile=spec.archivefile,
                        allowed_archive_root=self.allowed_archive_root,
                        timeout_sec=self.timeout_sec,
                        ssl_context=self.ssl_context,
                    )
                else:
                    client = PmcdPmapiClient(
                        pmproxy_url=spec.pmproxy_url,
                        hostspec=spec.pmcd_host,
                        timeout_sec=self.timeout_sec,
                        ssl_context=self.ssl_context,
                    )
                self._clients[spec.host_id] = client
            return client

    def _poll_pmcd_target(self, spec: PmcdTargetSpec) -> Tuple[str, bool, str]:
        if spec.kind != "pmcd_archive" and not spec.pmcd_host:
            return spec.host_id, True, "gateway_only"
        now = time.time()
        breaker_key = f"pmcd:{spec.host_id}"
        if not self.collector.edge_circuit_breaker.allow_request(breaker_key, now=now):
            return spec.host_id, False, "circuit_open"

        client = self._get_client(spec)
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
            self._ingest_pmcd_sample(spec, client, ts, raw, meta)
            self.collector.edge_circuit_breaker.record_success(breaker_key)
            return spec.host_id, True, "ok"
        except Exception as exc:
            self.collector.edge_circuit_breaker.record_failure(breaker_key, now=now)
            if hasattr(self.collector, "record_pmcd_failure"):
                self.collector.record_pmcd_failure()
            with self._clients_lock:
                self._discovered.pop(spec.host_id, None)
            return spec.host_id, False, str(exc)

    def _ingest_pmcd_sample(
        self,
        spec: PmcdTargetSpec,
        client: PmcdPmapiClient,
        ts: float,
        raw: Dict[str, List[Tuple[Optional[int], Any]]],
        meta: Dict[str, Dict[str, Any]],
    ) -> None:
        os_kind = _detect_os(_first_str(raw, "kernel.uname.sysname"))
        hostname = _first_str(raw, "kernel.uname.nodename") or str(
            client.context_labels.get("hostname") or spec.pmcd_host
        )
        machine_id = str(client.context_labels.get("machineid") or f"pmcd-{spec.host_id}")
        ncpu = max(1, int(_first_num(raw, "hinv.ncpu") or 1))

        def _rate_s(mname: str) -> Optional[float]:
            v = _first_num(raw, mname)
            if v is None:
                return None
            m = meta.get(mname) or {}
            r = client.rates.update(mname, None, v, ts, metric_type=str(m.get("type") or "u64"))
            if r is None:
                return None
            return max(0.0, scale_time_to_seconds(r, str(m.get("units") or "millisec")))

        u_r = _rate_s("kernel.all.cpu.user")
        s_r = _rate_s("kernel.all.cpu.sys")
        i_r = _rate_s("kernel.all.cpu.idle")
        dpc_r = _rate_s("kernel.all.cpu.dpc")
        if dpc_r is None:
            dpc_r = _rate_s("kernel.all.cpu.irq.soft")
        intr_r = _rate_s("kernel.all.cpu.intr")
        if intr_r is None:
            intr_r = _rate_s("kernel.all.cpu.irq.hard")
        steal_r = _rate_s("kernel.all.cpu.steal") or 0.0
        tot_r = (u_r or 0.0) + (s_r or 0.0) + (i_r or 0.0) + steal_r
        cpu_busy = round(min(100.0, max(0.0, 100.0 - (i_r * 100.0 / tot_r))), 1) if (tot_r > 0 and i_r is not None) else 0.0
        irq_pct = round(min(100.0, ((dpc_r or 0.0) + (intr_r or 0.0)) * 100.0 / tot_r), 2) if tot_r > 0 else 0.0
        runq = round((_first_num(raw, "kernel.all.runnable") or 0.0) / ncpu, 2)

        def _bytes(mname: str) -> Optional[float]:
            v = _first_num(raw, mname)
            if v is None:
                return None
            return max(0.0, scale_space_to_bytes(v, str((meta.get(mname) or {}).get("units") or "Kbyte")))

        tot_mem = _bytes("hinv.physmem") or (16.0 * (1024.0**3))
        avail_mem = _bytes("mem.util.available")
        if avail_mem is None:
            avail_mem = _bytes("mem.available")
        if avail_mem is None:
            avail_mem = _bytes("mem.util.free")
        if avail_mem is None:
            used_m = _bytes("mem.util.used") or 0.0
            avail_mem = max(0.0, tot_mem - used_m)
        avail_pct = round(min(100.0, max(0.0, avail_mem * 100.0 / max(1.0, tot_mem))), 1)

        mem_psi = _first_num(raw, "kernel.all.pressure.memory.full.avg") or 0.0
        cpu_psi = _first_num(raw, "kernel.all.pressure.cpu.some.avg") or 0.0
        io_psi = _first_num(raw, "kernel.all.pressure.io.full.avg") or 0.0
        psi_native = (os_kind == "linux") and ("kernel.all.pressure.memory.full.avg" in raw)

        r_ops_raw = _first_num(raw, "disk.all.read")
        r_time_raw = _first_num(raw, "disk.all.read_time")
        r_ops_s = client.rates.update("disk.all.read", None, r_ops_raw, ts) if r_ops_raw is not None else None
        r_time_s = _rate_s("disk.all.read_time") if r_time_raw is not None else None
        await_ms = round(min(5000.0, r_time_s * 1000.0 / r_ops_s), 2) if (r_time_s is not None and r_ops_s and r_ops_s > 0.1) else 0.0

        fs_vals = [float(v) for _, v in raw.get("filesys.full", []) if isinstance(v, (int, float))]
        max_fs = round(min(100.0, max(fs_vals)), 1) if fs_vals else 0.0

        ret_raw = _first_num(raw, "network.tcp.retranssegs")
        out_raw = _first_num(raw, "network.tcp.outsegs")
        ret_s = client.rates.update("network.tcp.retranssegs", None, ret_raw, ts) if ret_raw is not None else None
        out_s = client.rates.update("network.tcp.outsegs", None, out_raw, ts) if out_raw is not None else None
        ret_pct = round(min(100.0, (ret_s / out_s) * 100.0), 3) if (ret_s is not None and out_s and out_s > 0.0) else 0.0

        metrics: Dict[str, Optional[float]] = {
            "cpu.busy_pct": cpu_busy,
            "cpu.irq_max_pct": irq_pct,
            "cpu.runq_per_core": runq,
            "psi.mem_full_pct": round(mem_psi, 2),
            "mem.avail_pct": avail_pct,
            "storage.await_ms": await_ms,
            "filesys.full_pct": max_fs,
            "tcp.retrans_pct": ret_pct,
            "socket.close_wait": 0.0,
        }
        slis: Dict[str, Optional[bool]] = {
            "SLI-A4": not (cpu_busy >= 95.0 and runq >= 2.0) and (cpu_psi < 25.0),
            "SLI-A5": (avail_pct >= 5.0) and (mem_psi < 10.0),
            "SLI-A6": (max_fs < 95.0) and (await_ms < 50.0) and (io_psi < 25.0),
            "SLI-A7": not (out_s is not None and out_s > 50.0 and ret_pct >= 5.0),
        }
        provenance = {
            "source": f"pmcd:{spec.pmcd_host}",
            "psi": f"measured: pmcd ({spec.pmcd_host})" if psi_native else f"synthesized: pmcd ({spec.pmcd_host})",
            "parent_aggregator": spec.parent_aggregator,
        }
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
            role=spec.role,
            az=spec.az,
            rack=spec.rack,
            now=time.time(),
        )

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
        if spec.kind == "pmfleet_relay":
            return self._poll_pmfleet_relay(spec)
        return self._poll_pmcd_target(spec)

    def poll_once(self) -> Dict[str, Tuple[bool, str]]:
        """Poll all configured targets concurrently and return `{host_id: (ok, status)}`."""
        if not self.targets or self._closed:
            return {}
        futures = {self._executor.submit(self._poll_one, spec): spec.host_id for spec in self.targets}
        results: Dict[str, Tuple[bool, str]] = {}
        for fut in concurrent.futures.as_completed(futures, timeout=max(5.0, self.timeout_sec * 3.0)):
            hid = futures[fut]
            try:
                _, ok, msg = fut.result()
                results[hid] = (ok, msg)
            except Exception as exc:
                results[hid] = (False, str(exc))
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
