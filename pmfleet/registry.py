"""Expected Fleet Inventory Registry, Dark-Host Accounting (Contracts F1–F10),
Cohort Quorum Interlocks, Maintenance Token Tracking, and Holistic Verdict Ladder for pmfleet.
"""

from __future__ import annotations

import html
import time
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Tuple

from .sketches import MASK_64, popcnt_64, push_minute_bit

STALE_THRESHOLD_SEC = 30.0
DARK_THRESHOLD_SEC = 300.0
QUORUM_MIN_FRACTION = 0.80

VALID_LENS_STATES: Dict[str, FrozenSet[str]] = {
    "software": frozenset({"Current", "Lagging", "End of life"}),
    "patch": frozenset({"Patched", "Exposed", "Critically exposed"}),
    "config": frozenset({"Sound", "Fragile", "Hazardous"}),
    "security": frozenset({"Hardened", "Baseline", "Weak"}),
    "observability": frozenset({"Diagnosable", "Partial", "Blind"}),
}


@dataclass
class HostInventoryRecord:
    """Authoritative record for a single expected host in N_expected."""

    host_id: str
    hostname: str
    os_kind: str  # "windows" | "linux" | "darwin"
    machine_id: str
    boot_id: str = "boot-0"
    role: str = "general"
    region: str = "us-east-1"
    az: str = "use1-az1"
    rack: str = "R01"
    hw_sku: str = "std-64c"
    kernel_version: str = ""
    edr_agent: str = "Defender_4.18"
    fltmgr_driver: str = "none"
    pmhost_url: str = ""
    owner: str = "platform-sre"

    # Maintenance & lifecycle state (Contract F3 / F8)
    maintenance_until: Optional[float] = None
    maintenance_reason: str = ""

    # Live telemetry timestamps & identity verification
    last_sample_ts: Optional[float] = None
    identity_mismatch: bool = False
    consecutive_timeouts: int = 0
    privilege_tier: str = "ELEVATED_FULL"  # "ELEVATED_FULL" | "UNPRIVILEGED_DEGRADED"
    tcp_telemetry_source: str = "ESTATS"
    psi_native: bool = False

    # 64-minute rolling bitmaps (bit 0 = latest minute)
    bad_bitmap_64m: int = 0
    unknown_bitmap_64m: int = 0
    good_minutes_24h: int = 0
    bad_minutes_24h: int = 0
    unknown_minutes_24h: int = 0
    consecutive_bad_minutes: int = 0

    # Latest 6-domain normalized telemetry & SLIs
    latest_metrics: Dict[str, Optional[float]] = field(default_factory=dict)
    latest_slis: Dict[str, Optional[bool]] = field(default_factory=dict)
    latest_provenance: Dict[str, str] = field(default_factory=dict)
    last_gasp_snapshot: Optional[Dict[str, object]] = None

    # Six-Lens Holistic Health Ladders (Slide 5 & Slide 24)
    lens1_impact: str = "Unimpaired"       # Unimpaired | Degraded | Impaired | Failing
    lens2_software: str = "Current"        # Current | Lagging | End of life
    lens3_patch: str = "Patched"           # Patched | Exposed | Critically exposed
    lens4_config: str = "Sound"            # Sound | Fragile | Hazardous
    lens5_security: str = "Hardened"       # Hardened | Baseline | Weak
    lens6_observability: str = "Diagnosable"  # Diagnosable | Partial | Blind
    kev_cves: List[str] = field(default_factory=list)
    failed_controls: List[str] = field(default_factory=list)
    pending_reboot: bool = False
    days_to_eos: int = 390
    patch_latency_days: float = 1.5
    vm_uuid: str = ""
    esxi_host: str = ""
    k8s_cluster: str = ""

    def clone(self) -> "HostInventoryRecord":
        """Return an isolated copy of this host record for lock-free scenario evaluation."""
        return HostInventoryRecord(
            host_id=self.host_id,
            hostname=self.hostname,
            os_kind=self.os_kind,
            machine_id=self.machine_id,
            boot_id=self.boot_id,
            role=self.role,
            region=self.region,
            az=self.az,
            rack=self.rack,
            hw_sku=self.hw_sku,
            kernel_version=self.kernel_version,
            edr_agent=self.edr_agent,
            fltmgr_driver=self.fltmgr_driver,
            pmhost_url=self.pmhost_url,
            owner=self.owner,
            maintenance_until=self.maintenance_until,
            maintenance_reason=self.maintenance_reason,
            last_sample_ts=self.last_sample_ts,
            identity_mismatch=self.identity_mismatch,
            consecutive_timeouts=self.consecutive_timeouts,
            privilege_tier=self.privilege_tier,
            tcp_telemetry_source=self.tcp_telemetry_source,
            psi_native=self.psi_native,
            bad_bitmap_64m=self.bad_bitmap_64m,
            unknown_bitmap_64m=self.unknown_bitmap_64m,
            good_minutes_24h=self.good_minutes_24h,
            bad_minutes_24h=self.bad_minutes_24h,
            unknown_minutes_24h=self.unknown_minutes_24h,
            consecutive_bad_minutes=self.consecutive_bad_minutes,
            latest_metrics=dict(self.latest_metrics),
            latest_slis=dict(self.latest_slis),
            latest_provenance=dict(self.latest_provenance),
            last_gasp_snapshot=dict(self.last_gasp_snapshot) if self.last_gasp_snapshot else None,
            lens1_impact=self.lens1_impact,
            lens2_software=self.lens2_software,
            lens3_patch=self.lens3_patch,
            lens4_config=self.lens4_config,
            lens5_security=self.lens5_security,
            lens6_observability=self.lens6_observability,
            kev_cves=list(self.kev_cves),
            failed_controls=list(self.failed_controls),
            pending_reboot=self.pending_reboot,
            days_to_eos=self.days_to_eos,
            patch_latency_days=self.patch_latency_days,
            vm_uuid=self.vm_uuid,
            esxi_host=self.esxi_host,
            k8s_cluster=self.k8s_cluster,
        )

    def accounting_bucket(self, now: Optional[float] = None) -> str:
        """Deterministic 5-bucket Dark-Host Accounting (Contract F1/F2/F3/F8):
        Returns one of: 'MAINTENANCE', 'DARK_OVERRUN', 'DARK', 'STALE', 'FRESH_GOOD', 'FRESH_BAD'.
        """
        ts = time.time() if now is None else now
        if self.maintenance_until is not None:
            if ts <= self.maintenance_until:
                return "MAINTENANCE"
            # Maintenance window expired: if host has not resumed fresh reporting, flag OVERRUN (Contract F3)
            if self.last_sample_ts is None or (ts - self.last_sample_ts) > STALE_THRESHOLD_SEC:
                return "DARK_OVERRUN"

        if self.last_sample_ts is None:
            return "DARK"
        age = ts - self.last_sample_ts
        if age > DARK_THRESHOLD_SEC:
            return "DARK"
        if age > STALE_THRESHOLD_SEC:
            return "STALE"

        # Fresh sample (<= 30s)
        any_bad = any(v is False for v in self.latest_slis.values())
        return "FRESH_BAD" if any_bad else "FRESH_GOOD"

    def holistic_verdict(
        self,
        now: Optional[float] = None,
        *,
        require_duration: bool = False,
    ) -> Dict[str, str]:
        """Compute Slide 24 5-tier Holistic Host Verdict (First matching rule wins, top to bottom)
        plus the 3 Adjustment Rules (Duration counts, Configuration amplifies, Blindness caps confidence).
        """
        bucket = self.accounting_bucket(now)
        if bucket in ("DARK", "DARK_OVERRUN", "STALE") or not self.latest_metrics:
            reason = (
                "Maintenance overrun (silent after window)"
                if bucket == "DARK_OVERRUN"
                else ("Unexpected silence (DARK host)" if bucket == "DARK" else "Telemetry stale (>30s)")
            )
            return {"verdict": "Unknown", "bucket": bucket, "reason": reason, "confidence_cap": "Low"}

        if bucket == "MAINTENANCE":
            return {
                "verdict": "Maintenance",
                "bucket": bucket,
                "reason": self.maintenance_reason or "Planned maintenance window",
                "confidence_cap": "High",
            }

        # Rule 1 Adjustment: Duration counts (must persist >=5m when require_duration=True)
        effective_lens1 = self.lens1_impact
        if (
            require_duration
            and effective_lens1 in ("Impaired", "Failing")
            and self.consecutive_bad_minutes < 5
            and self.bad_minutes_24h < 5
        ):
            effective_lens1 = "Degraded"

        # Rule 2 Adjustment: Hazardous configuration in same domain amplifies Degraded -> Impaired
        if effective_lens1 == "Degraded" and self.lens4_config == "Hazardous":
            effective_lens1 = "Impaired"

        # Rule 3 Adjustment: Partial/Blind observability caps confidence
        conf_cap = "High"
        if self.lens6_observability == "Blind":
            conf_cap = "Low"
        elif self.lens6_observability == "Partial" or not self.psi_native:
            conf_cap = "Medium"

        # First-match-wins ladder (Slide 24):
        # 1. Unknown (handled above, or if Lens 6 is Blind)
        if self.lens6_observability == "Blind":
            return {
                "verdict": "Unknown",
                "bucket": bucket,
                "reason": "Observability posture is Blind",
                "confidence_cap": "Low",
            }
        # 2. Unhealthy: Lens 1 Impaired or Failing
        if effective_lens1 in ("Impaired", "Failing") or (bucket == "FRESH_BAD" and not require_duration):
            return {
                "verdict": "Unhealthy",
                "bucket": bucket,
                "reason": f"Lens 1 Resource Impact: {effective_lens1}",
                "confidence_cap": conf_cap,
            }
        # 3. At risk: Lens 1 no worse than Degraded, and any exposure lens (2..6) at worst level
        worst_exposures = []
        if self.lens2_software == "End of life":
            worst_exposures.append("Software: End of life")
        if self.lens3_patch == "Critically exposed":
            worst_exposures.append("Patch: Critically exposed (KEV)")
        if self.lens4_config == "Hazardous":
            worst_exposures.append("Config: Hazardous")
        if self.lens5_security == "Weak":
            worst_exposures.append("Security: Weak")
        if worst_exposures:
            return {
                "verdict": "At risk",
                "bucket": bucket,
                "reason": ", ".join(worst_exposures),
                "confidence_cap": conf_cap,
            }
        # 4. Watch: Lens 1 Degraded, or any exposure lens at middle level
        mid_exposures = []
        if effective_lens1 == "Degraded":
            mid_exposures.append("Lens 1: Degraded")
        if self.lens2_software == "Lagging":
            mid_exposures.append("Software: Lagging")
        if self.lens3_patch == "Exposed":
            mid_exposures.append("Patch: Exposed")
        if self.lens4_config == "Fragile":
            mid_exposures.append("Config: Fragile")
        if self.lens5_security == "Baseline":
            mid_exposures.append("Security: Baseline")
        if self.lens6_observability == "Partial":
            mid_exposures.append("Observability: Partial")
        if mid_exposures:
            return {
                "verdict": "Watch",
                "bucket": bucket,
                "reason": ", ".join(mid_exposures),
                "confidence_cap": conf_cap,
            }
        # 5. Healthy
        return {
            "verdict": "Healthy",
            "bucket": bucket,
            "reason": "Lens 1 Unimpaired; all Exposure Lenses optimal",
            "confidence_cap": conf_cap,
        }

    def record_minute_outcome(self, state: str) -> None:
        """Record a 60s minute verdict ('GOOD', 'BAD', or 'UNKNOWN')."""
        if state == "BAD":
            self.bad_bitmap_64m = push_minute_bit(self.bad_bitmap_64m, True)
            self.unknown_bitmap_64m = push_minute_bit(self.unknown_bitmap_64m, False)
            self.bad_minutes_24h = min(1440, self.bad_minutes_24h + 1)
            self.consecutive_bad_minutes += 1
        elif state == "GOOD":
            self.bad_bitmap_64m = push_minute_bit(self.bad_bitmap_64m, False)
            self.unknown_bitmap_64m = push_minute_bit(self.unknown_bitmap_64m, False)
            self.good_minutes_24h = min(1440, self.good_minutes_24h + 1)
            self.consecutive_bad_minutes = 0
        else:
            self.bad_bitmap_64m = push_minute_bit(self.bad_bitmap_64m, False)
            self.unknown_bitmap_64m = push_minute_bit(self.unknown_bitmap_64m, True)
            self.unknown_minutes_24h = min(1440, self.unknown_minutes_24h + 1)


class FleetRegistry:
    """Manages N_expected host inventory, identity pinning, and Dark-Host accounting."""

    def __init__(self) -> None:
        self.hosts: Dict[str, HostInventoryRecord] = {}

    def register_host(self, record: HostInventoryRecord) -> HostInventoryRecord:
        self.hosts[record.host_id] = record
        return record

    def ingest_edge_heartbeat(
        self,
        host_id: str,
        *,
        machine_id: str,
        hostname: str,
        os_kind: str,
        boot_id: str,
        metrics: Dict[str, Optional[float]],
        slis: Dict[str, Optional[bool]],
        provenance: Dict[str, str],
        privilege_tier: str = "ELEVATED_FULL",
        tcp_telemetry_source: str = "ESTATS",
        psi_native: bool = False,
        posture: Optional[Dict[str, object]] = None,
        role: Optional[str] = None,
        az: Optional[str] = None,
        rack: Optional[str] = None,
        pmhost_url: Optional[str] = None,
        infra_meta: Optional[Dict[str, object]] = None,
        culprit_envelope: Optional[Dict[str, object]] = None,
        now: Optional[float] = None,
    ) -> Tuple[bool, str]:
        """Validate composite identity tuple (machine_id, hostname, os_kind, boot_id) and update state."""
        _ = culprit_envelope  # Handled by FleetTelemetryCollector.culprit_store
        ts = time.time() if now is None else now
        rec = self.hosts.get(host_id)
        if rec is None:
            rec = HostInventoryRecord(
                host_id=host_id,
                hostname=hostname,
                os_kind=os_kind,
                machine_id=machine_id,
                boot_id=boot_id,
                role=role or "general",
                az=az or "use1-az1",
                rack=rack or "R01",
                pmhost_url=pmhost_url or "",
            )
            self.hosts[host_id] = rec
        else:
            # Anti-spoofing & DHCP reassignment protection: verify machine_id
            if rec.machine_id and machine_id and rec.machine_id != machine_id:
                rec.identity_mismatch = True
                return False, f"IDENTITY_MISMATCH: expected machine_id={rec.machine_id}, got {machine_id}"
            # Hydrate pending pre-registered inventory targets on their first live heartbeat
            if not rec.machine_id and machine_id:
                rec.machine_id = machine_id
            if rec.boot_id == "pending" or not rec.hostname:
                if hostname:
                    rec.hostname = hostname
                if os_kind:
                    rec.os_kind = os_kind
                if boot_id:
                    rec.boot_id = boot_id
            if role:
                rec.role = role
            if az:
                rec.az = az
            if rack:
                rec.rack = rack
            if pmhost_url:
                rec.pmhost_url = pmhost_url

        if isinstance(infra_meta, dict):
            if isinstance(infra_meta.get("vm_uuid"), str):
                rec.vm_uuid = html.escape(infra_meta["vm_uuid"][:64], quote=True)
            if isinstance(infra_meta.get("esxi_host"), str):
                rec.esxi_host = html.escape(infra_meta["esxi_host"][:64], quote=True)
            if isinstance(infra_meta.get("k8s_cluster"), str):
                rec.k8s_cluster = html.escape(infra_meta["k8s_cluster"][:64], quote=True)
            if isinstance(infra_meta.get("esxi_cpu_ready_pct"), (int, float)):
                rec.latest_metrics["esxi.cpu_ready_pct"] = float(infra_meta["esxi_cpu_ready_pct"])
            if isinstance(infra_meta.get("k8s_cgroup_throttled_pct"), (int, float)):
                rec.latest_metrics["k8s.cgroup_throttled_pct"] = float(infra_meta["k8s_cgroup_throttled_pct"])

        rec.identity_mismatch = False
        rec.consecutive_timeouts = 0
        rec.last_sample_ts = ts
        rec.latest_metrics = dict(metrics)
        rec.latest_slis = dict(slis)
        rec.latest_provenance = dict(provenance)
        rec.privilege_tier = privilege_tier
        rec.tcp_telemetry_source = tcp_telemetry_source
        rec.psi_native = psi_native

        if isinstance(posture, dict):
            lenses = posture.get("lenses")
            if isinstance(lenses, dict):
                sw_v = lenses.get("software")
                if isinstance(sw_v, str) and sw_v in VALID_LENS_STATES["software"]:
                    rec.lens2_software = sw_v
                pa_v = lenses.get("patch")
                if isinstance(pa_v, str) and pa_v in VALID_LENS_STATES["patch"]:
                    rec.lens3_patch = pa_v
                cf_v = lenses.get("config")
                if isinstance(cf_v, str) and cf_v in VALID_LENS_STATES["config"]:
                    rec.lens4_config = cf_v
                sc_v = lenses.get("security")
                if isinstance(sc_v, str) and sc_v in VALID_LENS_STATES["security"]:
                    rec.lens5_security = sc_v
                ob_v = lenses.get("observability")
                if isinstance(ob_v, str) and ob_v in VALID_LENS_STATES["observability"]:
                    rec.lens6_observability = ob_v
            patch_blk = posture.get("patch")
            if isinstance(patch_blk, dict):
                if "reboot_pending" in patch_blk:
                    rec.pending_reboot = bool(patch_blk.get("reboot_pending"))
                if isinstance(patch_blk.get("kev_cves"), list):
                    rec.kev_cves = [html.escape(str(c)[:64], quote=True) for c in patch_blk["kev_cves"][:10]]
                if rec.kev_cves:
                    rec.lens3_patch = "Critically exposed"
                elif rec.pending_reboot and rec.lens3_patch == "Patched":
                    rec.lens3_patch = "Exposed"
            sec_blk = posture.get("security")
            if isinstance(sec_blk, dict) and isinstance(sec_blk.get("failed_controls"), list):
                rec.failed_controls = [html.escape(str(c)[:128], quote=True) for c in sec_blk["failed_controls"][:10]]

        # Preserve last-gasp snapshot in case host subsequently goes dark (Contract F3/F8)
        rec.last_gasp_snapshot = {
            "timestamp": ts,
            "cpu_busy_pct": metrics.get("cpu.busy_pct"),
            "mem_avail_pct": metrics.get("mem.avail_pct"),
            "psi_mem_full_pct": metrics.get("psi.mem_full_pct"),
            "psi_io_full_pct": metrics.get("psi.io_full_pct"),
            "storage_await_ms": metrics.get("storage.await_ms"),
            "tcp_retrans_segs_s": metrics.get("tcp.retrans_segs_s"),
        }
        return True, "OK"

    def evaluate_cohort_accounting(
        self, host_ids: Optional[List[str]] = None, now: Optional[float] = None
    ) -> Dict[str, object]:
        """Enforce Contracts F1–F5: N_expected denominator, Dark/Stale buckets, and Quorum Interlock."""
        ts = time.time() if now is None else now
        target_ids = host_ids if host_ids is not None else list(self.hosts.keys())

        n_expected = len(target_ids)
        n_healthy = 0
        n_bad = 0
        n_stale = 0
        n_dark = 0
        n_maintenance = 0
        n_measured_psi = 0
        n_modelled_psi = 0

        holistic_counts = {
            "Healthy": 0,
            "Watch": 0,
            "At risk": 0,
            "Unhealthy": 0,
            "Unknown": 0,
            "Maintenance": 0,
        }

        for hid in target_ids:
            rec = self.hosts.get(hid)
            if rec is None:
                continue
            bucket = rec.accounting_bucket(ts)
            hv = rec.holistic_verdict(ts)["verdict"]
            holistic_counts[hv] = holistic_counts.get(hv, 0) + 1

            if bucket == "MAINTENANCE":
                n_maintenance += 1
            elif bucket in ("DARK", "DARK_OVERRUN"):
                n_dark += 1
            elif bucket == "STALE":
                n_stale += 1
            elif bucket == "FRESH_BAD":
                n_bad += 1
                if rec.psi_native:
                    n_measured_psi += 1
                else:
                    n_modelled_psi += 1
            else:
                n_healthy += 1
                if rec.psi_native:
                    n_measured_psi += 1
                else:
                    n_modelled_psi += 1

        n_active_expected = max(0, n_expected - n_maintenance)
        n_reporting_fresh = n_healthy + n_bad
        completeness_ratio = (
            (n_reporting_fresh / n_active_expected) if n_active_expected > 0 else 1.0
        )
        quorum_ok = completeness_ratio >= QUORUM_MIN_FRACTION

        # Contract F4 & F5: Partial cohorts with >=1 Dark/Stale host NEVER render solid OK (GREEN)
        if n_active_expected == 0:
            cohort_verdict = "UNKNOWN (EMPTY COHORT)"
            cohort_severity = "UNKNOWN"
        elif not quorum_ok:
            cohort_verdict = (
                f"UNKNOWN / CRITICAL — TELEMETRY QUORUM LOST "
                f"({n_dark + n_stale}/{n_active_expected} Dark/Stale)"
            )
            cohort_severity = "UNKNOWN"
        elif n_bad > 0 and (n_bad / n_active_expected) >= 0.005 and n_bad >= 2:
            cohort_verdict = f"CRITICAL — SYSTEMIC COHORT BREACH ({n_bad}/{n_active_expected} Bad Hosts)"
            cohort_severity = "CRITICAL"
        elif n_bad > 0:
            cohort_verdict = f"DEGRADED — LOCALIZED OUTLIERS ({n_bad} Bad, {n_dark + n_stale} Dark/Stale)"
            cohort_severity = "WARNING"
        elif (n_dark + n_stale) > 0:
            cohort_verdict = (
                f"DEGRADED — INCOMPLETE TELEMETRY ({n_dark} Dark, {n_stale} Stale; "
                f"Reporting {n_reporting_fresh}/{n_active_expected} Healthy)"
            )
            cohort_severity = "WATCH"
        elif holistic_counts.get("At risk", 0) > 0:
            cohort_verdict = (
                f"AT RISK — EXPOSURE LENS ALERT ({holistic_counts['At risk']} Hosts At Risk; "
                f"Lens 1 Unimpaired)"
            )
            cohort_severity = "WARNING"
        else:
            cohort_verdict = f"OK — ALL {n_reporting_fresh}/{n_active_expected} ACTIVE HOSTS HEALTHY"
            cohort_severity = "OK"

        return {
            "n_expected": n_expected,
            "n_active_expected": n_active_expected,
            "n_reporting_fresh": n_reporting_fresh,
            "n_healthy": n_healthy,
            "n_degraded_or_critical": n_bad,
            "n_stale": n_stale,
            "n_dark_unexpected": n_dark,
            "n_maintenance": n_maintenance,
            "completeness_pct": round(completeness_ratio * 100.0, 2),
            "quorum_ok": quorum_ok,
            "cohort_verdict": cohort_verdict,
            "cohort_severity": cohort_severity,
            "n_measured_psi": n_measured_psi,
            "n_modelled_psi": n_modelled_psi,
            "includes_modelled": n_modelled_psi > 0,
            "holistic_verdict_counts": holistic_counts,
        }
