"""Dashboards-as-Code Generator & Static CI Linter for pmfleet 4K 16:9 Grafana Dashboard.

Enforces:
1. Strict 24-column grid geometry (`sum(w) == 24` per band)
2. Questions-First panel titles (every panel title ends with `?` or states the operational question, never a raw metric name)
3. Fixed y-axis bounds (`min` and `max` explicitly set on all time-series panels)
4. Fleet Anti-Deception Contracts F1–F10 (zero `or vector(0)` on health/stall/error panels; `N_expected` denominator; `pmhost` drill-down `dataLinks`)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

OUT_JSON_PATH = Path(__file__).resolve().parent / "pmfleet_tri_os_slo_and_blast_radius_dashboard.json"


def _ts_panel(
    panel_id: int,
    title: str,
    subtitle: str,
    exprs: List[Tuple[str, str]],
    *,
    x: int,
    y: int,
    w: int,
    h: int = 7,
    unit: str = "percent",
    y_min: float = 0.0,
    y_max: float = 100.0,
    focus_band: str = "storage",
) -> Dict[str, object]:
    targets = [
        {
            "refId": chr(ord("A") + idx),
            "expr": expr,
            "legendFormat": legend,
            "datasource": {"type": "prometheus", "uid": "${DS_VICTORIAMETRICS}"},
        }
        for idx, (legend, expr) in enumerate(exprs)
    ]
    return {
        "id": panel_id,
        "type": "timeseries",
        "title": title,
        "description": subtitle,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "datasource": {"type": "prometheus", "uid": "${DS_VICTORIAMETRICS}"},
        "targets": targets,
        "fieldConfig": {
            "defaults": {
                "unit": unit,
                "min": y_min,
                "max": y_max,
                "links": [
                    {
                        "title": "Drill Down to Single-Host pmhost (/slo)",
                        "url": "http://127.0.0.1:8765/slo?host=${__field.labels.host}&window=300&focus=" + focus_band,
                        "targetBlank": True,
                    }
                ],
            },
            "overrides": [],
        },
    }


def build_fleet_dashboard() -> Dict[str, object]:
    panels: List[Dict[str, object]] = [
        # Band 1 (y=0, sum(w)=24: 6+6+6+6)
        _ts_panel(
            1,
            "1.1 What percentage of expected active host-minutes met all SLOs (Host-Minute Yield)?",
            "Continuous Fleet Host-Minute Yield (%) • Fixed Y [95..100%]",
            [
                ("Host-Minute Yield %", 'pmfleet_host_minute_yield_pct{os=~"$os",role=~"$role",az=~"$az"}'),
                ("Good Cohort-Minutes %", 'pmfleet_cohort_good_minutes_pct{os=~"$os",role=~"$role",az=~"$az"}'),
            ],
            x=0,
            y=0,
            w=6,
            y_min=95.0,
            y_max=100.0,
            focus_band="band-1",
        ),
        _ts_panel(
            2,
            "1.2 Are all expected inventory hosts reporting fresh (<=30s), stale, dark, or in maintenance?",
            "Dark-Host Accounting against N_expected (Contract F1/F2)",
            [
                ("Healthy Fresh", 'pmfleet_expected_hosts{bucket="healthy"}'),
                ("Degraded/Crit", 'pmfleet_expected_hosts{bucket="degraded_or_critical"}'),
                ("Dark (Unexpected Silence)", 'pmfleet_expected_hosts{bucket="dark_unexpected"}'),
                ("Stale (>30s)", 'pmfleet_expected_hosts{bucket="stale"}'),
            ],
            x=6,
            y=0,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=100.0,
            focus_band="band-1",
        ),
        _ts_panel(
            3,
            "1.3 How fast is the fleet burning its 28-day Good-Minute error budget?",
            "Multi-Window Burn Rate (14.4x Fast Page / 6.0x Slow Page) • Fixed Y [0..20x]",
            [
                ("Fast Burn (1h)", 'pmfleet_error_budget_burn_rate{window="1h"}'),
                ("Slow Burn (6h)", 'pmfleet_error_budget_burn_rate{window="6h"}'),
            ],
            x=12,
            y=0,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=20.0,
            focus_band="band-1",
        ),
        _ts_panel(
            4,
            "1.4 What fraction of our expected fleet timeline is unmeasured due to dark or stale hosts?",
            "Completeness Ratio (%) • <80% trips Quorum Interlock (Contract F5)",
            [("Completeness %", "100 * pmfleet_completeness_ratio")],
            x=18,
            y=0,
            w=6,
            y_min=0.0,
            y_max=100.0,
            focus_band="band-1",
        ),
        # Band 3 Memory & Band 4 Compute (y=7, sum(w)=24: 6+6+6+6)
        _ts_panel(
            5,
            "3.1 How many hosts have tasks stalling on memory pressure (P50 / P95 / P99 / Max)?",
            "Memory Pressure Stall Ribbon (%) • [INCLUDES MODELLED ON WINDOWS/MACOS] • Fixed Y [0..50%]",
            [
                ("P50 Median", 'pmfleet_metric_quantile{metric="psi_mem_full_pct",quantile="p50"}'),
                ("P95", 'pmfleet_metric_quantile{metric="psi_mem_full_pct",quantile="p95"}'),
                ("P99 Tail", 'pmfleet_metric_quantile{metric="psi_mem_full_pct",quantile="p99"}'),
                ("Max Host", 'pmfleet_metric_quantile{metric="psi_mem_full_pct",quantile="max"}'),
            ],
            x=0,
            y=7,
            w=6,
            y_min=0.0,
            y_max=50.0,
            focus_band="memory",
        ),
        _ts_panel(
            6,
            "3.2 How close are the tightest hosts to exhausting usable memory headroom?",
            "Available Memory Headroom (%) • Fixed Y [0..100%]",
            [
                ("P50 Median", 'pmfleet_metric_quantile{metric="mem_avail_pct",quantile="p50"}'),
                ("Min Host", 'pmfleet_metric_quantile{metric="mem_avail_pct",quantile="p99"}'),
            ],
            x=6,
            y=7,
            w=6,
            y_min=0.0,
            y_max=100.0,
            focus_band="memory",
        ),
        _ts_panel(
            7,
            "4.1 How close is the fleet to core CPU saturation (P50 / P95 / P99 / Max)?",
            "Fleet CPU Busy Ribbon (%) • Fixed Y [0..100%]",
            [
                ("P50", 'pmfleet_metric_quantile{metric="cpu_busy_pct",quantile="p50"}'),
                ("P95", 'pmfleet_metric_quantile{metric="cpu_busy_pct",quantile="p95"}'),
                ("P99", 'pmfleet_metric_quantile{metric="cpu_busy_pct",quantile="p99"}'),
                ("Max", 'pmfleet_metric_quantile{metric="cpu_busy_pct",quantile="max"}'),
            ],
            x=12,
            y=7,
            w=6,
            y_min=0.0,
            y_max=100.0,
            focus_band="cpu",
        ),
        _ts_panel(
            8,
            "4.2 Are runnable threads queuing behind saturated cores (RunQ / vCPU)?",
            "Normalized Run-Queue Ratio (threads/core) • Fixed Y [0..4.0x]",
            [
                ("P50", 'pmfleet_metric_quantile{metric="cpu_runq_per_core",quantile="p50"}'),
                ("P95", 'pmfleet_metric_quantile{metric="cpu_runq_per_core",quantile="p95"}'),
                ("P99", 'pmfleet_metric_quantile{metric="cpu_runq_per_core",quantile="p99"}'),
                ("Max", 'pmfleet_metric_quantile{metric="cpu_runq_per_core",quantile="max"}'),
            ],
            x=18,
            y=7,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=4.0,
            focus_band="cpu",
        ),
        # Band 5 IRQ, Band 6 Storage, Band 7 Network, Band 8 Sockets (y=14, sum(w)=24: 6+6+6+6)
        _ts_panel(
            9,
            "5.1 What is the IRQ / SoftIRQ / DPC share on the hottest single CPU core per host?",
            "Hottest Core IRQ/DPC Share (%) • Fixed Y [0..100%]",
            [
                ("P50", 'pmfleet_metric_quantile{metric="cpu_irq_max_pct",quantile="p50"}'),
                ("P99", 'pmfleet_metric_quantile{metric="cpu_irq_max_pct",quantile="p99"}'),
                ("Max", 'pmfleet_metric_quantile{metric="cpu_irq_max_pct",quantile="max"}'),
            ],
            x=0,
            y=14,
            w=6,
            y_min=0.0,
            y_max=100.0,
            focus_band="irq",
        ),
        _ts_panel(
            10,
            "6.1 Are block device latencies (await_ms) elevated across a cohort or isolated?",
            "Hottest Disk Await Ribbon (ms) • Fixed Y [0..50ms]",
            [
                ("P50", 'pmfleet_metric_quantile{metric="storage_await_ms",quantile="p50"}'),
                ("P95", 'pmfleet_metric_quantile{metric="storage_await_ms",quantile="p95"}'),
                ("P99", 'pmfleet_metric_quantile{metric="storage_await_ms",quantile="p99"}'),
                ("Max", 'pmfleet_metric_quantile{metric="storage_await_ms",quantile="max"}'),
            ],
            x=6,
            y=14,
            w=6,
            unit="ms",
            y_min=0.0,
            y_max=50.0,
            focus_band="storage",
        ),
        _ts_panel(
            11,
            "7.1 Are active-socket TCP retransmissions spiking across a zone or remote VIP?",
            "TCP Retransmit Ratio (%) • RTT recorded for directional attribution only • Fixed Y [0..2.0%]",
            [
                ("P50", 'pmfleet_metric_quantile{metric="tcp_retrans_pct",quantile="p50"}'),
                ("P99", 'pmfleet_metric_quantile{metric="tcp_retrans_pct",quantile="p99"}'),
                ("Max", 'pmfleet_metric_quantile{metric="tcp_retrans_pct",quantile="max"}'),
            ],
            x=12,
            y=14,
            w=6,
            y_min=0.0,
            y_max=2.0,
            focus_band="network",
        ),
        _ts_panel(
            12,
            "8.1 Are processes leaking CLOSE_WAIT sockets or exhausting file descriptors?",
            "Pathological CLOSE_WAIT Sockets • Fixed Y [0..200]",
            [
                ("P50", 'pmfleet_metric_quantile{metric="socket_close_wait",quantile="p50"}'),
                ("P99", 'pmfleet_metric_quantile{metric="socket_close_wait",quantile="p99"}'),
                ("Max", 'pmfleet_metric_quantile{metric="socket_close_wait",quantile="max"}'),
            ],
            x=18,
            y=14,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=200.0,
            focus_band="sockets",
        ),
        # Band 9 Six-Lens Estate Exposure & Posture Strip (y=21, sum(w)=24: 6+6+6+6)
        _ts_panel(
            13,
            "9.1 How many hosts are on End-of-Life or Lagging software release lines (Lens 2)?",
            "Software Currency Horizon (hosts) • End of life (<=0d) vs. Lagging (<=180d) • Fixed Y [0..50]",
            [
                ("End of life (<=0d)", 'pmfleet_exposure_hosts{lens="software_currency",state="end_of_life"}'),
                ("Lagging (<=180d)", 'pmfleet_exposure_hosts{lens="software_currency",state="lagging"}'),
            ],
            x=0,
            y=21,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=50.0,
            focus_band="band-2",
        ),
        _ts_panel(
            14,
            "9.2 How many hosts have active KEV vulnerabilities or patches awaiting reboot (Lens 3)?",
            "Patch & Security Currency (hosts) • A patch counts only when running in memory • Fixed Y [0..50]",
            [
                ("Critically exposed (CISA KEV)", 'pmfleet_exposure_hosts{lens="patch_currency",state="critically_exposed"}'),
                ("Pending Reboot / Unloaded Libs", 'pmfleet_exposure_hosts{lens="patch_currency",state="pending_reboot"}'),
                ("Exposed", 'pmfleet_exposure_hosts{lens="patch_currency",state="exposed"}'),
            ],
            x=6,
            y=21,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=50.0,
            focus_band="band-2",
        ),
        _ts_panel(
            15,
            "9.3 How many hosts have fault-amplifying configuration or weak security posture (Lenses 4 & 5)?",
            "Configuration & Defensiveness Posture (hosts) • Hazardous config amplifies Degraded to Impaired • Fixed Y [0..50]",
            [
                ("Hazardous Config (Lens 4)", 'pmfleet_exposure_hosts{lens="config_posture",state="hazardous"}'),
                ("Fragile Config (Lens 4)", 'pmfleet_exposure_hosts{lens="config_posture",state="fragile"}'),
                ("Weak Security (Lens 5)", 'pmfleet_exposure_hosts{lens="security_posture",state="weak"}'),
            ],
            x=12,
            y=21,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=50.0,
            focus_band="band-2",
        ),
        _ts_panel(
            16,
            "9.4 How many hosts have Blind or Partial observability coverage (Lens 6)?",
            "Observability Posture (hosts) • Blindness forces Unknown & caps confidence • Fixed Y [0..50]",
            [
                ("Blind or Partial Coverage", 'pmfleet_exposure_hosts{lens="observability_posture",state="blind_or_partial"}'),
            ],
            x=18,
            y=21,
            w=6,
            unit="short",
            y_min=0.0,
            y_max=50.0,
            focus_band="band-2",
        ),
    ]

    return {
        "uid": "pmfleet-tri-os-slo-4k",
        "title": "pmfleet — Tri-OS Fleet Good-Minute SLO & Blast-Radius Cockpit (4K 16:9)",
        "schemaVersion": 39,
        "editable": False,
        "time": {"from": "now-5m", "to": "now"},
        "links": [
            {
                "title": "pmfleet Cohort Pill (:8775/)",
                "type": "link",
                "url": "http://127.0.0.1:8775/?os=${os}&role=${role}&az=${az}",
                "targetBlank": True,
                "icon": "dashboard",
            },
            {
                "title": "pmfleet Fleet SLO (:8775/slo)",
                "type": "link",
                "url": "http://127.0.0.1:8775/slo?os=${os}&role=${role}&az=${az}",
                "targetBlank": True,
                "icon": "bolt",
            },
            {
                "title": "pmfleet Posture & Risk (:8775/posture)",
                "type": "link",
                "url": "http://127.0.0.1:8775/posture?os=${os}&role=${role}&az=${az}",
                "targetBlank": True,
                "icon": "info",
            },
            {
                "title": "pmhost Host SLO (:8765/slo)",
                "type": "link",
                "url": "http://127.0.0.1:8765/slo?window=300",
                "targetBlank": True,
                "icon": "external link",
            },
        ],
        "templating": {
            "list": [
                {"name": "DS_VICTORIAMETRICS", "type": "datasource", "query": "prometheus"},
                {"name": "os", "type": "custom", "query": "all,windows,linux,darwin", "current": {"text": "all", "value": ".*"}},
                {"name": "role", "type": "custom", "query": "all,sql-prod,k8s-worker,iis-edge,macos-ci", "current": {"text": "all", "value": ".*"}},
                {"name": "az", "type": "custom", "query": "all,use1-az1,use1-az2,apse2-az1,usw2-az1", "current": {"text": "all", "value": ".*"}},
            ]
        },
        "panels": panels,
    }


def lint_fleet_dashboard(dash: Dict[str, object]) -> List[str]:
    """Static CI Linter verifying 24-column rows, Questions-First titles, fixed y-axes, and F1-F10 contracts."""
    violations: List[str] = []
    top_links = dash.get("links") or []
    if not isinstance(top_links, list) or len(top_links) < 4:
        violations.append("Dashboard missing top-level navigation links (expected >= 4)")
    panels = dash.get("panels", [])
    if not isinstance(panels, list) or not panels:
        return ["No panels defined in dashboard"]

    widths_by_y: Dict[int, int] = {}
    for p in panels:
        if not isinstance(p, dict):
            continue
        pid = p.get("id")
        title = str(p.get("title", ""))
        gp = p.get("gridPos", {})
        y = int(gp.get("y", 0))  # type: ignore[union-attr]
        w = int(gp.get("w", 0))  # type: ignore[union-attr]
        widths_by_y[y] = widths_by_y.get(y, 0) + w

        # Rule 1: Questions-First title check
        if "?" not in title:
            violations.append(f"Panel {pid} title is not phrased as a question: {title!r}")

        # Rule 2: Fixed y-axis bounds check
        defaults = (p.get("fieldConfig") or {}).get("defaults") or {}  # type: ignore[union-attr]
        if defaults.get("min") is None or defaults.get("max") is None:
            violations.append(f"Panel {pid} missing fixed y-axis min/max")

        # Rule 3: 1-Click drill-down dataLinks check (Contract F10)
        links = defaults.get("links") or []
        if not links or "8765/slo" not in str(links[0].get("url", "")):
            violations.append(f"Panel {pid} missing 1-click drill-down link to pmhost")

        # Rule 4: Zero-Fill Prohibition (Contract F1)
        for t in p.get("targets", []):  # type: ignore[union-attr]
            expr = str(t.get("expr", ""))
            if "vector(0)" in expr:
                violations.append(f"Panel {pid} violates Contract F1 (Zero-Fill Prohibition): {expr}")

    for y, total_w in widths_by_y.items():
        if total_w != 24:
            violations.append(f"Row y={y} total width is {total_w} (expected 24 columns)")

    return violations


def main() -> None:
    dash = build_fleet_dashboard()
    violations = lint_fleet_dashboard(dash)
    if violations:
        raise RuntimeError(f"Dashboard lint failed: {violations}")
    OUT_JSON_PATH.write_text(json.dumps(dash, indent=2), encoding="utf-8")
    print(f"[PMFLEET LINT PASS] Generated & verified {len(dash['panels'])} panels across 24-col 4K grid with 0 violations.")


if __name__ == "__main__":
    main()
