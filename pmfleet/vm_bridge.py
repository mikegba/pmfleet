"""Contained VictoriaMetrics / Prometheus OpenMetrics Exporter & MetricsQL Bridge for pmfleet.

Formats Stream A low-cardinality fleet & per-host series (<=32 series/host with only
`{host, os, role, az}` labels) into OpenMetrics / Prometheus exposition text without
high-cardinality process or socket label explosion.
"""

from __future__ import annotations

from typing import Dict, List


def format_openmetrics_stream_a(snapshot: Dict[str, object]) -> str:
    """Render Stream A low-cardinality metrics in Prometheus / VictoriaMetrics exposition format."""
    lines: List[str] = [
        "# HELP pmfleet_expected_hosts Authoritative expected inventory host count by accounting bucket",
        "# TYPE pmfleet_expected_hosts gauge",
    ]
    acct = snapshot.get("accounting", {})
    if isinstance(acct, dict):
        lines.append(f'pmfleet_expected_hosts{{bucket="healthy"}} {acct.get("n_healthy", 0)}')
        lines.append(f'pmfleet_expected_hosts{{bucket="degraded_or_critical"}} {acct.get("n_degraded_or_critical", 0)}')
        lines.append(f'pmfleet_expected_hosts{{bucket="stale"}} {acct.get("n_stale", 0)}')
        lines.append(f'pmfleet_expected_hosts{{bucket="dark_unexpected"}} {acct.get("n_dark_unexpected", 0)}')
        lines.append(f'pmfleet_expected_hosts{{bucket="maintenance"}} {acct.get("n_maintenance", 0)}')
        lines.append(f'pmfleet_completeness_ratio {round(float(acct.get("completeness_pct", 0.0)) / 100.0, 4)}')

    slo = snapshot.get("slo_summary", {})
    if isinstance(slo, dict):
        lines.extend(
            [
                "# HELP pmfleet_host_minute_yield_pct Continuous Fleet Host-Minute Yield percentage",
                "# TYPE pmfleet_host_minute_yield_pct gauge",
                f'pmfleet_host_minute_yield_pct {slo.get("host_minute_yield_pct", 0.0)}',
                "# HELP pmfleet_cohort_good_minutes_pct Binary Good Cohort-Minute percentage",
                "# TYPE pmfleet_cohort_good_minutes_pct gauge",
                f'pmfleet_cohort_good_minutes_pct {slo.get("cohort_good_minutes_pct", 0.0)}',
                "# HELP pmfleet_error_budget_burn_rate Multi-window error budget burn rate",
                "# TYPE pmfleet_error_budget_burn_rate gauge",
                f'pmfleet_error_budget_burn_rate{{window="1h"}} {slo.get("burn_rate_1h", 0.0)}',
                f'pmfleet_error_budget_burn_rate{{window="6h"}} {slo.get("burn_rate_6h", 0.0)}',
            ]
        )

    dists = snapshot.get("distributions", {})
    if isinstance(dists, dict):
        lines.append("# HELP pmfleet_metric_quantile Fleet distribution quantiles (P50, P95, P99, Max)")
        lines.append("# TYPE pmfleet_metric_quantile gauge")
        for m_key, pcts in dists.items():
            if not isinstance(pcts, dict):
                continue
            safe_m = m_key.replace(".", "_")
            for q_label in ("p50", "p95", "p99", "max"):
                val = pcts.get(q_label)
                if isinstance(val, (int, float)):
                    lines.append(f'pmfleet_metric_quantile{{metric="{safe_m}",quantile="{q_label}"}} {val}')

    return "\n".join(lines) + "\n"
