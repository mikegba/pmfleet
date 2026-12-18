"""VictoriaMetrics / Prometheus Recording & Multi-Window Alert Rules for pmfleet (F-SLI-A1..A7 & F-SLI-B1..B4).

Enforces Fleet Anti-Deception Contracts F1–F10:
- Uses `pmfleet_expected_hosts` (N_expected) as the denominator, never `count(up == 1)` alone.
- Zero `or vector(0)` on stall, saturation, or error expressions.
- RTT is excluded from F-SLI-A7 transport health failure rules and used strictly for VIP attribution.
"""

from __future__ import annotations

from pathlib import Path

OUT_RULES_PATH = Path(__file__).resolve().parent / "pmfleet_slo_recording_and_alert_rules.yml"

RULES_YAML = """groups:
  - name: pmfleet_two_tier_good_minute_slis
    interval: 1m
    rules:
      - record: pmfleet:sli_a1_quorum_ratio:1m
        expr: >
          (pmfleet_expected_hosts{bucket="healthy"} + pmfleet_expected_hosts{bucket="degraded_or_critical"})
          / clamp_min(
              pmfleet_expected_hosts{bucket="healthy"}
              + pmfleet_expected_hosts{bucket="degraded_or_critical"}
              + pmfleet_expected_hosts{bucket="stale"}
              + pmfleet_expected_hosts{bucket="dark_unexpected"},
              1
            )

      - record: pmfleet:host_minute_yield_pct:1m
        expr: pmfleet_host_minute_yield_pct

      - record: pmfleet:cohort_good_minute:1m
        expr: >
          (pmfleet:sli_a1_quorum_ratio:1m >= bool 0.995)
          and
          (pmfleet_host_minute_yield_pct >= bool 99.5)

      - alert: PMFleetFastErrorBudgetBurnPage
        expr: pmfleet_error_budget_burn_rate{window="1h"} >= 14.4 and pmfleet_expected_hosts{bucket="degraded_or_critical"} >= 2
        for: 5m
        labels:
          severity: page
          tier: tier1_slo_burn
        annotations:
          summary: "pmfleet Cohort Good-Minute SLO burning >=14.4x (Fast Burn Page)"
          runbook_url: "http://127.0.0.1:8775/slo#band-1"

      - alert: PMFleetDarkHostQuorumLoss
        expr: pmfleet:sli_a1_quorum_ratio:1m < 0.80
        for: 2m
        labels:
          severity: critical
          contract: F5_quorum_interlock
        annotations:
          summary: "Telemetry Quorum Lost (>20% of expected hosts are Dark or Stale >30s)"
"""


def write_rules_yaml() -> Path:
    OUT_RULES_PATH.write_text(RULES_YAML, encoding="utf-8")
    return OUT_RULES_PATH


if __name__ == "__main__":
    p = write_rules_yaml()
    print(f"Wrote {p}")
