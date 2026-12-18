# grafana

## Overview
Dashboards-as-Code generator, static CI linter, and VictoriaMetrics/Prometheus recording and multi-window alert rule generator for the `pmfleet` 4K 16:9 Tri-OS Fleet Good-Minute SLO & Blast-Radius Cockpit. Enforces 24-column grid geometry, Questions-First panel titles, fixed y-axis bounds, and Fleet Anti-Deception Contracts F1–F10.

## Interface
- **Entrypoints & APIs:**
  - `[generate_fleet_dashboard.py:OUT_JSON_PATH]` — Output path (`grafana/pmfleet_tri_os_slo_and_blast_radius_dashboard.json`) for the generated Grafana dashboard JSON.
  - `[generate_fleet_dashboard.py:build_fleet_dashboard]` — Builds and returns the complete Grafana dashboard dictionary (`uid: "pmfleet-tri-os-slo-4k"`, `schemaVersion: 39`, templating variables `DS_VICTORIAMETRICS`, `os`, `role`, `az`, and 16 time-series panels across 4 horizontal 24-column bands, including Band 9 Six-Lens Estate Exposure & Posture panels `9.1..9.4`).
  - `[generate_fleet_dashboard.py:lint_fleet_dashboard]` — Static CI linter validating `dash: Dict[str, object]` and returning `List[str]` of contract or geometry violations.
  - `[generate_fleet_dashboard.py:main]` — CLI entry point that builds the dashboard, runs `lint_fleet_dashboard`, raises `RuntimeError` on any violation, or writes the formatted JSON to `OUT_JSON_PATH`.
  - `[fleet_slo_rules.py:OUT_RULES_PATH]` — Output path (`grafana/pmfleet_slo_recording_and_alert_rules.yml`) for the VictoriaMetrics/Prometheus recording and alerting rules YAML.
  - `[fleet_slo_rules.py:RULES_YAML]` — Canonical YAML string defining the `pmfleet_two_tier_good_minute_slis` rule group (`1m` evaluation interval).
  - `[fleet_slo_rules.py:write_rules_yaml]` — Writes `RULES_YAML` to `OUT_RULES_PATH` and returns the written `Path`.
- **Inputs & Outputs:**
  - `[generate_fleet_dashboard.py:build_fleet_dashboard]` takes no arguments and outputs a JSON-serializable `Dict[str, object]` representing the Grafana v39 dashboard model.
  - `[generate_fleet_dashboard.py:lint_fleet_dashboard]` accepts a dashboard `Dict[str, object]` and returns a `List[str]` of violation messages (empty list when compliant).
  - `[fleet_slo_rules.py:write_rules_yaml]` takes no arguments and writes the YAML rules file to disk, returning its `Path`.

## Invariants
- **Non-Empty Panel Set:** `[generate_fleet_dashboard.py:lint_fleet_dashboard]` rejects any dashboard where `panels` is missing, not a list, or empty.
- **Strict 24-Column Grid Geometry:** `[generate_fleet_dashboard.py:lint_fleet_dashboard]` verifies that for every distinct row coordinate `gridPos.y` (`y=0`, `y=7`, `y=14`, `y=21`), the sum of `gridPos.w` across all panels in that row equals `24`.
- **Rule 1 — Questions-First Panel Titles:** `[generate_fleet_dashboard.py:lint_fleet_dashboard]` enforces that every panel `title` contains `?` so titles phrase an operational question rather than a raw metric identifier.
- **Rule 2 — Fixed Y-Axis Bounds:** `[generate_fleet_dashboard.py:lint_fleet_dashboard]` enforces that every panel sets non-`None` `fieldConfig.defaults.min` and `fieldConfig.defaults.max` bounds to prevent auto-scale noise amplification.
- **Rule 3 — Single-Host Drill-Down Link (Contract F10):** `[generate_fleet_dashboard.py:_ts_panel]` and `[generate_fleet_dashboard.py:lint_fleet_dashboard]` require every panel's `fieldConfig.defaults.links[0].url` to target `8765/slo` (`http://127.0.0.1:8765/slo?host=${__field.labels.host}&window=300&focus=<focus_band>`).
- **Rule 4 — Zero-Fill Prohibition (Contract F1):** `[generate_fleet_dashboard.py:lint_fleet_dashboard]` prohibits `vector(0)` inside any panel target `expr` so dark or missing telemetry never renders as zero saturation or 100% health.
- **Fail-Closed Generation:** `[generate_fleet_dashboard.py:main]` raises `RuntimeError` before writing `OUT_JSON_PATH` if `lint_fleet_dashboard` returns any violations.
- **Expected-Host Accounting, Quorum Denominator & Six-Lens Exposure Rules (Contracts F1, F2, F5):** `[fleet_slo_rules.py:RULES_YAML]` computes `pmfleet:sli_a1_quorum_ratio:1m` using `clamp_min(healthy + degraded_or_critical + stale + dark_unexpected, 1)` over `pmfleet_expected_hosts` buckets rather than `count(up == 1)`, requires both `pmfleet:sli_a1_quorum_ratio:1m >= bool 0.995` and `pmfleet_host_minute_yield_pct >= bool 99.5` for `pmfleet:cohort_good_minute:1m`, pages on `PMFleetFastErrorBudgetBurnPage` only when `pmfleet_error_budget_burn_rate{window="1h"} >= 14.4` and `pmfleet_expected_hosts{bucket="degraded_or_critical"} >= 2` for `5m`, fires `PMFleetDarkHostQuorumLoss` when `pmfleet:sli_a1_quorum_ratio:1m < 0.80` for `2m`, records `pmfleet:at_risk_exposure_hosts:1m` across worst-tier Six-Lens posture gauges (`pmfleet_exposure_hosts`), and alerts on `PMFleetCriticalKevOrEolExposure` when `critically_exposed >= 1` or `end_of_life >= 1` for `15m`.

## Side Effects
- `[generate_fleet_dashboard.py:main]` writes UTF-8 formatted JSON to `[generate_fleet_dashboard.py:OUT_JSON_PATH]` (`grafana/pmfleet_tri_os_slo_and_blast_radius_dashboard.json`) and prints a lint pass summary to `stdout`.
- `[fleet_slo_rules.py:write_rules_yaml]` writes UTF-8 YAML to `[fleet_slo_rules.py:OUT_RULES_PATH]` (`grafana/pmfleet_slo_recording_and_alert_rules.yml`) and prints the written file path to `stdout` when executed as `__main__`.

## Verification
```bash
python grafana/generate_fleet_dashboard.py
python grafana/fleet_slo_rules.py
python -m unittest discover -s tests -p "test_*.py" -v
```
