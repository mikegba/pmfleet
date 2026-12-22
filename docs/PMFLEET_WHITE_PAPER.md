# `pmfleet` White Paper: Expected-Host Accounting, Associative Tail Attribution, and Six-Lens Control Across Heterogeneous Fleets

*   **Version:** `pmfleet v0.3.0`
*   **Date:** 2026-12-22
*   **Empirical Evidence Environment:** Live `pmfleet v0.3.0` (`127.0.0.1:8775`) + live `pmcd` target ingestion from `NBK0736` (`Windows 10.0.26100.10185`, `127.0.0.1:44321` via `pmproxy` `127.0.0.1:44322`)

---

## 1. The Problem to Be Solved

Fleet-scale infrastructure observability fails on five structural defects that worsen as host counts grow from tens to tens of thousands across Windows, Linux, and macOS.

First, **denominator survivorship bias hides outages**. Standard Prometheus and commercial fleet dashboards compute availability over `count(up == 1)`—the hosts still reporting. When an availability zone loses power, a rack switch partitions, or a monitoring daemon crashes across 40% of a cohort, the remaining 60% still report 100% healthy and the fleet SLO stays green.

Second, **averaging percentiles across hosts destroys tail visibility**. Computing `avg(p99_latency)` across 50 hosts or rolling up mean CPU across a mixed Windows/Linux cluster masks single-host lockups, single-core interrupt pinning, and localized storage stalls. Conversely, rendering 500 per-host spaghetti lines makes a dashboard unreadable in under ten seconds.

Third, **fleet views fail to separate systemic cohort faults from isolated host outliers**. When 16 of 47 hosts breach storage latency simultaneously, responders waste minutes checking hosts one by one instead of immediately seeing that 100% of breaching hosts sit inside `az=use1-az2` or run a specific filter driver (`csagent.sys`). Manual slicing across OS, role, rack, AZ, kernel version, and EDR agent does not scale during a live page.

Fourth, **cardinality explosion breaks central time-series stores**. Shipping per-process (`PID`, `cmdline`) and per-socket (`5-tuple`) labels into Prometheus or VictoriaMetrics multiplies time-series volume by `100x–1000x` per host, driving storage cost and query timeouts—yet omitting culprit processes forces responders back to SSH/RDP when a host degrades.

Fifth, **operational triage and future-risk posture live in disconnected silos**, and unredacted vulnerability data creates security risk on shared wallboards. Platform teams need to see EOL kernels, KEV exposure, pending reboots, and hazardous configs alongside live SLO impact without leaking exact vulnerable hostnames onto operations room monitors.

---

## 2. The `pmfleet` Approach and Contrast with Conventional Fleet Tools

`pmfleet` (`v0.3.0`) is a zero-dependency Python 3.12+ fleet control tower supporting direct `pmcd` daemons, hierarchical `pmcd`/`pmproxy` aggregators, lower-tier `pmfleet` relays, `pmlogger` archive replay (`kind="pmcd_archive"`), and outbound HTTPS/mTLS `pmhost` edge push. It preserves the same 10-Second Rule, Questions-First layout, and Honest Measurement contracts (`F1–F10`) as `pmhost`, scaled through a cardinality-bounded three-plane architecture.

| Dimension | Conventional Fleet Dashboards / Metrics Platforms | `pmfleet` (`v0.3.0`) Approach |
| :--- | :--- | :--- |
| **SLO Denominator** | `count(up == 1)` (reporting hosts only); silent hosts vanish | Authoritative expected inventory `N_expected` partitioned into 6 explicit buckets (`Healthy`, `Breaching`, `Stale >30s`, `Dark`, `Maintenance`); quorum interlock forces `UNKNOWN` below `80%` fresh reporting |
| **Percentile Aggregation** | Average of per-host percentiles or raw high-memory histograms | Associative `TDigest` sketches (exact below `256` samples; mergeable across cohorts without averaging percentiles) rendered as `P50 / P95 / P99 / Max` ribbons with fixed Y-axes |
| **Cohort Filtering & Slicing** | Full-table scans or slow remote TSDB regex queries (`1–5 s`) | In-memory Roaring-style `CohortBitmapIndex` intersecting OS, role, AZ, SLO, and posture bitsets (`10.4–17.5 ms` measured) |
| **Blast-Radius Attribution** | Manual correlation by human responders | Single-pass G-test and Risk-Ratio common-factor engine (`F-SLI-B4`) + directional TCP VIP topology correlator (distinguishing local host vs. rack vs. remote VIP) |
| **Cardinality Control** | High-cardinality `pid`/`socket` labels pushed to TSDB or omitted entirely | Three-plane split: **Plane A** `<= 32` low-cardinality series/host (`90` total `/metrics` series, `7,048 B`), **Plane B** conditional Top-5 culprits persisted only on degraded minutes in SQLite WAL, **Plane C** `<= 2 KB` posture envelope |
| **Fleet-to-Host Handoff** | Copy hostname, switch tool, re-select time window | 1-click / `Space`-key inline 50% slide-over `pmhost` drawer + deep link (`/slo?host=<fqdn>&window=300&focus=<band>&from_fleet=...`) |
| **Alerting & Self-Monitoring** | External alert manager + brittle polling scripts | Stateless IP-pinned SSRF-guarded HMAC-SHA256 transition webhooks (`pmfleet/webhook_emitter.py`, zero KEV host leakage) + `watchdog` block and `pmfleet_watchdog_*` OpenMetrics |

### 2.1 Expected-Host Dark-Host Accounting and Two-Tier Fleet SLOs

Band 1 answers the first three seconds of triage: *is the fleet healthy, what is the blast radius, and how many expected hosts are dark or stale?* Rather than collapsing availability into one blended percentage, `pmfleet` reports two distinct metrics: **Host-Minute Yield %** (continuous fraction of active expected host-minutes meeting SLIs) and **Good Cohort-Minutes %** (binary gate driving multi-window `1h`/`6h` burn-rate paging).

![pmfleet App 2 9-Band Fleet SLO Cockpit](images/pmfleet_app2_slo_overview.png)
*Figure 1 — Live App 2 (`/slo`) on `pmfleet v0.3.0`. Band 1 accounts for all `48` expected hosts (`46` fresh healthy, `1` fresh breaching, `0` stale, `0` dark, `1` maintenance; `Host-Minute Yield 97.87%`, `Good Cohort-Minutes 99.82%`), explicitly discloses mixed provenance (`29 proxy / 18 native PSI`), and reports Roaring bitmap filter latency (`17.46 ms`) in the top bar.*

![pmfleet Band 1 Dark-Host Accounting subwindow](images/pmfleet_app2_band1_dark_accounting.png)
*Figure 2 — Focused subwindow of Band 1 showing the 6-bucket Dark-Host Accounting strip, Two-Tier Fleet SLO tiles, and Role × AZ × OS blast-radius matrix (`sql-prod × use1-az2: 1/8 Bad`).*

When real `pmcd` targets are configured via `--pmcd-targets` or `--pmcd-inventory`, `pmfleet` automatically disables its synthetic 48-host fleet and pre-registers every configured target with `last_sample_ts = 0.0` so unreachable daemons appear immediately in bucket 5 (`DARK (SILENT)`) rather than disappearing from the UI.

![pmfleet live polling local NBK0736 pmcd](images/pmfleet_live_pmcd_nbk0736.png)
*Figure 3 — Live `pmfleet --pmcd-targets 127.0.0.1:44321 --pmproxy-url http://127.0.0.1:44322` polling `NBK0736`'s local Windows `pmcd`. Synthetic demo hosts are disabled (`1/1` expected hosts), bitmap filtering runs in `3.68 ms`, and live `NBK0736` memory headroom (`6.2%` available) is ingested with `MODELLED (windows proxy)` provenance explicitly flagged.*

### 2.2 Single-Pass G-Test Common-Factor Attribution

Conventional dashboards force responders to guess whether 16 failing hosts represent independent failures or a shared fault domain. `pmfleet`'s attribution engine (`pmfleet/attribution_engine.py`) evaluates every cohort dimension and pairwise boundary (`os`, `role`, `az`, `rack`, `kernel`, `edr_agent`, `fltmgr_driver`) in a single pass using the log-likelihood ratio **G-test** and **Risk Ratio**.

![pmfleet AZ Storage Brownout G-test attribution](images/pmfleet_app2_san_brownout_attribution.png)
*Figure 4 — `/slo?scenario=san_brownout` demonstrating systemic cohort localization. All `16` breaching hosts out of `47` active expected (`Host-Minute Yield 65.96%`, `Fast Burn 68.09x`) are immediately attributed in Band 2 to `az=use1-az2` (`100.0%` breach coverage, `100.0%` slice failure rate, Risk Ratio `62.0x`, `G = 60.284`, `p = 8.21e-15`), separating an AZ-wide storage brownout from host-local noise.*

![pmfleet Band 2 G-test Attribution subwindow](images/pmfleet_app2_band2_gtest.png)
*Figure 5 — Focused subwindow of Band 2 during the AZ storage brownout: Neutral Cause Hypothesis card (Contract F9), ranked Risk-Ratio common-factor pills, and clickable Six-Lens estate verdict strip.*

### 2.3 Bounded-Cardinality Fleet-to-Host Drill-Down (Seconds 7–10)

Band 9 ranks worst-offending hosts with their Plane B culprit process/socket captured during the breaching minute. Clicking any row (or pressing `j`/`k`/`Space`) opens an inline 50% slide-over `pmhost` drawer with live edge metrics, avoiding full-page context switches while preserving a 1-click button (`Open Full 4K pmhost (/slo)`) that passes `?host=`, `?window=`, `?focus=`, and `?from_fleet=` directly to `pmhost`'s allowlisted PMAPI pool.

![pmfleet Band 9 Worst-Offenders Leaderboard](images/pmfleet_app2_band9_leaderboard.png)
*Figure 6 — Focused subwindow of Band 9 showing multi-line zero-clip symptoms, `MEASURED` vs. `MODELLED` provenance pills, holistic verdicts, and same-minute culprit PIDs.*

![pmfleet inline 50% pmhost slide-over drawer](images/pmfleet_app2_inline_drawer.png)
*Figure 7 — Live App 2 (`/slo`) with the inline 50% slide-over `pmhost` drawer open on `sql-prod-use1-az1-01`, displaying the cohort breadcrumb, live edge bridge status (`Connected to local pmhost :8765`), Plane B culprit envelope (`sqlservr.exe (4120)`), and keyboard navigation (`← Prev (k)`, `Next (j) →`, `Esc`).*

### 2.4 Six-Lens Estate Posture, Wallboard RBAC Redaction, and App 1 Pill View

App 3 (`/posture`) consolidates Lenses 2–6 across the entire fleet (Software Currency Cliff by OS/kernel line, Patch/KEV/Essential Eight Latency percentiles, Configuration Fault-Amplification Leaderboard, Security Containment, Observability Matrix, and VMware ESXi / Kubernetes cross-layer joins). Unauthenticated and wallboard views redact host-level KEV targets and failed security control lists (`REDACTED-HOST (RBAC required)`) while preserving aggregate counts for management visibility. App 1 (`/`) provides a compact 7-module fleet pill bar and 3-across widescreen flyouts sharing the exact same Band 0 filter bar and URL query state.

![pmfleet App 3 Weekly Six-Lens Posture Review in Wallboard Mode](images/pmfleet_app3_posture_wallboard.png)
*Figure 8 — Live App 3 (`/posture`) in Wallboard Mode (`F-BL-POSTURE-5`). Panels P1–P5 expose aggregate risk (`1 EOL / 4 OS lines`, `1 Open CISA KEV Host`, `2 Pending Reboot`, `Patch Latency P50 1.5d / P99 7.009d`, `18 Native PSI / 30 Modelled PSI`) while redacting exact vulnerable host identities until an authorized responder submits `X-PMFleet-RBAC-Token` via `sessionStorage`.*

![pmfleet App 1 Fleet Pill and 3-Across Flyout](images/pmfleet_app1_pill_live.png)
*Figure 9 — Live App 1 (`/`) compact fleet pill strip, Six-Lens estate exposure strip, and 3-across widescreen diagnostic flyout.*

---

## 3. Empirical Evidence and Asserted Value

All measurements below were captured live on `2026-12-22 14:15:41 AEDT` from `pmfleet v0.3.0` (`127.0.0.1:8775`) and from the live `NBK0736` `pmcd` poller (`127.0.0.1:18775` -> `127.0.0.1:44321`) over 8 consecutive requests per endpoint:

| Metric | Measured Value | Target / Contract Bound | Status |
| :--- | :--- | :--- | :--- |
| **Roaring Bitmap Filter Latency (`filter_latency_ms`)** | `10.4 ms` (48 hosts) / `3.68 ms` (`NBK0736` live `pmcd`) | `< 100 ms` interactive SLA | Pass (`9.6x` margin) |
| **`/api/fleet/summary` Unfiltered (Median / P95)** | `15.32 ms` / `17.26 ms` (`44,340 B`) | `< 100 ms` | Pass |
| **`/api/fleet/summary?os=windows&role=sql-prod` (Median / P95)** | `13.00 ms` / `15.71 ms` (`43,332 B`) | `< 100 ms` | Pass |
| **`/api/fleet/posture` Report (Median / P95)** | `9.19 ms` / `21.10 ms` (`2,702 B`) | `< 100 ms` | Pass |
| **`/metrics` OpenMetrics Stream A** | `90` series, `7,048 bytes`, `14.69 ms` median | Low-cardinality Plane A (`<= 32` series/host) | Pass |
| **G-Test Attribution on 16-Host AZ Brownout** | `az=use1-az2`: `100%` cov, `RR = 62.0x`, `G = 60.284`, `p = 8.21e-15` | Deterministic single-pass isolation | Pass |
| **Live Watchdog (`poll_age_s` / failures)** | `0.57 s`, `0` pmcd failures, `0` webhook failures | `< 10.0 s` stall ceiling | Pass |
| **Automated Test & E2E Coverage** | `29` unit tests + 24-col Grafana/MetricsQL lint + Playwright 4K E2E (`0` errors) | Cross-OS CI (Linux + macOS + Windows) | Pass |

### Asserted Operational Value

1. **Zero Blindness to Silent Outages:** Dividing by `N_expected` and enforcing an `80%` fresh-reporting quorum eliminates survivorship bias. Dark hosts and stale agents trigger explicit `DARK_HOST_QUORUM_LOSS` webhooks and `UNKNOWN` cohort states instead of green availability reports.
2. **Immediate Distinction Between Systemic Faults and Outliers:** Single-pass G-test attribution (`p = 8.21e-15` on `az=use1-az2`) replaces 15–30 minutes of manual cross-host correlation with one deterministic Band 2 diagnosis, while preserving exact small-cohort quantiles (`TDigest`) and 1-click drill-down into `pmhost`.
3. **Predictable Cost and Zero-Dependency Portability:** Separating Plane A (`90` OpenMetrics series, `7,048 B`), Plane B (on-degradation SQLite WAL culprits), and Plane C (`<= 2 KB` posture envelopes) prevents TSDB cardinality blowups. Because `pmfleet` uses only Python 3.12+ standard library modules and native PCP `pmcd`/`pmproxy`/`pmlogger` primitives, it deploys identically across Windows, Linux, and macOS without external database clusters or commercial SaaS lock-in.

### Explicit Non-Goals

`pmfleet` does not replace long-term metric warehouses (it exports Stream A via `/metrics`), does not embed full user/role session IAM (it delegates SSO to a reverse proxy and enforces stateless RBAC tokens for KEV redaction), does not index logs, and does not execute automated remediation (it emits signed stateless transition webhooks only).
