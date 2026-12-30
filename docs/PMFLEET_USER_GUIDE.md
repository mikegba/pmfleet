# `pmfleet` User Guide for Platform Engineers, Support Engineers, and Incident Responders

*   **Applies to:** `pmfleet v0.4.0` (Windows, Linux, and macOS)
*   **Audience:** Platform engineers, SREs, support engineers, and on-call incident responders

---

## 1. Quick Start and Deployment Topologies

`pmfleet` requires **Python 3.12+** with zero third-party runtime dependencies.

### 1.1 Clean-Clone Installation and Local Launch

```powershell
git clone https://github.com/mikegba/pmfleet.git
cd pmfleet
python -m pmfleet --port 8775
```

Or install the `pmfleet` console script:

```powershell
python -m pip install --no-build-isolation --no-deps .
pmfleet --port 8775
```

Web routes served on a single port (`http://127.0.0.1:8775`):
- **App 1 (`/`):** Compact 7-Module Fleet Pill & 3-Across Widescreen Flyouts
- **App 2 (`/slo`):** 9-Band Fleet Good-Minute SLO, Dark-Host Accounting & Blast-Radius Cockpit
- **App 3 (`/posture`):** Weekly Six-Lens Software/Patch/KEV/Config/Security Posture Review
- **APIs:** `/api/fleet/summary`, `/api/fleet/posture`, `/api/fleet/host/<id>/live`, `POST /api/fleet/ingest`, and `/metrics` (OpenMetrics / Prometheus exposition)

### 1.2 Polling Live Host `pmcd` Daemons and Hierarchical Aggregators

Supplying `--pmcd-targets` or `--pmcd-inventory` automatically disables the synthetic 48-host demo fleet and pre-registers all expected targets so unreachable hosts surface honestly as `DARK (SILENT)`:

```powershell
# Direct list of host pmcd daemons via local or gateway pmproxy:
pmfleet --port 8775 `
  --pmcd-targets 127.0.0.1:44321,sql-01.internal:44321,lnx-01.internal:44321 `
  --pmproxy-url http://127.0.0.1:44322 `
  --pmcd-interval 5.0
```

For multi-tier estates, pass `--pmcd-inventory fleet-inventory.json` using schema `pmfleet.inventory.v1`. Supported target `kind` values:
- `"pmcd_host"`: Direct host `pmcd` polled through `pmproxy_url`.
- `"pmcd_aggregator"`: Regional/AZ `pmcd` + `pmproxy` gateway with nested `children` targets.
- `"pmfleet_relay"`: Lower-tier `pmfleet` coordinator queried over `/api/fleet/summary` (automatically namespaced `<relay_id>:<child>`).
- `"pmcd_archive"`: Real PCP `pmlogger` archive replayed via `pmproxy` (requires explicit `--allow-archive-dir` / `PMFLEET_ARCHIVE_ROOT`).

Example `fleet-inventory.json`:

```json
{
  "schema": "pmfleet.inventory.v1",
  "default_pmproxy_url": "http://127.0.0.1:44322",
  "targets": [
    {
      "host_id": "az1-gateway",
      "kind": "pmcd_aggregator",
      "pmcd_host": "gw-az1.internal:44321",
      "pmproxy_url": "https://gw-az1.internal:44322",
      "region": "us-east-1",
      "az": "use1-az1",
      "children": [
        { "host_id": "sql-01", "kind": "pmcd_host", "pmcd_host": "sql-01.internal:44321", "role": "sql-prod", "rack": "R01" },
        { "host_id": "k8s-01", "kind": "pmcd_host", "pmcd_host": "k8s-01.internal:44321", "role": "k8s-worker", "rack": "R01" }
      ]
    },
    {
      "host_id": "drill-archive-01",
      "kind": "pmcd_archive",
      "archivefile": "20261222.0",
      "role": "sql-prod",
      "az": "use1-az2"
    }
  ]
}
```

Launch with archive containment, TLS 1.2+/mTLS, HMAC ingest auth, RBAC wallboard protection, and stateless outbound webhooks:

```powershell
pmfleet --host 0.0.0.0 --port 8775 --allow-host pmfleet.internal `
  --pmcd-inventory C:\etc\pmfleet\fleet-inventory.json `
  --allow-archive-dir C:\var\log\pcp\pmlogger `
  --hmac-secret "<ingest-hmac-secret>" `
  --rbac-token "<rbac-elevation-token>" `
  --tls-cert server.crt --tls-key server.key --tls-ca-cert ca.crt `
  --webhook-url https://hooks.internal/pmfleet-alerts `
  --webhook-secret "<webhook-hmac-secret>" `
  --webhook-cooldown 300
```

---

## 2. Incident Responder 10-Second Fleet Triage Workflow

Open `http://<pmfleet>:8775/slo` when a fleet page arrives.

![pmfleet App 2 9-Band Fleet SLO Cockpit](images/pmfleet_app2_slo_overview.png)

### Step 1 (Seconds 0–3): Check Band 1 — Blast Radius vs. Telemetry Blindness

![pmfleet Band 1 Dark-Host Accounting](images/pmfleet_app2_band1_dark_accounting.png)

1. Read the 6-bucket accounting bar: **`EXPECTED (N_EXP)`**, **`FRESH HEALTHY`**, **`FRESH BREACHING`**, **`STALE (>30S)`**, **`DARK (SILENT)`**, **`MAINTENANCE`**.
   - If `STALE + DARK > 0`, you have a telemetry loss or power/network partition—never treat the cohort as `OK`.
   - If fresh reporting drops below `80%`, the quorum interlock forces `UNKNOWN`.
2. Check **1.1 (Host-Minute Yield %)** vs. **1.2 (28-Day Cohort Error Budget & Burn Rate)**:
   - Low Yield with `NO PAGE` means localized outlier(s) rather than a cohort-wide SLA outage.
   - `PAGE (FAST BURN)` (`1h >= 14.4x` or `6h >= 6.0x`) confirms an active cohort-level incident.
3. Read **1.3 (Role × AZ × OS Blast-Radius Matrix)** to spot which cohort holds the highest failure ratio.

### Step 2 (Seconds 3–7): Read Band 2 — Systemic Boundary vs. Isolated Outlier

![pmfleet Band 2 G-Test Attribution](images/pmfleet_app2_band2_gtest.png)

- **Neutral Cause Hypothesis Card:** States immediately whether the fault is `CORRELATED_COHORT_INCIDENT` or `LOCALIZED_OUTLIERS` with confidence and scope.
- **2.2 Common-Factor Risk Ratio (`F-SLI-B4`):** Look for `Cov 100%` paired with high Risk Ratio (`RR >= 5x`)—for example `az=use1-az2` (`Cov 100% • RR 62x`) or `fltmgr=csagent.sys`. Click any cohort pill in Band 0 (`OS`, `Role`, `AZ`, `SLO`, `Posture`, or regex search) to slice the entire dashboard in `<20 ms`.
- **Bands 3–8 (Percentile Ribbons):** Distinguish distribution shapes across Memory, Compute, IRQ/DPC, Storage I/O, and Network/TCP:
  - `P50` flat, `P99`/`Max` spiking -> **Tail Outlier Skew** (isolated host fault).
  - `P50` shifting upward with `P95`/`P99` -> **Systemic Cohort Shift** (shared dependency, bad rollout, or storage/network fabric brownout).
  - In **Band 7/8 (TCP Topology)**, inspect whether retransmissions cluster on one host, one rack, or one remote VIP (note: passive RTT `srtt_ms` is directional attribution and never fails a host SLI).

### Step 3 (Seconds 7–10): Pivot to the Exact Offending Host in Band 9

![pmfleet Band 9 Leaderboard](images/pmfleet_app2_band9_leaderboard.png)

![pmfleet Inline 50% pmhost Slide-Over Drawer](images/pmfleet_app2_inline_drawer.png)

1. Click any row in Band 9 (or press **`j`** / **`k`** to step through worst offenders, **`Space`** to toggle the drawer, **`Esc`** to close).
2. Inspect the inline 50% slide-over `pmhost` drawer: verify live CPU/IRQ/Memory PSI/Disk Await/TCP Retrans, check the Plane B culprit process (`sqlservr.exe (4120)`), and note whether the live edge bridge is reachable.
3. Click **`↗ Open Full 4K pmhost (/slo)`** (or press **`Enter`**) to open `pmhost` pre-scoped to `?host=<fqdn>&window=300&focus=<band>&from_fleet=...` with a 1-click return breadcrumb back to your exact `pmfleet` cohort filter.

---

## 3. Weekly Posture Review and RBAC Elevation (App 3 `/posture`)

Platform and security teams use App 3 (`http://<pmfleet>:8775/posture`) to triage **Lenses 2–6 ("What hurts next")**:

![pmfleet App 3 Posture Review Wallboard Mode](images/pmfleet_app3_posture_wallboard.png)

- **Wallboard Safety (`F-BL-POSTURE-5`):** By default, host-level KEV CVEs, failed security controls, and affected `host_id`s render as `REDACTED-HOST (RBAC required)` so monitors in shared operations centers never expose a target list of unpatched machines.
- **Elevating Locally:** Paste the server's `--rbac-token` into the **RBAC Elevation Token** input and click **`Unlock KEV Details`**. The token is stored strictly in browser `sessionStorage` and sent in the `X-PMFleet-RBAC-Token` HTTP header (never written into the URL).
- **Locking Immediately:** Click **`Lock / Clear`** or **`Wallboard Lock`** in Band 0 before screen-sharing or leaving a workstation unattended.
- **Drill-Down:** Click any of the 6 Lens cards at the top (`data-lens="1".."6"`) to filter Panels P1–P5, or click any unredacted host row in Panel P2/P3 to open the inline `pmhost` drawer.

---

## 4. Stateless Outbound Webhooks and OpenMetrics Export

### 4.1 Outbound Webhook Events (`--webhook-url`)

`pmfleet` fires compact JSON payloads (`schema: "pmfleet.webhook.v1"`) strictly on **state transitions**, deduplicated per `alert_key` by `--webhook-cooldown` (default `300 s`):

| `event_type` | Trigger Condition | Payload Contents |
| :--- | :--- | :--- |
| `COHORT_BURN_RATE_PAGE` | `burn_rate_1h >= 14.4` or `burn_rate_6h >= 6.0` | `burn_rate_1h`, `burn_rate_6h` |
| `DARK_HOST_QUORUM_LOSS` | `quorum_ok` transitions `True -> False` | `completeness_pct`, `n_dark_unexpected` |
| `CORRELATED_COHORT_INCIDENT` | New `(dimension=value:domain)` G-test incident | `cohort` key |
| `KEV_EXPOSURE_INCREASED` | Aggregate `lens3_kev_critical` increases | `previous_count`, `current_count` *(aggregate only; never leaks host IDs)* |

When `--webhook-secret` is configured, verify incoming webhooks on your receiver by computing `HMAC-SHA256(secret, f"{X-PMFleet-Timestamp}.{raw_body}")` and comparing in constant time against `X-PMFleet-Signature`. `pmfleet` connects directly to the DNS-resolved pinned IP, blocks link-local/metadata/multicast targets, never follows HTTP 301/302 redirects, and counts `200–299` as success.

### 4.2 Prometheus / VictoriaMetrics Scraping (`/metrics`)

Configure a standard scrape job against `http://<pmfleet>:8775/metrics`:

```yaml
scrape_configs:
  - job_name: pmfleet
    scrape_interval: 15s
    static_configs:
      - targets: ['pmfleet.internal:8775']
```

Exported low-cardinality Stream A series include `pmfleet_expected_hosts{bucket=...}`, `pmfleet_completeness_ratio`, `pmfleet_host_minute_yield_pct`, `pmfleet_cohort_good_minutes_pct`, `pmfleet_error_budget_burn_rate{window=...}`, `pmfleet_metric_quantile{metric,quantile}`, `pmfleet_exposure_hosts{lens,state}`, and self-monitoring watchdog metrics:
- `pmfleet_watchdog_poll_age_seconds` (gauge — alert if `> 10`)
- `pmfleet_watchdog_pmcd_failures_total` (counter)
- `pmfleet_watchdog_webhook_failures_total` (counter)

---

## 5. CLI Flags and Environment Variables Reference

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--host` / `--port` | — | `127.0.0.1` / `8775` | HTTP/HTTPS bind address and port |
| `--role` | — | `standalone` | Topology role (`standalone`, `relay`, `global`) |
| `--allow-host` | — | loopback + `--host` | Extra allowed HTTP `Host` headers (repeatable) |
| `--pmcd-targets` | `PMFLEET_PMCD_TARGETS` | `""` | CSV of `host[:port]` `pmcd` targets (auto-disables demo fleet) |
| `--pmcd-inventory` | `PMFLEET_PMCD_INVENTORY` | `""` | Path to `pmfleet.inventory.v1` JSON manifest |
| `--pmproxy-url` | `PMFLEET_PMPROXY` | `http://127.0.0.1:44322` | Default `pmproxy` PMAPI base URL |
| `--pmcd-interval` | — | `5.0` | Poll cadence in seconds for `pmcd`/aggregator targets |
| `--allow-archive-dir` | `PMFLEET_ARCHIVE_ROOT` | `None` | Mandatory root directory enabling `kind="pmcd_archive"` targets |
| `--no-seed` | `PMFLEET_NO_SEED` | `false` | Disable synthetic 48-host demo fleet explicitly |
| `--hmac-secret` / `--hmac-secret-file` | `PMFLEET_HMAC_SECRET` / `PMFLEET_HMAC_SECRET_FILE` | `None` | HMAC-SHA256 secret (or `<=0600` file) authenticating `POST /api/fleet/ingest` |
| `--rbac-token` / `--rbac-token-file` | `PMFLEET_RBAC_TOKEN` / `PMFLEET_RBAC_TOKEN_FILE` | `None` | Token (or `<=0600` file) required to unredact host-level KEV & control details |
| `--webhook-url` | `PMFLEET_WEBHOOK_URL` | `None` | Outbound HTTP/HTTPS webhook endpoint for transition alerts |
| `--webhook-secret` | `PMFLEET_WEBHOOK_SECRET` | `None` | HMAC-SHA256 secret signing outbound webhooks |
| `--webhook-cooldown` | `PMFLEET_WEBHOOK_COOLDOWN` | `300.0` | Per-alert-key deduplication cooldown in seconds |
| `--tls-cert` / `--tls-key` / `--tls-ca-cert` | `PMFLEET_TLS_*` | `None` | Server TLS 1.2+ / mTLS files (POSIX key `<= 0600`) |
| `--upstream-url` / `--upstream-ca-cert` / `-client-cert` / `-client-key` | `PMFLEET_UPSTREAM_*` | `None` | Relay-to-global upstream coordinator forwarding & mTLS |

---

## 6. Watchdog Health Checks and Troubleshooting

```powershell
curl.exe -s "http://127.0.0.1:8775/api/fleet/summary" | python -c "import sys,json; d=json.load(sys.stdin); print(json.dumps({'watchdog': d['watchdog'], 'accounting': d['accounting']}, indent=2))"
```

| Symptom | Check | Resolution |
| :--- | :--- | :--- |
| **Targets stuck in `DARK (SILENT)`** | `watchdog.pmcd_failures_total` increasing | Test `pmproxy` reachability (`curl http://<pmproxy>:44322/pmapi/context?hostspec=<target>`) and firewall port `44321` |
| **`pmcd_archive` inventory rejected at startup** | `ValueError: pmcd_archive targets require --allow-archive-dir` | Pass `--allow-archive-dir <canonical_dir>` and confirm all archive paths reside strictly inside it (no symlinks escaping root) |
| **Webhooks not arriving** | `watchdog.webhook_failures_total > 0` | Ensure target returns HTTP `200–299` directly (301/302 redirects are intentionally not followed) and does not resolve to link-local/metadata IPs |
| **`POST /api/fleet/ingest` returns `401` or `409`** | `401`: HMAC mismatch/skew `>300 s` or replay; `409`: `machine_id` spoofing conflict | Sync NTP clocks between edge `pmhost` and `pmfleet`; verify unique `machine_id` per logical `host_id` |
| **Drawer says `live_edge_reachable: false`** | Edge `pmhost` unreachable or running `--headless` | Expected in `--headless` mode (telemetry still flows via outbound push); otherwise check `pmhost` port `8765` |
| **KEV hosts stay `REDACTED` on `/posture`** | `token_rejected: true` or wallboard lock enabled | Confirm `--rbac-token` matches the value pasted into `#rbac-token-input` and click `Unlock KEV Details` |

---

## 7. Native Packaging and Service Installation

- **Windows / Linux / macOS daemon manifests (including hardened `launchd` with `PMFLEET_HMAC_SECRET` and TLS/mTLS):** See [`deploy/README.md`](../deploy/README.md).
- **Windows `.zip`/`.msi`, Linux `.deb`/`.rpm`, and macOS Homebrew (`Formula/pmfleet.rb`) / `.pkg` (`packaging/macos/build-pkg.sh`) builders:** See [`packaging/README.md`](../packaging/README.md).
