# `pmfleet` — Tri-OS Fleet Good-Minute SLO & Blast-Radius Control Tower

## System Overview

`pmfleet` is the multi-host (`10` to `100,000+` hosts) companion to [`pmhost`](../pmhost), built on the same observability philosophy, Questions-First hierarchy, 10-Second Rule (`<10s` cognitive triage loop), Honest Measurement (`F1–F10` Anti-Deception Contracts), and zero-dependency Python implementation choices across **Windows NT**, **Linux**, and **macOS (`darwin`)**.

It operates a cardinality-bounded two-plane telemetry architecture: **Plane A** aggregates continuous low-cardinality SLIs, `uint64` 64-minute bitmaps (`[pmfleet/sketches.py:push_minute_bit]`), Roaring-style cohort bitsets (`[pmfleet/sketches.py:CohortBitmapIndex]`), and associative `t-digest` quantile sketches (`[pmfleet/sketches.py:TDigest]`), while **Plane B** (`[pmfleet/culprit_store.py:CulpritStore]`, `[pmfleet/edge_bridge.py:fetch_edge_pmhost_safe]`) captures top-K culprit processes/sockets on degraded minutes and proxies on-demand single-host diagnostics.

- **White Paper (Data-Driven Technical Rationale & Evidence):** [`docs/PMFLEET_WHITE_PAPER.md`](docs/PMFLEET_WHITE_PAPER.md)
- **User Guide (Platform/Support Engineers & Incident Responders):** [`docs/PMFLEET_USER_GUIDE.md`](docs/PMFLEET_USER_GUIDE.md)
- **Design Brief & Product Requirements Document (PRD):** [`docs/PMFLEET_DESIGN_BRIEF_AND_PRD.md`](docs/PMFLEET_DESIGN_BRIEF_AND_PRD.md)

---

## Subdirectories & System Boundaries

- [`./pmfleet/README.md`](./pmfleet/README.md) — Core Tri-OS fleet telemetry engine, streaming `TDigest` and `CohortBitmapIndex` sketches, expected-host `FleetRegistry` and Six-Lens holistic health evaluator, Plane B `CulpritStore`, centralized CISA KEV catalog sync (`[pmfleet/kev_catalog.py:sync_cisa_kev_catalog]`), single-pass G-test, directional TCP, and cross-layer ESXi/Kubernetes attribution engine, unified PCP `pmcd`/`pmproxy` fleet poller with macOS Darwin quirk mitigation and APFS container deduplication (`[pmfleet/pmcd_fleet_poller.py:PmcdFleetPoller]`, `[pmfleet/darwin_quirks.py:DarwinQuirkDetector]`, `[pmfleet/apfs_utils.py:deduplicate_apfs_mounts]`), SSRF/HMAC/replay-cache/TLS 1.2+/mTLS edge bridge (`[pmfleet/edge_bridge.py:build_server_ssl_context]`), OpenMetrics Stream A exporter, and three-route 4K HTTP/HTTPS server (`/`, `/slo`, and `/posture`).
- [`./grafana/README.md`](./grafana/README.md) — Dashboards-as-Code generator, static 24-column/F1–F10 CI linter, and VictoriaMetrics/Prometheus recording and multi-window alert rule generator for the 4K 16:9 Fleet Cockpit.
- [`./deploy/README.md`](./deploy/README.md) — OS service manifests for running `pmfleet` as a managed daemon on Windows (`deploy/windows/Register-PmfleetTask.ps1`), Linux (`deploy/linux/pmfleet.service`), and macOS (`deploy/macos/com.pmfleet.agent.plist`).
- [`./packaging/README.md`](./packaging/README.md) — Reproducible Windows portable/MSI (`Build-PortableBundle.ps1`, `pmfleet.wxs`), Linux `.deb`/`.rpm` (`build_deb.sh`, `pmfleet.spec`), and macOS Homebrew (`Formula/pmfleet.rb`) / `.pkg` (`packaging/macos/build-pkg.sh`) package builders for `v0.4.0`.

---

## Core Capabilities

1. **The Fleet 10-Second Rule (`<10s` Triage Loop):**
   - **Seconds `0–3` (Band 1 — Detection, Blast Radius & Dark-Host Integrity):** Displays the Two-Tier Good-Minute SLO (**Continuous Host-Minute Yield %** + **Binary Good Cohort-Minute Gate**), multi-window error-budget burn rate, and explicit 6-bucket **Dark-Host Accounting** (`N_expected = Fresh Healthy + Fresh Breaching + Stale (>30s) + Dark (Unexpected Silence) + Maintenance`).
   - **Seconds `3–7` (Bands 2–8 — Shape Classification, Common-Factor Attribution & Domain Localization):** Neutral Slate Cause Hypothesis Card (`Contract F9`), Single-Pass **Common-Factor Risk-Ratio & G-Test Slicer (`F-SLI-B4`)**, **Directional TCP VIP Correlator** (*Host vs. Rack vs. Remote VIP*), **Sibling Robust Z-Score Drift Detector**, **Cross-Layer VMware ESXi & Kubernetes Cgroup Correlator (`F-BL-POSTURE-4`)**, and 4-tier `P50 / P95 / P99 / Max` percentile ribbons with locked y-axes and `▲ OVERFLOW` badges.
   - **Seconds `7–10` (Band 9 — Actionable Worst-Offenders Leaderboard & 1-Click `pmhost` Handoff):** Ranks offending hosts with their same-minute culprit process/socket (`F-SLI-B2`) and provides both an **inline 50% slide-over `pmhost` drawer (`Space` / `j` / `k`)** and a **1-click full-screen deep link (`Enter`)** to `http://127.0.0.1:8765/slo?host=<fqdn>&window=300&focus=<band>`.

2. **Three Companion 4K 16:9 Web UIs in One Process (Unified Band 0 & Bidirectional URL State via `/static/shared_ux.js`):**
   - **Shared URL State & Deep-Link Handshake (`pmfleet/ui/shared_ux.js`):** All three web views bind `os`, `role`, `az`, `slo`, `posture`, `lens`, `search`, `window`, `refresh`, `scenario`, `host`, and `wallboard` bidirectionally to `window.location.search`, preserve active filters across the 3-way Band 0 header switcher (`#nav-pill`, `#nav-slo`, `#nav-posture`), buffer background poll DOM swaps via `15s`-timeout Freeze-on-Hover (`bindHoverFreeze`), and generate deterministic `pmhost` deep links (`buildPmhostDeepLink` mapping synthetic cohort scenarios/focus bands to `source=sim:*` with `?from_fleet=` return breadcrumbs).
   - **App 1 (`http://127.0.0.1:8775/`):** Glanceable 7-Module Fleet Pill Bar + Estate Exposure Strip + 3-Across Widescreen Diagnostic Popover Flyouts + Unified Band 0 Controls (`#filter-search`, `#select-refresh`, `#toggle-wallboard`, `#glossary-drawer`, `#poll-status-badge`) + Fleet PCP `-T` Metric Inspector.
   - **App 2 (`http://127.0.0.1:8775/slo`):** 24-Column 4K 16:9 9-Band Questions-First Fleet SLO Cockpit with `<100ms` Roaring Bitmap cohort & posture filtering, zero-clipping multi-line wrapping on Band 9 diagnostic cells (`.symptom-cell`, `.holistic-reason-cell`), and full-row `<tr data-host-id>` click/keyboard delegation to open the inline 50% `#host-drawer`.
   - **App 3 (`http://127.0.0.1:8775/posture`):** 4K 16:9 Interactive Weekly Posture Review & Six-Lens Exposure Cockpit with the Unified Band 0 cohort filter bar, clickable 6-Lens summary cards (`data-lens="1".."6"`), inline `sessionStorage` RBAC elevation bar (`#rbac-token-input` sending `X-PMFleet-RBAC-Token` without leaking credentials into URLs or DOM memory, plus 1-click `Wallboard Lock` redaction reset — `F-BL-POSTURE-5`), and clickable `[data-host-id]` rows in Panels `P2` & `P3` opening `#host-drawer` with `pmhost` deep links.

3. **Tri-OS Edge Support (`Windows` + `Linux` + `macOS`) & Cardinality-Bounded Three-Plane Architecture:**
   - **Plane A (`<=32` series/host):** Continuous low-cardinality SLIs, `uint64` 64-minute bitmaps, `t-digest` quantile sketches, and aggregate Six-Lens exposure gauges (`pmfleet_exposure_hosts`).
   - **Plane B (Conditional Top-K Culprits & On-Demand Edge Pull):** Emits Top-5 process/service and TCP 5-tuple culprits only on degraded minutes (persisted to SQLite WAL by default via `[pmfleet/culprit_store.py:default_culprit_db_path]`), folds live local `pmhost` (`:8765`) edge telemetry via `[pmfleet/fleet_collector.py:FleetTelemetryCollector.poll_local_pmhost_edge]`, and supports SSRF-guarded live edge pulls (`/api/fleet/host/<id>/live`).
   - **Plane C (Low-Frequency Posture & Currency Envelope, `<=2 KB/host`):** Ingests Six-Lens posture heartbeats (`software_currency`, `patch_currency`, `config_posture`, `security_posture`, `observability_posture`) validated against `[pmfleet/registry.py:VALID_LENS_STATES]` and indexed into multi-tag Roaring bitmaps (`[pmfleet/sketches.py:CohortBitmapIndex.set_dynamic_tags]`).
   - **macOS (`darwin`) PCP Parity (`pmfleet/pmcd_fleet_poller.py` + `pmfleet/apfs_utils.py` + `pmfleet/darwin_quirks.py`):** Polls macOS hosts via `pmcd`/`pmproxy` PMAPI (Bearer/mTLS, sleeping-laptop exponential backoff `10s -> 30s -> 120s`, `in_flight` dedup, bounded LRU `pmproxy_url` pool, global Tier 2 culprit budget `<=16`, APFS container deduplication, and automatic Q1–Q6 quirk mitigation on stock PCP 7.1.x) or ingests outbound HTTPS `pmhost --headless` edge heartbeats. *(The legacy `darwin_collector.py` stub was retired in `v0.4.0`; see [`docs/designs/macos-full-support.md`](docs/designs/macos-full-support.md).)*

4. **Holistic "Now and Future Risk" Health (Six Lenses, `F-BL-POSTURE-1..5`):**
   - Combines live **Lens 1 (Resource Impact: "What hurts now")** with the five leading **Exposure & Posture Lenses ("What hurts next")** from *"Host and Platform Health: Impact, not utilisation"*: **Lens 2 Software Currency** (`Current · Lagging · End of life`), **Lens 3 Patch & Security Currency** (`Patched · Exposed · Critically exposed` — *"a patch counts only when it is running"*, CISA KEV, ASD Essential Eight), **Lens 4 Configuration Posture** (`Sound · Fragile · Hazardous`), **Lens 5 Security & Defensiveness** (`Hardened · Baseline · Weak`), and **Lens 6 Observability Posture** (`Diagnosable · Partial · Blind`), composed via the 5-tier **Holistic Verdict Ladder** (`Unknown → Unhealthy → At risk → Watch → Healthy`).

---

## Global Invariants

- **Expected-Host Denominator & Dark-Host Integrity (Contracts F1, F2, F5):** All fleet health, yield, and quorum calculations (`[pmfleet/registry.py:FleetRegistry.evaluate_cohort_accounting]`, `[grafana/fleet_slo_rules.py:RULES_YAML]`) divide by active expected inventory `N_expected` (`MAINTENANCE` excluded) and never by `count(up == 1)` alone. Any cohort with `n_dark + n_stale > 0` cannot evaluate to `OK`, and `n_reporting_fresh / n_active_expected < 0.80` (`[pmfleet/registry.py:QUORUM_MIN_FRACTION]`) trips the telemetry quorum interlock (`UNKNOWN`).
- **Zero-Fill Prohibition (Contract F1):** Neither the Python telemetry engine nor the Grafana dashboard (`[grafana/generate_fleet_dashboard.py:lint_fleet_dashboard]`) permits `vector(0)` fallback expressions on stall, saturation, or error series.
- **Exact Small-Cohort Quantiles & Associative Sketch Merging (Contract F4):** `[pmfleet/sketches.py:TDigest]` preserves exact unmerged sample points when sample count $\le 256$ (`exact_threshold`) and all weights equal `1.0`, and merges associatively across cohorts without averaging percentiles.
- **Six-Lens Holistic Verdict Precedence, Rule 1 Duration Gate & Confidence Caps:** `[pmfleet/registry.py:HostInventoryRecord.holistic_verdict]` evaluates `Unknown` $\to$ `Maintenance` $\to$ `Unhealthy` $\to$ `At risk` $\to$ `Watch` $\to$ `Healthy` in strict top-to-bottom order, amplifying `Lens 1 = Degraded` + `Lens 4 = Hazardous` to `Impaired` (`Unhealthy`), downgrading single-tick transient `Degraded`/`Impaired` (`<2` consecutive bad minutes) to `Watch` when `require_duration=True`, and capping confidence at `Low` on `Lens 6 = Blind` or `Medium` on `Partial` / modelled PSI (`not psi_native`).
- **Transport RTT Exclusion from Host Health Failure (Contract F8):** Passive TCP `srtt_ms` is excluded from host transport SLI failure (`[pmfleet/fleet_collector.py:FleetTelemetryCollector._record_fleet_tick]`) and used strictly for directional topological attribution (`[pmfleet/attribution_engine.py:correlate_directional_tcp_topology]`).
- **End-to-End Boundary Security & Wallboard RBAC Redaction (`F-BL-POSTURE-5`):** `[pmfleet/web_server.py:FleetRequestHandler._host_allowed]` enforces a `Host`-header allowlist against DNS rebinding; `[pmfleet/edge_bridge.py:fetch_edge_pmhost_safe]` enforces pre-registered `http`/`https` host lookup and fixed `/api/stats?window=<int>` path against SSRF; `[pmfleet/edge_bridge.py:verify_fleet_signature]` enforces constant-time HMAC-SHA256 verification within a `300s` replay window; `[pmfleet/registry.py:FleetRegistry.ingest_edge_heartbeat]` rejects conflicting `machine_id` spoofing with `409 Conflict` and validates posture states against `[pmfleet/registry.py:VALID_LENS_STATES]`; `[pmfleet/web_server.py:verify_rbac_token]` and `[pmfleet/fleet_collector.py:FleetTelemetryCollector.build_posture_review_report]` redact host-level KEV CVEs, failed security controls, and vulnerable target `host_id`s on unauthenticated / `?wallboard=1` views; and `[pmfleet/web_server.py:sanitize_edge_string]` / `[pmfleet/ui/index.html:escapeHtml]` neutralize untrusted strings against XSS.

---

## Global Side Effects

- **In-Memory & Persistent SQLite WAL State:** Importing `[pmfleet/web_server.py:_COLLECTOR]` or instantiating `[pmfleet/fleet_collector.py:FleetTelemetryCollector.__init__]` (`state_file: Optional[Path] = None` by default) seeds 48 tri-OS inventory hosts in memory and opens a persistent SQLite WAL database at `[pmfleet/culprit_store.py:default_culprit_db_path]` (falling back to in-memory LRU on `OSError`/`sqlite3.Error`) to store bounded Plane B culprit envelopes.
- **Background Daemon Sampler, Local Edge Bridge & HTTP Listener:** Running `[pmfleet/web_server.py:main]` (`python -m pmfleet`) spawns the `pmfleet-sampler` daemon thread (`[pmfleet/fleet_collector.py:FleetTelemetryCollector.start_sampler]`), which polls any live local `pmhost` instance (`http://127.0.0.1:8765`) on each tick (guarded by `[pmfleet/edge_bridge.py:EdgeNodeCircuitBreaker]`) via `[pmfleet/fleet_collector.py:FleetTelemetryCollector.poll_local_pmhost_edge]` and binds `ResilientFleetHTTPServer` on `127.0.0.1:8775` (configurable via `--host` and `--port`).
- **Edge Network & PMAPI I/O:** Polls configured `pmcd`/`pmproxy` targets via `[pmfleet/pmcd_fleet_poller.py:PmcdFleetPoller]` (using Bearer token / TLS / mTLS when configured) and initiates outbound HTTP/HTTPS connections to registered `pmhost` edge endpoints on live single-host drawer inspection (`/api/fleet/host/<host_id>/live`) via `[pmfleet/edge_bridge.py:fetch_edge_pmhost_safe]`.
- **Artifact Generation:** Executing `[grafana/generate_fleet_dashboard.py:main]` and `[grafana/fleet_slo_rules.py:write_rules_yaml]` writes `grafana/pmfleet_tri_os_slo_and_blast_radius_dashboard.json` and `grafana/pmfleet_slo_recording_and_alert_rules.yml` to disk.

---

## Quick Start (`v0.4.0`, Zero Runtime Dependencies)

`pmfleet` requires only **Python 3.12+** (standard library only for runtime; `pytest` and `playwright` optional for dev/E2E verification).

### 1. Clean-Clone Installation & Native Packaging
```powershell
git clone https://github.com/mikegba/pmfleet.git
cd pmfleet
# Optional install providing the `pmfleet` console script:
python -m pip install --no-build-isolation --no-deps .
```

Native Windows portable/MSI, Linux `.deb`/`.rpm`, and macOS Homebrew (`Formula/pmfleet.rb`) / `.pkg` (`packaging/macos/build-pkg.sh`) package builders live in [`packaging/README.md`](packaging/README.md).

### 2. Launch the Three-Route `pmfleet` Server (`/`, `/slo`, and `/posture`)
```powershell
python -m pmfleet --port 8775
```

To poll a live set of host `pmcd` daemons, `pmlogger` archives (`kind: "pmcd_archive"`), and/or hierarchical aggregator nodes via `pmproxy` PMAPI (automatically disabling the synthetic 48-host demo fleet and surfacing unreachable targets honestly as `DARK`):

```powershell
# Direct list of pmcd hosts via local or gateway pmproxy:
python -m pmfleet --port 8775 --pmcd-targets 127.0.0.1:44321,linux-01.internal:44321 --pmproxy-url http://127.0.0.1:44322

# Hierarchical inventory manifest (pmcd_host, pmcd_archive, pmcd_aggregator, pmfleet_relay):
python -m pmfleet --port 8775 --pmcd-inventory fleet-inventory.json --allow-archive-dir /var/log/pcp/pmlogger
```

With **Stateless HMAC-SHA256 Outbound Webhooks** (`PMFLEET_WEBHOOK_URL`, `PMFLEET_WEBHOOK_SECRET`, `PMFLEET_WEBHOOK_COOLDOWN`) and **Self-Monitoring Watchdog** (`watchdog` in `/api/fleet/summary` and `pmfleet_watchdog_*` gauges/counters on `/metrics`):

```powershell
python -m pmfleet --port 8775 `
  --webhook-url https://hooks.internal/pmfleet `
  --webhook-secret "<webhook-secret>" `
  --webhook-cooldown 300
```

With **TLS 1.2+ / mTLS** and **HMAC-SHA256 edge authentication** (with 300s replay cache and 256 KiB pre-read payload limit):

```powershell
python -m pmfleet --host 127.0.0.1 --port 8775 \
  --hmac-secret "<shared-secret>" \
  --tls-cert server.crt --tls-key server.key --tls-ca-cert ca.crt
```

*(On POSIX hosts, private key permissions must be `<= 0600`.)*

### 3. Optional Centralized CISA KEV Catalog Sync
```powershell
python -c "from pmfleet.kev_catalog import sync_cisa_kev_catalog; print(sync_cisa_kev_catalog()['count'])"
```

### 4. Generate & Lint the Grafana Dashboards-as-Code Suite
```powershell
python grafana/generate_fleet_dashboard.py
python grafana/fleet_slo_rules.py
```

---

## System Verification

```bash
pytest -q
python tests/validate_fleet_ui.py
python grafana/generate_fleet_dashboard.py
```
