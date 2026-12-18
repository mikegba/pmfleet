# `pmfleet` — Tri-OS Fleet Good-Minute SLO & Blast-Radius Control Tower

`pmfleet` is the multi-host (`10` to `100,000+` hosts) companion to [`host_stats`](../host_stats), built on the exact same observability philosophy, Questions-First hierarchy, 10-Second Rule (`<10s` cognitive triage loop), Honest Measurement (`F1–F10` Anti-Deception Contracts), and zero-dependency Python implementation choices across **Windows NT**, **Linux**, and **macOS (`darwin`)**.

- **Design Brief & Product Requirements Document (PRD):** [`docs/PMFLEET_DESIGN_BRIEF_AND_PRD.md`](docs/PMFLEET_DESIGN_BRIEF_AND_PRD.md)

---

## Core Capabilities

1. **The Fleet 10-Second Rule (`<10s` Triage Loop):**
   - **Seconds `0–3` (Band 1 — Detection, Blast Radius & Dark-Host Integrity):** Displays the Two-Tier Good-Minute SLO (**Continuous Host-Minute Yield %** + **Binary Good Cohort-Minute Gate**), multi-window error-budget burn rate, and explicit 6-bucket **Dark-Host Accounting** (`N_expected = Fresh Healthy + Fresh Breaching + Stale (>30s) + Dark (Unexpected Silence) + Maintenance`).
   - **Seconds `3–7` (Bands 2–8 — Shape Classification, Common-Factor Attribution & Domain Localization):** Neutral Slate Cause Hypothesis Card (`Contract F9`), Single-Pass **Common-Factor Risk-Ratio & G-Test Slicer (`F-SLI-B4`)**, **Directional TCP VIP Correlator** (*Host vs. Rack vs. Remote VIP*), **Sibling Robust Z-Score Drift Detector**, and 4-tier `P50 / P95 / P99 / Max` percentile ribbons with locked y-axes and `▲ OVERFLOW` badges.
   - **Seconds `7–10` (Band 9 — Actionable Worst-Offenders Leaderboard & 1-Click `host_stats` Handoff):** Ranks offending hosts with their same-minute culprit process/socket (`F-SLI-B2`) and provides both an **inline 50% slide-over `host_stats` drawer (`Space` / `j` / `k`)** and a **1-click full-screen deep link (`Enter`)** to `http://127.0.0.1:8765/slo?host=<fqdn>&window=300&focus=<band>`.

2. **Two Companion 4K 16:9 Web UIs in One Process:**
   - **App 1 (`http://127.0.0.1:8775/`):** Glanceable 7-Module Fleet Pill Bar + 3-Across Widescreen Diagnostic Popover Flyouts + Fleet PCP `-T` Metric Inspector.
   - **App 2 (`http://127.0.0.1:8775/slo`):** 24-Column 4K 16:9 9-Band Questions-First Fleet SLO Cockpit with `<100ms` Roaring Bitmap cohort filtering.

3. **Tri-OS Edge Support (`Windows` + `Linux` + `macOS`) & Cardinality-Bounded Two-Plane Architecture:**
   - **Plane A (`<=32` series/host):** Continuous low-cardinality SLIs, `uint64` 64-minute bitmaps, and `t-digest` quantile sketches.
   - **Plane B (Conditional Top-K Culprits & On-Demand Edge Pull):** Emits Top-5 process/service and TCP 5-tuple culprits only on degraded minutes and supports SSRF-guarded live edge pulls (`/api/fleet/host/<id>/live`).
   - **Native macOS (`pmfleet/darwin_collector.py`):** Zero-dependency `ctypes` bindings for Mach `host_statistics64`, XNU VM Compressor, `kern.memorystatus_vm_pressure_level`, IOKit `IOBlockStorageDriver`, `libproc` `proc_pid_rusage`/`proc_pidfdinfo`, and APFS container deduplication.

4. **Product Backlog — Holistic "Now and Future Risk" Health (Six Lenses, `F-BL-POSTURE-1..5`):**
   - Extends live **Lens 1 (Resource Impact: "What hurts now")** with the five leading **Exposure & Posture Lenses ("What hurts next")** from *"Host and Platform Health: Impact, not utilisation"*: **Lens 2 Software Currency** (`Current · Lagging · End of life`), **Lens 3 Patch & Security Currency** (`Patched · Exposed · Critically exposed` — *"a patch counts only when it is running"*, CISA KEV, ASD Essential Eight), **Lens 4 Configuration Posture** (`Sound · Fragile · Hazardous`), **Lens 5 Security & Defensiveness** (`Hardened · Baseline · Weak`), and **Lens 6 Observability Posture** (`Diagnosable · Partial · Blind`), composed via the 5-tier **Holistic Verdict Ladder** (`Unknown → Unhealthy → At risk → Watch → Healthy`).

---

## Quick Start (Clean-Clone Build & Verification)

`pmfleet` requires only **Python 3.12+** (standard library only for runtime; `playwright` optional for headless browser E2E verification).

### 1. Launch the Dual-App `pmfleet` Server (`/` and `/slo`)
```powershell
cd c:\Users\adm1xrw\Projects\External\pmfleet
python -m pmfleet --port 8775
```

### 2. Generate & Lint the Grafana Dashboards-as-Code Suite
```powershell
python grafana/generate_fleet_dashboard.py
python grafana/fleet_slo_rules.py
```

### 3. Run the Unit Test & Playwright E2E Verification Suites
```powershell
python -m unittest discover -s tests -p "test_*.py" -v
python tests/validate_fleet_ui.py
```
