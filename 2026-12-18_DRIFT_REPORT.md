## README.md

No drift detected.

## grafana/README.md

No drift detected.

## pmfleet/README.md

No drift detected.

## docs/PMFLEET_DESIGN_BRIEF_AND_PRD.md

- **Section 4.3 (`DarwinHostTelemetryCollector.collect_sample` Live Kernel Read vs. Deterministic Harness):** `[pmfleet/darwin_collector.py:DarwinHostTelemetryCollector.__init__]` loads `/usr/lib/libSystem.B.dylib`, resolves `mach_host_self()`, and queries `getpagesize()` when `sys.platform == "darwin"`, while `[pmfleet/darwin_collector.py:DarwinHostTelemetryCollector.collect_sample]` uses a deterministic `VmStatistics64` sample struct on non-Darwin platforms (live `darwin` syscall path scheduled in Wave 3 `DRIFT-2`).
- **Section 7 (`F-BL-POSTURE-1..4` Remaining Six-Lens Exposure & Posture Collectors — Scheduled Waves 2–4):** Wave 1 (`P0`) completed `DRIFT-1` (default SQLite WAL in `CulpritStore` via `default_culprit_db_path()` and `poll_local_pmhost_edge`), `F-BL-POSTURE-5` (KEV/CVE RBAC & wallboard redaction guardrail in `web_server.py` and `fleet_collector.py`), and `BL-POSTURE-6` (Six-Lens Holistic Verdict Ladder and 3 Adjustment Rules in `pmhost/pcp_catalog.py` and `pmhost/ui/slo.html`). Remaining exposure collectors (`BL-POSTURE-1..5` and `F-BL-POSTURE-1..4`) are scheduled in Waves 2–4.
