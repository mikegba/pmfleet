## README.md

No drift detected.

## grafana/README.md

No drift detected.

## pmfleet/README.md

No drift detected.

## docs/PMFLEET_DESIGN_BRIEF_AND_PRD.md

- **Section 4.3 (`DarwinHostTelemetryCollector.collect_sample` Live Kernel Read vs. Deterministic Harness):** `[pmfleet/darwin_collector.py:DarwinHostTelemetryCollector.__init__]` loads `/usr/lib/libSystem.B.dylib`, resolves `mach_host_self()`, and queries `getpagesize()` when `sys.platform == "darwin"`, but `[pmfleet/darwin_collector.py:DarwinHostTelemetryCollector.collect_sample]` currently populates a deterministic `VmStatistics64` sample struct before invoking `compute_darwin_usable_memory()` and `synthesize_darwin_psi()` rather than issuing live `host_statistics64` / `IOBlockStorageDriver` / `proc_pidfdinfo` syscalls per tick.
- **Section 5.3 (`FleetTelemetryCollector` Default `CulpritStore` Backing Mode):** `[pmfleet/culprit_store.py:CulpritStore.__init__]` implements full SQLite WAL persistence when `db_path` is supplied, but `[pmfleet/fleet_collector.py:FleetTelemetryCollector.__init__]` instantiates `self.culprit_store = CulpritStore()` with `db_path=None` (in-memory LRU ring buffer) unless a path is explicitly passed.
- **Section 7 (`F-BL-POSTURE-1..5` Six-Lens Exposure & Posture Collectors — Planned Backlog):** The 5-tier **Holistic Verdict Ladder** (`Unknown -> Maintenance -> Unhealthy -> At risk -> Watch -> Healthy`), confidence caps, and `lens1_impact..lens6_observability` fields are implemented in `[pmfleet/registry.py:HostInventoryRecord.holistic_verdict]`, while live OS collectors for Lenses 2–6 (`F-BL-POSTURE-1` Software Currency, `F-BL-POSTURE-2` Patch/CISA KEV/Pending-Reboot verifier, `F-BL-POSTURE-3` Configuration Posture auditor, `F-BL-POSTURE-4` Security & Defensiveness evaluator, `F-BL-POSTURE-5` Observability Posture self-audit) remain scheduled backlog items as specified in Section 7.
