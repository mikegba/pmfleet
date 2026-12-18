# `pmfleet` — Multi-Persona Design Brief & Product Requirements Document (PRD)

**Project Name:** `pmfleet`  
**Target Scale:** `10` to `100,000+` Hosts (Single-Rack to Global Multi-Region Fleets)  
**Target Platforms:** Windows (`pmda_windows` / `pmda_etw` / `windows_collector.py`), Linux (`pmdalinux` / `pmdasockets` / `linux_collector.py`), and macOS (`pmdadarwin` / `darwin_collector.py`)  
**Companion Single-Host Cockpit:** [`host_stats`](file:///c:/Users/adm1xrw/Projects/External/host_stats)  
**Contributing Personas:**
1. **Ideas Generation & Fleet SLI/SLO Architect** — *Two-Tier Good-Minute Math, Tri-OS Semantic Normalization, Common-Factor Cohort Attribution, & Directional TCP Topology*
2. **Human-Centered Design (HCD) & Cognitive Systems Engineer** — *`<10s` Cognitive Triage Loop, Questions-First Taxonomy, Dark-Host Accounting, & Fleet Anti-Deception Contracts (`F1–F10`)*
3. **Principal UI/UX & 4K Visualization Architect** — *Dual Companion Web UIs (`/` & `/slo`), 24-Column 4K 16:9 Widescreen Layout, 4-Tier Percentile Ribbons (`P50/P95/P99/Max`), Fixed Y-Axes with `▲ OVERFLOW` Badges, & Zero-Context-Loss `host_stats` Drill-Down*
4. **Principal Architecture & Scalability Expert** — *Two-Plane Cardinality-Bounded Telemetry, Streaming `t-digest` + Roaring Bitmap Rollup Engine, Zero-Dependency Python + `ctypes` Stack, & macOS (`darwin_collector.py` + `pmdadarwin`) Blueprint*

---

## 1. Executive Vision & Core Philosophy

`host_stats` proved that single-host observability across Windows and Linux can achieve sub-second diagnostic clarity without external runtime bloat by combining **Good-Minute SLI/SLO accounting**, a **Questions-First hierarchy**, **Honest Measurement (`R1–R10`)**, **4K 16:9 percentile time-series ergonomics**, and **same-minute process/socket culprit attribution**.

**`pmfleet`** extends the exact philosophy, visual grammar, and zero-dependency implementation choices of `host_stats` to a **potentially very large heterogeneous fleet (`10` to `100,000+` hosts) across Windows, Linux, and macOS (`darwin`)**.

> [!IMPORTANT]
> **The Four Non-Negotiable Laws of `pmfleet`:**
> 1. **The Fleet 10-Second Rule (`<10s` Triage Loop):** Within 10 seconds of opening `pmfleet` on a 4K 16:9 display—without scrolling or writing a query—an operator must deterministically answer:
>    - *(Seconds 0–3)* **Is the fleet hurting right now, and can I trust the telemetry?** (Fleet Verdict, Good-Minute Yield %, Error Budget Burn, and Dark/Stale Host Accounting).
>    - *(Seconds 3–7)* **Is this a systemic cohort outage or a few rogue outliers, and which resource domain is the bottleneck?** (Neutral Cause Hypothesis, Common-Factor Cohort Matrix, and `P50/P95/P99/Max` distribution ribbons).
>    - *(Seconds 7–10)* **Which specific hosts, processes, services, or TCP sockets are the worst offenders, and how do I inspect them?** (Worst-$K$ Leaderboard with 1-click synchronized handoff into that host's live `host_stats` UI).
> 2. **Questions-First Everywhere:** No band or panel is ever titled with a raw metric name or kernel noun. Every band and panel is titled with the **exact operational question** the human responder is trying to answer, explicitly contrasting **Systemic / Cohort Shifts** against **Localized Outlier Skew**.
> 3. **Honest Fleet Telemetry (`F1–F10` Anti-Deception Contracts):** Unmeasured, silent, or stale (`>30s`) hosts are rendered in neutral grey (`UNKNOWN: STALE` or `DARK HOST`), **never** dropped silently from denominators (preventing Survivorship Bias), **never** substituted with `vector(0)`, and **never** blending `MODELLED` OS pressure proxies into strict `MEASURED` SLI budgets without explicit badging.
> 4. **`host_stats` Architectural & Implementation Parity:** Zero third-party Python runtime dependencies (`Python 3.12+` standard library + `ctypes` + `sqlite3`), decoupled background rollup loops (`_record_fleet_tick`) vs. lock-free atomic reader snapshots (`view_fleet_snapshot`), contained `pmproxy`/VictoriaMetrics bridges, offline `tailwind-local.css` with strict CSP and `Host`-header guard, and Dashboards-as-Code Grafana generation with a static CI linter.

---

## 2. Human-Centered Design (HCD) & Cognitive Systems Engineering
*(Contributed by the Principal Human-Centered Design Persona)*

At 03:00 UTC during a Severity-1 incident, human working memory contracts to **3–4 chunks of information**. Traditional fleet dashboards fail because they either render an unreadable "wall of 10,000 tiny green/red boxes" or compute fleet averages (`avg(cpu) = 35%`) over surviving hosts—making a crashing fleet look greener as more nodes go dark.

### 2.1 Primary Operator Personas & Mental Models

| Persona | Primary Responsibility Under Fire | Core Mental Model | Primary Cognitive Failure Mode Prevented by `pmfleet` |
| :--- | :--- | :--- | :--- |
| **1. Fleet On-Call SRE** *(Primary Responder)* | Triage paging alerts within `<10s`; determine if the issue is systemic or isolated; drain, rollback, or failover; pivot to `host_stats` on suspect nodes. | *"Show me the shape of the pain across the fleet, tell me if any hosts died silently, and give me a 1-click jump to the broken cohort or rogue host."* | **Survivorship Bias & Metric Hunt:** Missing hosts dropping out of `avg()`/`quantile()` queries making a crashing fleet look "green", or opening 20 browser tabs of single-host dashboards at random. |
| **2. Platform / OS / Kernel Owner** *(Escalation Specialist)* | Diagnose kernel regressions, driver stalls, cgroup/Job Object misconfigurations, hypervisor steal, or storage/network fabric pathologies across Linux, Windows, and macOS. | *"Is this pressure signal native kernel PSI or a modelled proxy? Does the anomaly correlate with a kernel version, OS family, minifilter driver, or rollout wave?"* | **Apples-to-Oranges Aggregation:** Blending modelled Windows/macOS pressure indices with native Linux PSI counters, or mistaking unsupported OS metrics for healthy `0` values. |
| **3. Incident Commander (IC)** *(Coordination & Blast Radius)* | Assess customer-facing blast radius, coordinate mitigations across teams, and verify whether mitigations are working in real time. | *"How many hosts and which AZs/clusters are impacted right now, can I trust the telemetry, and is the fleet recovering after our mitigation?"* | **False Reassurance ("Greenwashing"):** Declaring an incident resolved because reporting hosts are green while 18% of the fleet is dark/stale behind a network partition. |
| **4. Capacity & Reliability Lead** *(Proactive SLO & Tail Sizing)* | Evaluate fleet-wide SLO burn rates, identify chronic tail-latency bottlenecks, spot straggler hardware before it pages, and right-size cohorts. | *"Where is our fleet running out of headroom at P95/P99, and how much of our SLO error budget is consumed by chronic tail outliers vs. fleet-wide load?"* | **Mean-Value Blindness:** Fleet averages hiding chronic P99 scheduling stalls, NVMe wear-out stragglers, or asymmetric AZ load imbalances. |

### 2.2 The `<10s` Three-Phase Cognitive Triage Loop

```mermaid
flowchart LR
    subgraph P1["Seconds 0–3: Detection & Integrity (Band 1)"]
        Q1["1. Is the fleet healthy, degraded, or flying blind?"]
        Q2["2. Are all expected inventory hosts reporting fresh (<=30s)?"]
        Q3["3. How fast is the Cohort/Fleet Good-Minute SLO burning?"]
        Q1 --> Q2 --> Q3
    end

    subgraph P2["Seconds 3–7: Shape & Domain Localization (Bands 2–3)"]
        Q4["4. Systemic Shift (P50+P99 rise together) vs. Outlier Skew (P99/Max only)?"]
        Q5["5. Which shared factor (OS, Role, AZ, Driver, VIP) explains the blast radius?"]
        Q6["6. Which resource domain (Mem, CPU, IRQ, Storage, Net) is stalling?"]
        Q4 --> Q5 --> Q6
    end

    subgraph P3["Seconds 7–10: Culprit Verification & Pivot (Bands 4–9)"]
        Q7["7. Which specific workloads, PIDs, devices, or sockets are responsible?"]
        Q8["8. 1-Click Inline Drawer or Full-Screen Jump to host_stats"]
        Q7 --> Q8
    end

    P1 ==> P2 ==> P3
```

### 2.3 Dark-Host Accounting & Expected Inventory Denominator

`pmfleet` **never** uses `count(up == 1)` as the sole denominator for fleet health. Every fleet view is anchored against an **Authoritative Expected Fleet Denominator (`N_expected`)** resolved from host registry/discovery plus a 24h dynamic watermark. At every evaluation tick, every host in `N_expected` is partitioned into **five mutually exclusive buckets**:

$$N_{\text{expected}} = N_{\text{healthy}} + N_{\text{degraded\_or\_critical}} + N_{\text{stale}} + N_{\text{dark\_unexpected}} + N_{\text{maintenance}}$$

| Accounting Bucket | Exact Condition | Visual Encoding & Colour Token | Impact on Fleet Verdict & SLI |
| :--- | :--- | :--- | :--- |
| **1. Reporting & Fresh (`MEASURED` / `MODELLED`)** | Sample age $\le 30\text{s}$ and host is not cordoned/in maintenance. | Standard severity tokens (`OK` `#22c55e`, `WARN` `#f59e0b`, `CRIT` `#ef4444`) + `[MODELLED]` badge if synthesized. | Evaluates normally against domain thresholds and Good-Host-Minute SLIs. |
| **2. Stale Telemetry (`UNKNOWN: STALE`)** | Host was reporting recently, but $30\text{s} < \text{sample\_age} \le \text{dark\_threshold}$ (default $5\text{m}$). | Neutral Slate Grey (`#6b7280`) with hatched border and **`UNKNOWN (STALE >30s)`** badge. | **Staleness Interlock:** Immediately evicted from `OK` counts and live percentile lines; counted in `Unmeasured / Stale Fleet-Minutes`. |
| **3. Unexpected Silence (`UNKNOWN: DARK HOST`)** | Host is in $N_{\text{expected}}$, **not** in maintenance, and silent for $> \text{dark\_threshold}$ (or `pmcd` unreachable). | Dark Slate with Amber/Red Warning Striping (`#475569` + `#f59e0b` border) and **`DARK HOST (UNEXPECTED SILENCE)`** badge + **Last-Gasp Snapshot**. | **Never counted as OK.** Prevents solid green cohort status; triggers quorum loss alert if dark/stale fraction $> 20\%$. |
| **4. Planned Maintenance (`MAINTENANCE / CORDONED`)** | Host has an active, non-expired maintenance/cordon token (`maintenance_until > now()`). | Muted Cool Slate (`#334155`) with **`MAINTENANCE (PLANNED)`** badge and expiry timer. | Excluded from active SLI error-budget burn and paging verdicts; automatically transitions to **`DARK HOST (MAINTENANCE OVERRUN)`** if still silent after expiry. |
| **5. Unsupported Signal (`UNSUPPORTED ON OS`)** | Host is fresh ($\le 30\text{s}$), but metric does not exist on its OS architecture. | Neutral Muted Grey (`#4b5563`) with **`N/A (OS UNSUPPORTED)`** tag. | Excluded from that panel's denominator without triggering false `UNKNOWN` or false `0`. |

### 2.4 Fleet Anti-Deception Contracts (`F1–F10`)

| Contract ID | Name | Strict Fleet Rule |
| :--- | :--- | :--- |
| **`F1`** | **Zero-Fill Prohibition** | Never use `or vector(0)` or `fill(0)` on fleet health, stall, error, or saturation queries. Missing data is `UNKNOWN`, never `0`. |
| **`F2`** | **Dark-Host Denominator Integrity** | All fleet percentages and health verdicts use $N_{\text{expected}} - N_{\text{maintenance}}$ as the active denominator, never just `count(reporting)`. |
| **`F3`** | **30-Second Staleness Interlock** | Any host whose latest telemetry sample is $>30\text{s}$ old immediately transitions to `UNKNOWN (STALE)` (`#6b7280`) and is evicted from `OK` counts and live percentiles. |
| **`F4`** | **No Solid Green on Partial Cohorts** | A cohort or fleet with $\ge 1$ unexpected Dark or Stale host can never display a solid `OK (GREEN)` verdict; completeness gaps are always visually exposed. |
| **`F5`** | **Quorum Loss Interlock** | If $>20\%$ of a cohort is Dark or Stale, cohort percentiles are marked `LOW CONFIDENCE (QUORUM LOST)` with dashed lines to prevent survivorship bias. |
| **`F6`** | **Provenance Transparency (`MEASURED` vs. `MODELLED`)** | Synthesized OS proxies (Windows/macOS pressure models) are always badged `[MODELLED]` and never silently merged into strict `[MEASURED]` native-PSI SLI error budgets. |
| **`F7`** | **Systemic vs. Outlier Disambiguation** | Every fleet distribution panel explicitly compares median (`P50`) against tail (`P99`/`Max`) and badges whether an anomaly is a `SYSTEMIC SHIFT` or `TAIL OUTLIER SKEW`. |
| **`F8`** | **Maintenance vs. Crash Separation** | Planned maintenance requires an active, non-expired cordon/maintenance token; all other non-reporting hosts default to `UNEXPECTED SILENCE (DARK)` with their **Last-Gasp Pre-Silence Snapshot** preserved. |
| **`F9`** | **Neutral Fleet Hypothesis Synthesis** | The Band 2 Cause Hypothesis card uses a neutral slate container (`#1e293b`), states confidence and scope (`Systemic` vs. `Outlier`), cites `[MEASURED]`/`[MODELLED]` provenance, and provides 1-click evidence jumps. |
| **`F10`** | **1-Click Contextual `host_stats` Handoff** | Every outlier host in `pmfleet` provides a 1-click deep link (or inline 50% drawer) into `host_stats` carrying `host`, `window`, `from`, `to`, `cursor`, and `focus`. |

---

## 3. Fleet-Scale Good-Minute SLI/SLO Architecture & Ideas Generation
*(Contributed by the Ideas Generation & Fleet SLO Architect Persona)*

### 3.1 Solving the "Large-Fleet Conjunction Fallacy"

In single-host `host_stats`, a minute $t$ is a **Good Host-Minute** ($G_{h,t} \in \{0, 1\}$) if and only if all 10 SLIs pass simultaneously:
$$G_{h,t} = \prod_{i \in \{A1..A7, B1..B3\}} \mathbb{I}\left(\text{SLI}_{h,t}^{(i)} = \text{GOOD}\right)$$

However, taking a naive logical `AND` across $N = 100,000$ hosts collapses mathematically (**the Conjunction Fallacy of Large Fleets**): even if every host achieves a $99.99\%$ Good-Minute rate ($p = 0.9999$), the probability that all $100,000$ hosts are simultaneously green in the same minute is:
$$P(\text{All } N \text{ hosts good at } t) = p^N = (0.9999)^{100,000} \approx 4.54 \times 10^{-5} \approx 0.0045\%$$
A naive "all hosts must be green" fleet SLI would report **$0\%$ Good Fleet-Minutes forever** due to normal background hardware churn—blinding operators to real correlated outages.

`pmfleet` solves this via a **Two-Tier Hierarchical Good-Minute Model**:

1. **Metric 1: Fleet & Cohort Host-Minute Yield ($Y_{\mathcal{C}, W}$) — *Continuous Exposure Metric***
   For any cohort $\mathcal{C} \subseteq \mathcal{H}$ over window $W$ ($60\text{m}$, $24\text{h}$, $28\text{d}$), **Host-Minute Yield** measures the exact fraction of expected active host-minutes that were completely healthy and diagnostic-ready:
   $$Y_{\mathcal{C}, W} = \frac{\sum_{t \in W} \sum_{h \in \mathcal{C}_t^{\text{active}}} G_{h,t}}{\sum_{t \in W} |\mathcal{C}_t^{\text{active}}|}$$
   Every bad or dark host-minute on every machine counts proportionally toward error-budget burn, whether caused by 1,000 hosts failing for 1 minute or 1 host failing for 1,000 minutes.

2. **Metric 2: Binary Good Cohort-Minute ($M_{\mathcal{C}, t} \in \{0, 1\}$) — *Blast-Radius & Outlier Gate***
   Minute $t$ is a **Good Cohort-Minute** ($M_{\mathcal{C}, t} = 1$) if and only if **all three conditions hold**:
   - **Telemetry Quorum (`F-SLI-A1`):** $\ge 99.5\%$ of expected active hosts in $\mathcal{C}$ reported a valid frame within $\le 30\text{s}$.
   - **Bounded Correlated Blast Radius:** The instantaneous bad-host fraction $B_{\mathcal{C}, t} = 1 - Y_{\mathcal{C}, t}$ stays below the cohort blast-radius threshold $\beta_{\mathcal{C}}$ (default $\beta_{\mathcal{C}} = 0.5\%$ for $|\mathcal{C}| \ge 200$, or $\le \max(1, \lceil 0.02 |\mathcal{C}| \rceil)$ for small cohorts), **AND** no single attribute slice within $\mathcal{C}$ experiences a statistically significant correlated spike.
   - **Zero Un-Triaged Chronic Outliers:** Any individual host $h \in \mathcal{C}$ that remains continuously `BAD` ($G_{h,\tau} = 0$) for $> 5$ consecutive minutes is automatically isolated into the **Chronic Outlier Quarantine Lane** with its same-minute culprit PID/socket attached (`F-SLI-B2`/`B4`).

### 3.2 Exact `pmfleet` SLI & SLO Specification (`F-SLI-A1..A7` & `F-SLI-B1..B4`)

#### Lens A: Fleet Availability, Pipeline Scale & Resilience (`F-SLI-A1` .. `F-SLI-A7`)

| SLI ID | Name | Good-Minute Mathematical Definition (Per Minute $t$, Per Cohort $\mathcal{C}$) | Target SLO (28-Day Window) |
| :--- | :--- | :--- | :--- |
| **`F-SLI-A1`** | **Fleet Telemetry Quorum & Heartbeat Completeness** | $\frac{\|\{h \in \mathcal{C}_t^{\text{active}} : \text{heartbeat\_ok}(h,t)\}\|}{\|\mathcal{C}_t^{\text{active}}\|} \ge 0.995$. Excludes hosts with active non-expired `MAINTENANCE` tokens. | **99.9%** of Cohort-Minutes |
| **`F-SLI-A2`** | **End-to-End Fleet Rollup Freshness** | $P_{99}\left(t_{\text{ingest\_queryable}} - t_{\text{edge\_sample}}\right) \le 30\text{s}$ and $P_{99.9} \le 45\text{s}$ across all reporting hosts in $\mathcal{C}_t$. | **99.5%** of Cohort-Minutes |
| **`F-SLI-A3`** | **Edge-to-Core Footprint & Ingest Bandwidth Envelope** | $\ge 99.9\%$ of hosts satisfy local `SLI-A3` ($\text{CPU}_{\text{agent}} < 2.0\%$, $\text{RSS}_{\text{agent}} < 256\text{ MB}$), **AND** mean steady-state central ingest payload $\le 2.0\text{ KB/s/host}$. | **99.9%** of Cohort-Minutes |
| **`F-SLI-A4`** | **Fleet Compute, Scheduler & IRQ/DPC Headroom** | Host-Minute Yield for `SLI-A4` $\ge 99.5\%$ across $\mathcal{C}_t$ (normalized CPU busy $< 95\%$, normalized run-queue saturation $< 2.0 \times \text{vCPU}$, IRQ/DPC/softirq $< 15\%$, CPU pressure stall $< 25\%$). | **99.5%** Host-Minute Yield; **99.5%** Cohort-Minutes ($\beta_{\mathcal{C}} \le 0.5\%$) |
| **`F-SLI-A5`** | **Fleet Memory, Commit, Compressor & Swap Headroom** | Host-Minute Yield for `SLI-A5` $\ge 99.5\%$ across $\mathcal{C}_t$ (available memory $\ge 5\%$, commit/swap usage $< 92\%$, zero OOM/Jetsam kills, macOS VM pressure level `NORMAL`, memory stall $< 25\%$). | **99.5%** Host-Minute Yield; **99.5%** Cohort-Minutes ($\beta_{\mathcal{C}} \le 0.5\%$) |
| **`F-SLI-A6`** | **Fleet Storage I/O Latency & Volume Headroom** | Host-Minute Yield for `SLI-A6` $\ge 99.5\%$ across $\mathcal{C}_t$ (sustained disk `await`/response $< 50\text{ms}$ at IOPS $> 10$, storage I/O pressure $< 25\%$, volume free space $\ge 5\%$ and free inodes $\ge 5\%$). | **99.5%** Host-Minute Yield; **99.5%** Cohort-Minutes ($\beta_{\mathcal{C}} \le 0.5\%$) |
| **`F-SLI-A7`** | **Fleet Network & Per-Socket TCP Transport Resilience** | Host-Minute Yield for `SLI-A7` $\ge 99.5\%$ across $\mathcal{C}_t$: NIC drop/error rate $< 0.1\%$, and active-socket TCP retransmissions $\le 50\text{ segs/s}$ sustained over $60\text{s}$ (or $< 2.0\%$ retransmit ratio). **RTT (`srtt_ms`) is recorded strictly for directional attribution (Host vs. Rack vs. Remote VIP) and never fails the host SLI.** | **99.5%** Host-Minute Yield; **99.5%** Cohort-Minutes ($\beta_{\mathcal{C}} \le 0.5\%$) |

#### Lens B: Fleet Functional Intent & Diagnostic Value (`F-SLI-B1` .. `F-SLI-B4`)

| SLI ID | Name | Good-Minute Mathematical Definition (Per Minute $t$) | Target SLO (28-Day Window) |
| :--- | :--- | :--- | :--- |
| **`F-SLI-B1`** | **Tri-OS 6-Domain Semantic Completeness** | $100\%$ of reporting hosts (`windows`, `linux`, `darwin`) emit non-null, schema-valid normalized telemetry across all 6 canonical domains (`cpu`, `memory`, `pressure`, `storage`, `network_tcp`, `attribution`). | **99.9%** of Reporting Host-Minutes |
| **`F-SLI-B2`** | **Same-Minute Edge Culprit Pinning & Preservation** | For every breaching host-minute ($G_{h,t} = 0$ on `A4..A7`), the edge collector captures and attaches the top-$K$ ($K=5$) culprit processes/services (PID, binary, `systemd` unit / Windows Service / `launchd` label, resource delta) and/or top-$K$ TCP sockets (5-tuple, PID, $\Delta\text{retrans}$, $\text{srtt\_ms}$) **at the exact breach minute** ($t_{\text{culprit}} = t_{\text{breach}}$). | **$\ge 99.0\%$** of Breaching Host-Minutes |
| **`F-SLI-B3`** | **Tri-OS Privilege & TCP Telemetry Contract Fidelity** | $100\%$ of host frames explicitly declare `privilege_tier` (`ELEVATED_FULL` vs. `UNPRIVILEGED_DEGRADED`), `platform.provenance` (`MEASURED` vs. `MODELLED`), and `tcp_telemetry_source` (`ESTATS`, `NETLINK_INET_DIAG`, `DARWIN_PROC_PIDFDINFO`, or `SNMP_GLOBAL_FALLBACK`), never silently reporting `0` socket errors when unprivileged. | **100.0%** Schema & Contract Fidelity |
| **`F-SLI-B4`** *(NEW)* | **Cross-Fleet Blast-Radius vs. Outlier Triage & Cohort Correlation** | Within $\le 60\text{s}$ of any minute $t$ where $\ge 1$ host breaches, `pmfleet` deterministically classifies the breach into either **(1) Isolated Host Outlier(s)** (with per-host culprit PID/socket attached) or **(2) Correlated Cohort Incident**, outputting the top common-factor dimension(s) $A^*$ where Relative Risk Ratio $RR(A^*) \ge 3.0$ and log-likelihood G-test $p < 10^{-3}$. | **$\ge 99.0\%$** of Breach Minutes Classified within $\le 60\text{s}$ |

### 3.3 High-Leverage Fleet Capabilities

1. **Automated Common-Factor Cohort Attribution Engine (`F-SLI-B4`):**
   - Every 60 seconds, `pmfleet` runs an in-memory Single-Pass Categorical Attribution scan across all host-minute breach vectors $\mathbf{B}_t$ against static and dynamic host tags (`os`, `os_build`, `kernel_version`, `region`, `az`, `rack_id`, `edr_vendor_version`, `fs_filter_drivers`, `service_role`, `deployment_wave`, `top_remote_vip`).
   - For every candidate attribute $a$ (and pairwise conjunction $a_1 \wedge a_2$, e.g., `os=windows` $\wedge$ `fltmgr=csagent.sys`), `pmfleet` calculates **Breach Coverage** $\text{Cov}(a)$, **Relative Risk Ratio** $RR(a) = \frac{P(\text{BAD}\mid a)}{P(\text{BAD}\mid \neg a)}$, and **Shannon Mutual Information Gain** $I(B; A)$, surfacing the exact shared factor in Band 2's Neutral Cause Hypothesis Card within the same minute.
2. **Cross-Fleet Directional TCP Topology Attribution (*"Is It the Host, the Switch, or the Remote VIP?"*):**
   - By joining breaching TCP 5-tuples `(src_host, src_rack, src_az, pid, dst_ip, dst_port, Δretrans, srtt_ms)` across the fleet, `pmfleet` disambiguates:
     - **Source-Localized Egress Fault:** Host $h_1$ has high retransmits to many distinct destinations while AZ peers talking to the same destinations have $0$ retransmits $\implies$ **Local Host $h_1$ NIC/Driver Fault**.
     - **Top-of-Rack / AZ Fabric Congestion:** Multiple hosts in `rack=R14` simultaneously show elevated `Δretrans` and `Δsrtt_ms` to external destinations $\implies$ **Network Fabric / ToR Switch `R14` Congestion**.
     - **Shared Downstream VIP Overload:** 80 hosts across 4 AZs breach TCP retransmissions or exhibit a $5\times$ `srtt_ms` jump exclusively on sockets to `dst_ip=10.42.88.19:443` while other sockets on those 80 hosts are healthy $\implies$ **Shared Downstream Dependency `10.42.88.19:443` Overload** (preventing 80 false-positive host hardware tickets).
3. **Sibling-Cohort Robust Z-Score (*Silent Fleet Drift & Hardware Straggler Detection*):**
   - Computes $Z_{\text{robust}}(h, m, t) = \frac{x_{h,m,t} - \text{Median}_{j \in \mathcal{C}}(x_{j,m,t})}{1.4826 \cdot \text{MAD}_{j \in \mathcal{C}}(x_{j,m,t})}$ within each `(service_role, os, hw_sku)` peer group to catch thermally throttled nodes, degraded NVMe drives, or canary memory leaks ($Z_{\text{robust}} > 4.5$ for $\ge 30\text{m}$) before hard thresholds trip.
4. **Automated "Freeze & Fetch" Edge Forensic Pull:**
   - When a Cohort Incident or Chronic Outlier triggers, `pmfleet` issues an authenticated **Forensic Pin RPC** to the top $M=5$ worst breaching hosts plus $M=2$ healthy control peers in the same rack/AZ, freezing their local 1-second ring buffer (`host_stats` ring / `pmlogger` archive) over $[t_{\text{breach}} - 120\text{s}, t_{\text{breach}} + 60\text{s}]$ without flooding the network from all 100,000 hosts.

---

## 4. UI/UX & 4K 16:9 Visualization Architecture
*(Contributed by the Principal UI/UX & Data Visualization Architect Persona)*

### 4.1 Two Companion UIs in One Repo + Dashboards-as-Code Grafana Suite

Mirroring `host_stats`, `pmfleet` serves two purpose-built web interfaces from the same hardened process alongside a programmatic Grafana generator (`grafana/generate_fleet_dashboard.py`) and CI linter (`grafana/validate_dashboards.py`):

1. **App 1 (`/`): Fleet Control Tower — Glanceable Pill Bar + 3-Across Widescreen Diagnostic Flyouts + Fleet PCP `-T` Inspector**
   - **Top Fleet Pill Bar (8 Subsystem Macro-Pills):** `Fleet Good-Minute SLO`, `Memory Pressure (PSI/Compressor/Swap)`, `CPU & RunQ Saturation`, `IRQ / SoftIRQ / DPC Storm`, `Storage I/O Latency`, `Network / TCP Retransmits`, `FD & Socket Exhaustion`, and `PCP Telemetry Quorum (pmcd/pmlogger freshness)`.
   - **Dual-Encoded Pill Anatomy:** Displays (a) the **P99 tail value** across the active cohort filter, (b) a miniature **60-sample P99 sparkline**, and (c) an **impact badge** (`11 crit / 42 warn / 2 dark`).
   - **3-Across Widescreen Diagnostic Popover Flyouts:** Clicking any pill expands a 3-column widescreen drawer (`repeat(3, minmax(0, 1fr))`):
     - *Column 1 (Temporal Distribution):* High-frame-rate time-series percentile ribbon (`P50 / P95 / P99 / Max`) with fixed y-axis and `▲ OVERFLOW` badge.
     - *Column 2 (Spatial Blast Radius):* Cohort breakdown heatmap (`OS × Role × AZ`) showing where tail skew is concentrated.
     - *Column 3 (Actionable Culprits):* Top-10 Worst Hosts & Culprit Instances (`process`, `systemd unit` / `Windows Service` / `launchd label`, `block device`, `NIC`, or `TCP 5-tuple`) with hover-to-pin trace overlay on Column 1 and 1-click launch into `host_stats`.
   - **Fleet PCP `-T` Metric Inspector Modal:** Search any PCP metric across the fleet to view its `pminfo -T` help text, cross-OS availability badge (`Linux`, `Windows`, `macOS`), live fleet percentile strip (`Min / P50 / P90 / P95 / P99 / Max`), and Top-20 extreme host-instance pairs.

2. **App 2 (`/slo`): 4K 16:9 Widescreen (`3840×2160` / `2880×1620`) Questions-First Fleet SLO & Blast-Radius Cockpit**
   - Built on a deterministic **24-column CSS Grid** matching Grafana's 24-column `gridPos` system 1:1.
   - **Sub-100ms Interactive Cohort Filtering:** Powered by in-memory Roaring Bitmaps per tag (`os`, `role`, `region`, `az`, `slo_state`) and pre-merged `t-digest` / histogram sketches, updating all bands in `<100ms` on click.

### 4.2 Visual Encoding Standard: 4-Tier Percentile Ribbons & Fixed Y-Axes

Every fleet time-series panel plots a standardized **4-tier percentile fan** with **locked physical/SLO y-axes**:

| Layer / Trace | Visual Encoding | Operational Meaning |
| :--- | :--- | :--- |
| **`Max` (`P100`)** | `1px dashed #FF4D4F` (Crimson) + **`▲ OVERFLOW: N hosts > Ceiling (Max: X on host)`** badge | Single worst host in the filtered cohort at timestamp $t$. |
| **`P99` Ribbon** | `1.5px solid #FA8C16` (Amber-Red), outer fill `rgba(250, 140, 22, 0.14)` | Top 1% tail boundary (e.g., 1,000th worst host in a 100k fleet). |
| **`P95` Ribbon** | `1.5px solid #FADB14` (Gold), inner fill `rgba(250, 219, 20, 0.22)` | Top 5% stressed cohort boundary. |
| **`P50` Baseline** | `2px solid #36CFC9` (Cyan/Teal) | Typical (median) host behavior across the cohort (`SYSTEMIC SHIFT` detector). |
| **`Pinned Host`** | `2.5px solid #FFFFFF` with high-contrast glow | Dynamically overlaid across all bands when the operator hovers or pins any host row in a Worst-$K$ table. |
| **`SLO Ceiling`** | `1px dotted #FF4D4F` horizontal threshold line | Fixed Good-Minute SLO threshold; y-axis `max` is locked so healthy vs. degraded states maintain constant pixel height. |

### 4.3 Harmonized Questions-First 24-Column Layout (`Band 0` + `Bands 1–9`)

| Band | Band Operational Question (Never a Raw Metric Name) | 24-Column Panel Breakdown (`sum(w) = 24`) | Fixed Y-Axis & Anti-Deception Invariants |
| :--- | :--- | :--- | :--- |
| **Band 0** *(Sticky Header, 56px)* | *Global Cohort Facet Bar, Time-Window Controller & Pinned Host Context* | `[w=4]` Brand & Expected Inventory Badge (`N_expected` / `N_fresh` / `N_bad` / `N_dark`) \| `[w=12]` Multi-Select Facet Pills (`OS`, `Role`, `Region/AZ`, `SLO State`, `Regex`) with live 🔴 bad counts \| `[w=4]` Window & Resolution (`1m@1s`, `5m@2s`, `15m@5s`, `1h@15s`, `6h@1m`, `24h@1m`) \| `[w=4]` Pinned Host Chip & View Switcher (`/` \| `/slo` \| `Grafana ↗`) | `<100ms` Roaring Bitmap filter intersection across all panels. |
| **Band 1** *(Executive Verdict & Dark-Host Accounting)* | ***"Is the fleet healthy, what is our blast radius, and how many expected hosts are dark or stale right now?"*** | **1.1 (`w=5`):** *What is the operational verdict and Good-Minute Yield %?*<br>**1.2 (`w=5`):** *Are all expected inventory hosts reporting fresh (`<=30s`), stale, dark, or in maintenance?*<br>**1.3 (`w=8`):** *Why are host-minutes failing (Stacked Subsystem Fault Attribution Timeline + Unmeasured Dark Minutes)?*<br>**1.4 (`w=6`):** *Which `Role × AZ × OS` cohort has the highest blast radius?* | Yield Y-axis: `[95%..100%]` with `▼ UNDERFLOW` badge. Partial cohorts with $\ge 1$ dark/stale host never render solid green (`F4`). |
| **Band 2** *(Neutral Cause Hypothesis & Common-Factor Attribution)* | ***"What is the most likely explanation for current fleet degradation, and is it tied to a shared boundary or rollout?"*** | **2.1 (`w=10`):** *What plain-English hypotheses best explain the observed fleet symptoms, and how confident is the evidence?* (Neutral `#1e293b` card with `[Confidence]`, `[Scope: Systemic | Outlier]`, `[MEASURED | MODELLED]`, and 1-Click Evidence Jump buttons)<br>**2.2 (`w=8`):** *Which shared attribute (`OS`, `Kernel`, `Driver`, `AZ`, `Rack`, `Remote VIP`) has the highest Relative Risk Ratio ($RR$)?*<br>**2.3 (`w=6`):** *Is the fleet distribution experiencing a `SYSTEMIC SHIFT` (`P50` rising) or `TAIL OUTLIER SKEW` (`P99/Max` only)?* | Neutral container never coloured like a status tile (`F9`). Ranks common factors via Risk Ratio & G-test (`F-SLI-B4`). |
| **Band 3** *(Memory, Compressor, Swap & OOM)* | ***"Are tasks stalling for memory or getting killed by OOM across the fleet, or is a memory leak isolated to specific nodes?"*** | **3.1 (`w=6`):** *How many hosts have tasks stalling on memory pressure (`P50/P95/P99/Max`)?*<br>**3.2 (`w=6`):** *How close are the tightest 5% of hosts (`P50/P05/P01/Min`) to exhausting usable memory?*<br>**3.3 (`w=6`):** *Which hosts are thrashing swap/compressor or triggering kernel OOM/Jetsam kills?*<br>**3.4 (`w=6`):** *Top-10 Memory-Pressured Hosts & Culprit Cgroups/Processes (`[↗ /slo?focus=memory]`)* | PSI Y-axis: `[0%..50%]` (`▲ OVERFLOW`). Headroom Y-axis: `[0%..100%]`. Explicit `[MODELLED]` badge on Windows/macOS pressure proxies (`F6`). |
| **Band 4** *(CPU, Scheduler RunQ & Steal)* | ***"Are workloads across the fleet waiting for CPU cores, or are specific hosts pinned by runaway threads or hypervisor steal?"*** | **4.1 (`w=6`):** *How close is the fleet to CPU utilization limits (`P50/P95/P99/Max`)?*<br>**4.2 (`w=6`):** *Are runnable threads queueing behind saturated cores (`RunQ / vCPU` ratio & CPU PSI)?*<br>**4.3 (`w=6`):** *Are cloud hypervisors stealing cycles (`steal %`) or container quotas (`nr_throttled`) capping workloads?*<br>**4.4 (`w=6`):** *Top-10 CPU/Scheduler-Starved Hosts & Runaway Processes (`[↗ /slo?focus=cpu]`)* | CPU Busy Y-axis: `[0%..100%]`. RunQ/Core Y-axis: `[0.0..4.0x]` (`▲ OVERFLOW`). Steal/Throttle Y-axis: `[0%..30%]`. |
| **Band 5** *(IRQ, SoftIRQ & Windows DPC/ISR Storms)* | ***"Are any hosts burning CPU in kernel interrupt, SoftIRQ, or Windows DPC/ISR routines instead of running user work?"*** | **5.1 (`w=8`):** *What is the IRQ/SoftIRQ/DPC share on the hottest single CPU core per host (`P50/P95/P99/Max` of `percpu.max`)?*<br>**5.2 (`w=8`):** *Which interrupt vector (`NET_RX`, `BLOCK`, `TIMER`, `RCU`, `DPC/ISR`) and context-switch rate is dominating?*<br>**5.3 (`w=8`):** *Top-10 IRQ/DPC-Imbalanced Hosts, Hottest Core # & Driver/Vector (`[↗ /slo?focus=irq]`)* | Hottest Core IRQ Y-axis: `[0%..100%]` (catches single-core RSS/DPC saturation on 64-core nodes). |
| **Band 6** *(Storage I/O Latency, Saturation & Volumes)* | ***"Is storage slowing down workloads across a shared backend, or do we have isolated dying drives and full filesystems?"*** | **6.1 (`w=6`):** *Are block device latencies (`max_dev(await_ms)`) elevated across a cohort or spiked on individual drives?*<br>**6.2 (`w=6`):** *Which hosts have block device queues pegged (`util_pct` & I/O PSI)?*<br>**6.3 (`w=6`):** *Are any filesystems or APFS/ZFS pools running out of space (`>=85%`) or inodes?*<br>**6.4 (`w=6`):** *Top-10 Storage-Saturated Hosts, Devices & Mounts (`[↗ /slo?focus=storage]`)* | Disk Await Y-axis: `[0ms..50ms]` with `▲ OVERFLOW` badge. Volume Fullness Y-axis: `[0%..100%]`. |
| **Band 7** *(Network Fabric, TCP Retransmits & Directional RTT)* | ***"Is the network fabric or a downstream VIP dropping packets across a zone, or is a single host saturating its NIC?"*** | **7.1 (`w=6`):** *Are active-socket TCP retransmissions (`segs/s` & `%`) spiking across a rack/AZ or isolated?*<br>**7.2 (`w=6`):** *Are packets dropping at the NIC ring buffer, driver, or softnet backlog (`drops/s`)?*<br>**7.3 (`w=6`):** *Directional TCP Topology Matrix (Source Host/Rack vs. Remote VIP `Δretrans` & unjudged `srtt_ms` attribution)*<br>**7.4 (`w=6`):** *Top-10 Network-Degraded Hosts, NICs & Remote VIPs (`[↗ /slo?focus=network]`)* | Retransmit Ratio Y-axis: `[0%..2.0%]` (`▲ OVERFLOW`). RTT (`srtt_ms`) is shown strictly for directional attribution and never fails `F-SLI-A7`. |
| **Band 8** *(Sockets, Ephemeral Ports, FDs & OS Platform Health)* | ***"Are any hosts exhausting sockets, ephemeral ports, file descriptors, or hitting OS/thermal/crash limits?"*** | **8.1 (`w=6`):** *Are hosts approaching ephemeral port, file descriptor, or `conntrack` limits (`% of max`)?*<br>**8.2 (`w=6`):** *Are processes leaking `CLOSE_WAIT` sockets, churning `TIME_WAIT`, or dropping `SYN` backlog?*<br>**8.3 (`w=6`):** *Have any hosts suffered unexpected reboots, thermal throttling, ECC errors, or Windows Nonpaged Pool exhaustion?*<br>**8.4 (`w=6`):** *Top-10 Socket/FD/Platform-Degraded Hosts & Leaking Processes (`[↗ /slo?focus=sockets]`)* | Port/FD Util Y-axis: `[0%..100%]`. Pathological Socket States Y-axis: `[0..5,000]` (`▲ OVERFLOW`). |
| **Band 9** *(Worst-Offenders Leaderboard, Fleet Workloads & Pipeline Health)* | ***"Which exact hosts or fleet-wide workloads require immediate intervention right now, and is the PCP telemetry pipeline healthy?"*** | **9.1 (`w=10`):** *Actionable Top-$N$ Worst-Offenders Leaderboard (Host, Cohort, Honest Verdict Badge, Primary Bottleneck, `[MEASURED|MODELLED]`, Culprit PID/Socket, `[📌 Pin]`, `[↗ Open in host_stats]`)*<br>**9.2 (`w=8`):** *Which top cgroups, services, or processes (`comm`) are consuming the most CPU/Mem/IO across the fleet?*<br>**9.3 (`w=6`):** *PCP Telemetry Pipeline Health (`pmcd`/`pmlogger`/`pmproxy` poll success %, latency ribbon, & Dark/Stale Quarantine List)* | Poll Success Y-axis: `[95%..100%]` (`▼ UNDERFLOW`). 1-click inline drawer (`Space`) or full-screen `host_stats` (`Enter`). |

### 4.4 Deterministic Deep-Link & Dual-Mode Handoff to `host_stats`

Operators pivot from `pmfleet` to single-host `host_stats` with zero context loss via two modes:
1. **In-Page 50% Slide-Over Split Drawer (`Click Row` or `Spacebar`):** Opens a `1920px`-wide (on 4K) right-hand drawer embedding the target host's live `host_stats` view while keeping the left 50% locked on the fleet percentile ribbons and Worst-$K$ table. Pressing `j` / `k` steps through each offending host in `<150ms`.
2. **Full-Screen 4K Dedicated Tab (`Ctrl/Cmd + Click` or `Enter`):** Opens `host_stats` with a deterministic bidirectional URL contract:
   ```text
   https://<pmfleet_or_host_stats>/host/<fqdn>/slo?window=300&from=1765759200000&to=1765759500000&cursor=1765759330000&focus=storage&highlight_metric=disk.dev.await&highlight_instance=nvme1n1&cohort_return_url=...
   ```
   Includes a persistent top-left breadcrumb inside `host_stats`: `[← Back to pmfleet: windows / sql-prod / use1-az2 (14/120 Bad Hosts) | Prev Host (k) | Next Worst Host (j)]`.

---

## 5. Multi-Tier Architecture & Scalability (`10` to `100,000+` Hosts)
*(Contributed by the Principal Architecture & Scalability Expert Persona)*

### 5.1 Eliminating the $O(\text{Hosts} \times \text{Processes} \times \text{Sockets})$ Cardinality Explosion

Scraping raw per-process and per-socket metrics from $100,000$ hosts every second would create $\sim 9 \times 10^8$ active time series ($\sim 1.4\text{ GB/s}$ compressed ingest), overwhelming TSDB index memory while 99% of the fleet is healthy. `pmfleet` solves this via **Edge-First 1.0s Evaluation** and a **Two-Plane Telemetry Architecture**:

```mermaid
flowchart TB
    subgraph Tier1["Tier 1: Edge Host Node (Windows, Linux, macOS) — 1.0s High-Res Loop (<0.5% CPU, <35 MB RSS)"]
        OS["OS Kernel APIs (ctypes: Win32/PDH, Linux /proc & PSI, macOS Mach/sysctl/libproc/IOKit)"]
        PCP["PCP Daemon Tier (pmcd + pmda_windows/etw | pmdalinux/sockets | pmdadarwin + pmlogger + pmie + pmproxy)"]
        HS["host_stats Edge Engine (collector.py: 1.0s _record_tick, 60m/24h SLI Bitmap, Local Ring & --state-file)"]
        OS --> HS
        PCP -->|"pcp_bridge.py (machineid verified)"| HS
    end

    subgraph Tier2["Tier 2: pmfleet Aggregation, Rollup & Storage Tier"]
        direction TB
        StreamA["(A) Continuous Low-Cardinality Control Plane (10s–60s)\n<=32 series/host: Host SLIs, uint64 Good-Minute Bitmaps,\n6-Domain Saturation, t-digest / vmrange Sketches"]
        StreamB["(B) Conditional Top-K Culprit Stream & On-Demand Forensic Pull\nTop-5 Process/Socket/ETW Culprits ONLY on WATCH/WARN/CRIT\n+ Live Operator Drill-Down via /api/stats, pmproxy & pmlogger"]
        VM["VictoriaMetrics TSDB\n(MetricsQL, vmrange Histograms, Recording Rules)"]
        PMEngine["pmfleet Engine (fleet_collector.py)\nRoaring Bitmap Cohort Index, t-digest Quantile Rings,\nCommon-Factor Risk-Ratio Slicer, Culprit SQLite WAL Store"]
    end

    HS ===>|"Always-On (~1.5–3 KB/host/min)"| StreamA
    HS -.->|"State-Triggered (<2% of fleet) or Operator Drill-Down"| StreamB
    StreamA --> VM
    StreamA --> PMEngine
    StreamB --> PMEngine
    VM <--> PMEngine
```

#### Plane A: Continuous Low-Cardinality Control Plane (Every `10s–60s`)
- Strictly capped at **$\le 32$ scalar/sketch series per host** with only low-cardinality cohort labels (`{host, os, cohort, site}`).
- Carries:
  1. **Host SLI State & `uint64` Bitmap (`slo_bitmap_64m`):** Bitwise mask of the last 64 minutes (`0=GOOD, 1=BAD`) plus a separate `unknown_bitmap_64m`, enabling `pmfleet` to detect correlated multi-host outage minutes across 100,000 hosts in microseconds using Python 3.12 `int.bit_count()` (`POPCNT`).
  2. **6-Domain Normalized Health & Saturation Scores (`[0.0–100.0]%`):** `cpu`, `memory`, `pressure`, `storage`, `network_tcp`, `platform`.
  3. **Mergeable Quantile Sketches:** Compact 20–32 centroid `t-digest` sketches (and VictoriaMetrics `vmrange` histogram buckets) for accurate $O(K \log K)$ `P50 / P95 / P99 / Max` rollups across arbitrary cohort slices.
- **Scale Math at 100,000 Hosts:** $3.2 \times 10^6$ active series, $\sim 106\text{k samples/sec}$ at 30s cadence ($\sim 160\text{ KB/s}$ compressed wire traffic).

#### Plane B: Conditional Top-$K$ Culprit Stream & On-Demand Edge Forensic Pull
- Process names (`pid`, `comm`), services, and TCP 5-tuples are **never** emitted as continuous TSDB labels across healthy hosts.
- **Event-Driven Culprit Envelope:** Whenever an edge host enters `WATCH`, `WARNING`, or `CRITICAL` (or fails any `SLI-A4..A7` minute), its heartbeat automatically attaches the **Top-5 Culprit Processes/Services** and **Top-5 Breaching TCP Sockets** for that exact minute (`F-SLI-B2`), stored in `pmfleet`'s bounded **Culprit Incident Ring (`culprit_store.py`, SQLite WAL + in-memory LRU)**.
- **Live Edge Proxy & "Freeze & Fetch":** Clicking a host in `pmfleet` proxies an authenticated, SSRF-guarded request directly to the edge node's `host_stats` (`/api/stats`) or `pmproxy` (`/pmapi/fetch`) endpoint for live 1.0s streaming.

### 5.2 Scaling Topologies (`--role={standalone,relay,global}`)

| Fleet Scale | Deployment Topology | Poll / Push Cadence | Active TSDB Series | `pmfleet` Resource Footprint |
| :--- | :--- | :--- | :--- | :--- |
| **Small (`10 – 250` Hosts)** | **Standalone Direct Mode (`--role=standalone`):** Single `pmfleet` process polls edge `/api/stats?mode=fleet_summary`; optional VictoriaMetrics single-node. | `10s` | $320 – 8,000$ | `1 vCPU`, `150 MB RAM`, zero external infra required |
| **Medium (`250 – 5,000` Hosts)** | **Sharded Worker Pool + VictoriaMetrics:** Single `pmfleet` instance with non-blocking `selectors` / worker pool + single-node VictoriaMetrics. | `15s – 30s` | $8,000 – 160,000$ | `4 vCPU`, `2 GB RAM` (`pmfleet`) + `4 vCPU`, `8 GB RAM` (`VictoriaMetrics`) |
| **Large (`5,000 – 100,000+` Hosts)** | **Hierarchical Relay Tier (`--role=relay` $\to$ `--role=global`):** Regional/AZ `pmfleet` relays (2,500–5,000 hosts each) merge `t-digest` sketches, Roaring Bitmaps, and top regional culprits every `15s` and push merged regional envelopes to the global `pmfleet` coordinator + VictoriaMetrics cluster. | `30s` edge $\to$ relay; `15s` relay $\to$ global | $160,000 – 3.2\text{M}$ | Regional Relay: `2 vCPU`, `1 GB RAM` per 5k hosts; Global Coordinator: `8 vCPU`, `8 GB RAM` |

### 5.3 `pmfleet` Repository Structure & Security Boundaries

```text
pmfleet/
├── pmfleet.py                      # CLI entry point (--role={standalone,relay,global}, --state-file, --registry, --port)
├── fleet_collector.py              # OS-independent fleet aggregation engine (_record_fleet_tick / view_fleet_snapshot)
├── attribution_engine.py           # Single-pass Common-Factor Risk-Ratio / G-test slicer & Directional TCP VIP correlator
├── edge_bridge.py                  # Contained non-blocking edge poller & push receiver (machineid/hostname/boot_id verified)
├── vm_bridge.py                    # Contained VictoriaMetrics remote-write & MetricsQL query bridge
├── sketches.py                     # Zero-dependency streaming t-digest, exact quantiles, Roaring Bitmaps & uint64 SLI bitmasks
├── registry.py                     # Expected inventory (N_expected), maintenance token tracker, cohort tagger & circuit breakers
├── culprit_store.py                # Bounded SQLite WAL + in-memory LRU ring for conditional Top-K process/socket envelopes
├── web_server.py                   # Hardened ThreadingHTTPServer (Host guard, CSP, mTLS/HMAC auth, SSRF proxy guard, html.escape)
├── collectors/                     # Deployable zero-dependency edge collectors (shared contract with host_stats)
│   ├── collector.py                # Edge 1.0s engine + /api/stats?mode=fleet_summary & culprit envelope emitter
│   ├── windows_collector.py        # Win32 / IP Helper ESTATS / PDH ctypes backend
│   ├── linux_collector.py          # Linux /proc, /sys, PSI, Netlink INET_DIAG backend
│   ├── darwin_collector.py         # NEW: macOS Mach / sysctl / libproc / IOKit ctypes backend
│   └── pcp_bridge.py               # Local pmproxy enrichment (pmda_windows, pmda_etw, pmdalinux, pmdadarwin, pmdasockets)
├── static/
│   ├── index.html                  # App 1 (/) Pill Bar + 3-Across Flyouts & App 2 (/slo) 4K 16:9 9-Band Cockpit
│   ├── tailwind-local.css          # Offline pre-compiled Tailwind CSS bundle (zero CDN dependencies)
│   └── app.js                      # High-frame-rate uPlot/Canvas percentile ribbons, Roaring facet bar & host_stats drawer
├── grafana/
│   ├── generate_fleet_dashboard.py # Dashboards-as-Code generator for 4K 16:9 Fleet SLO & Cohort Dashboards
│   ├── fleet_slo_rules.py          # MetricsQL recording & alerting rules for F-SLI-A1..A7 and F-SLI-B1..B4
│   ├── windows_fleet_rules.py      # Fleet-level Windows/ETW aggregation rules (DPC/ISR storms, pool exhaustion)
│   ├── linux_fleet_rules.py        # Fleet-level Linux PSI, OOM-kill, & TCP retransmit rules
│   ├── darwin_fleet_rules.py       # Fleet-level macOS VM compressor, memorystatus pressure, & IOKit await rules
│   └── validate_dashboards.py      # Static CI linter (24-col grid, fixed y-axes, F1-F10 anti-deception, dataLinks)
└── tests/
    ├── test_sketches_and_bitmaps.py
    ├── test_fleet_slo_and_attribution.py
    ├── test_darwin_collector.py
    ├── test_security_boundaries.py
    └── playwright/
        └── test_fleet_ui.spec.js   # Headless Playwright gate across 10, 1k, and 100k synthetic host fixtures
```

**Hardened Security Invariants (`web_server.py` & `edge_bridge.py`):**
- **DNS Rebinding Guard:** Strict `Host`-header allowlist validation (`403 Forbidden` on mismatch).
- **Offline Assets & Strict CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`.
- **Host Identity Pinning (`machine_id` + `hostname` + `os_kind` + `boot_id`):** Prevents DHCP IP reassignment from corrupting another host's SLO ledger (`IDENTITY_MISMATCH` quarantine).
- **mTLS & HMAC Bearer Auth:** Standard-library `ssl.SSLContext` (`CERT_REQUIRED`) and/or `hmac` SHA-256 signed envelopes between edge nodes, relays, and global coordinators.
- **SSRF-Safe Edge Drill-Down Proxy:** `/api/fleet/host/<id>/live` resolves `<id>` strictly against `registry.py` and connects only to pre-registered IP/ports and fixed API paths.
- **Stored-XSS Prevention:** All edge-originating strings (`comm`, `cmdline`, hostname, socket endpoints) are truncated ($\le 128$ chars) and escaped via `html.escape(..., quote=True)` and `textContent` DOM APIs.

---

## 6. Tri-OS Semantic Normalization & macOS (`darwin_collector.py` + `pmdadarwin`) Blueprint
*(Contributed by the Architecture & Scalability and Ideas Generation Personas)*

To support **Windows, Linux, and macOS** (Apple Silicon `arm64` and Intel `x86_64`) with **zero third-party Python packages** (`ctypes` only, zero subprocess forks on the 1.0s hot path), `darwin_collector.py` binds directly to `/usr/lib/libSystem.B.dylib`, `/System/Library/Frameworks/IOKit.framework/IOKit`, and `/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation`.

### 6.1 macOS Native `ctypes` Implementation Blueprint (`darwin_collector.py`)

| Subsystem | macOS Native API (`ctypes`) | Key Structs / Counters Extracted | Normalization to `host_stats` / `pmfleet` Contract |
| :--- | :--- | :--- | :--- |
| **1. CPU & Per-Core Load** | `host_statistics(HOST_PORT, HOST_CPU_LOAD_INFO, ...)` & `host_processor_info(HOST_PORT, PROCESSOR_CPU_LOAD_INFO, ...)` (with `vm_deallocate` cleanup) + `sysctlbyname("vm.loadavg")` | `cpu_ticks[CPU_STATE_{USER,SYSTEM,IDLE,NICE}]` per logical core (`16KB` page-aligned on `arm64`); `ldavg[0..2] / fscale` normalized by `hw.logicalcpu`. | Computes `cpu.busy_pct`, per-core imbalance (`percpu.max`), and normalized queue ratio $Q = \text{loadavg}_{1\text{m}} / \text{logical\_cpus}$. |
| **2. Memory, XNU VM Compressor & Swap** | `host_statistics64(HOST_PORT, HOST_VM_INFO64, ...)` + `sysctlbyname("vm.swapusage")` + `sysctlbyname("kern.memorystatus_vm_pressure_level")` | `free_count`, `active_count`, `inactive_count`, `wire_count`, `compressor_page_count`, `speculative_count`, `purgeable_count`, `compressions`, `decompressions`, `swapins`, `swapouts`; pressure level `1` (`NORMAL`), `2` (`WARN`), `4` (`CRITICAL`). | $\text{MemAvailable} = (\text{free} + \text{inactive} + \text{purgeable} + \text{speculative}) \times \text{PAGE\_SIZE}$. Tracks XNU VM Compressor occupancy & decompression storms alongside SSD swap. |
| **3. Resource Pressure (`MODELLED` PSI Proxy)** | `sysctlbyname("kern.memorystatus_vm_pressure_level")` + `vm_stat` `swapins`/`pageins` delta + IOKit read/write wait time | Synthesizes `[0, 100]%` 60s stall equivalents for CPU, Memory, and I/O with explicit `platform.provenance = "MODELLED"` and `psi_native = False`. | Badges macOS pressure panels as `[MODELLED]` (`Contract F6`) while mapping `WARN (2) -> 50%` and `CRITICAL (4) -> 90%`. |
| **4. Block Storage I/O & APFS Containers** | **IOKit** `IOServiceGetMatchingServices(kIOMasterPortDefault, IOServiceMatching(b"IOBlockStorageDriver"))` $\to$ `IORegistryEntryCreateCFProperties` (`"Statistics"` dict) + `statfs64()` | `"Bytes (Read/Write)"`, `"Operations (Read/Write)"`, `"Total Time (Read/Write)"` (ns). Deduplicates shared APFS container volumes (`/` and `/System/Volumes/Data`). | 1.0s delta of $\Delta\text{Total Time (ns)} / \Delta\text{Operations}$ yields exact read/write `await_ms` and device utilization without spawning `iostat`. |
| **5. Network Interfaces & Per-Socket TCP** | `sysctl([CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0])` (`if_msghdr2.if_data64`) + `sysctlbyname("net.inet.tcp.stats")` + `libproc` `proc_pidinfo(pid, PROC_PIDLISTFDS)` $\to$ `proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO)` | Interface `ifi_ibytes`, `ifi_obytes`, `ifi_ierrors`, `ifi_iqdrops`; per-socket `tcp_sockinfo` (`tcpi_txretransmitbytes`, `tcpi_txretransmitpackets`, `tcpi_srtt`, 5-tuple, owning PID). | Enforces identical `F-SLI-A7` transport rule: TCP retransmits $>50\text{ segs/s}$ over 60s is judged; `tcpi_srtt` is recorded strictly for directional attribution. |
| **6. Process, Disk I/O & `launchd` Culprit Attribution** | `libproc` `proc_listpids(PROC_ALL_PIDS)` + `proc_pid_rusage(pid, RUSAGE_INFO_V4, &ri)` + `proc_pidinfo(pid, PROC_PIDTBSDINFO)` | Single-syscall per-PID `ri_user_time`, `ri_system_time`, `ri_phys_footprint` (Apple authoritative memory footprint), `ri_diskio_bytesread`, `ri_diskio_byteswritten`, `pbi_comm`, mapped to `launchd` label. | Emits normalized `CulpritRecord` (`{pid, comm, launchd_label, cpu_pct, phys_footprint, disk_io_bps, top_tcp_5tuple}`) on any breaching minute (`F-SLI-B2`). |
| **7. PCP Enrichment (`pmdadarwin`)** | `pcp_bridge.py` $\to$ local `pmproxy` (`127.0.0.1:44322`) | Verifies `pcp.machineid` (`IOPlatformUUID`) & `pmcd.hostname`; merges `pmdadarwin` + `pmdasockets` + `pmlogger` archive metadata. | Zero-blocking (`<=250ms` timeout) enrichment identical to Windows and Linux. |

---

## 7. Product Backlog: Holistic "Now and Future Risk" Health (Lenses 2–6 Exposure & Posture Assessment)

* **Reference:** Mike Gigante, *"Host and Platform Health: Impact, not utilisation — Part 1: A multi-lens assessment · Part 2: Dashboard design and layout"* (`Host_and_Platform_Health.pptx`, Nov 2026).

```text
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
| [1. RESOURCE IMPACT]  (Hurts Now — Teal)   |  | [2. SOFTWARE CURRENCY]  (Hurts Next)       |  | [3. PATCH & SECURITY CURRENCY] (Hurts Next)|
| Are workloads losing time, throughput      |  | Is every layer on a line its maintainer    |  | Are known fixes installed, and actually    |
| or correctness?                            |  | still fixes?                               |  | running?                                   |
|                                            |  |                                            |  |                                            |
| Unimpaired · Degraded · Impaired · Failing |  | Current · Lagging · End of life            |  | Patched · Exposed · Critically exposed     |
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
| [4. CONFIGURATION POSTURE]  (Hurts Next)   |  | [5. SECURITY & DEFENSIVENESS] (Hurts Next) |  | [6. OBSERVABILITY POSTURE]  (Hurts Next)   |
| Will configuration make the next fault     |  | Hard to compromise? Does it contain        |  | Would we detect, attribute and explain     |
| worse?                                     |  | damage?                                    |  | an impact?                                 |
|                                            |  |                                            |  |                                            |
| Sound · Fragile · Hazardous                |  | Hardened · Baseline · Weak                 |  | Diagnosable · Partial · Blind              |
+--------------------------------------------+  +--------------------------------------------+  +--------------------------------------------+
```

Both `host_stats` (single-host) and `pmfleet` (10 to 100,000+ hosts) separate **what hurts workloads right now** (**Lens 1: Resource Impact**) from **what hurts next** (**Lenses 2–6: Exposure & Posture**). A single blended "health score" is forbidden because it hides whether a host or cohort is actively burning customer SLOs today (`Unhealthy`) or is currently unimpaired but fragile, unpatched, out-of-support, or blind (`At risk`).

### 7.1 The Six-Lens Holistic Health Architecture Across `host_stats` and `pmfleet`

| Lens | Core Operational Question | Named Ladder (Best $\to$ Middle $\to$ Worst) | Edge Evaluation (`host_stats`) | Fleet Aggregation & Estate View (`pmfleet`) |
| :--- | :--- | :--- | :--- | :--- |
| **1. Resource Impact** *(Hurts Now — Live)* | *"Are workloads losing time, throughput or correctness?"* | `Unimpaired` · `Degraded` · `Impaired` · `Failing` | `1.0s` live sampling; `60s` Good-Minute evaluation (`SLI-A4..A7`). | Real-time (`10s–60s`) `F-SLI-A4..A7` Host-Minute Yield, `P50/P95/P99/Max` ribbons, & Worst-$K$ live triage. |
| **2. Software Currency** *(Hurts Next — Backlog)* | *"Is every layer on a line its maintainer still fixes?"* | `Current` · `Lagging` · `End of life` | Low-frequency scan (`1h–24h`): OS release, minor/SP level, kernel track (`HWE`/GA), & static/vendored binaries vs. EOL catalog. | Fleet EOL Horizon Matrix: hosts by OS/kernel/runtime line & days-to-EOS countdown (e.g., Ubuntu HWE, Windows Server 2016/2019, RHEL 9, K8s, vSphere). |
| **3. Patch & Security Currency** *(Hurts Next — Backlog)* | *"Are known fixes installed, and actually running?"* | `Patched` · `Exposed` · `Critically exposed` | Low-frequency scan (`15m–6h`): pending updates, **installed-but-not-loaded** (reboot pending or deleted `.so`/DLLs mapped in `/proc/<pid>/maps`), CISA KEV match, & patch latency. | Fleet KEV & ASD Essential Eight Compliance (`48h` KEV/internet-facing, `2w` internet-facing, `1m` internal) + Fleet Patch Latency distribution (`P50/P90/P99` days from advisory to fix running in memory). |
| **4. Configuration Posture** *(Hurts Next — Backlog)* | *"Will configuration make the next fault worse?"* | `Sound` · `Fragile` · `Hazardous` | Low-frequency scan (`15m–1h`): audits dirty-page %, THP sync defrag, hard cgroup CPU quotas, small listen backlogs, small NIC rings, missing swap/OOM policy, & `psi=0`. | Fleet Hazardous-Setting Inventory grouped by rule, owner, and the exact **Lens 1 impact signal** each setting amplifies. |
| **5. Security & Defensiveness** *(Hurts Next — Backlog)* | *"Hard to compromise? Does it contain damage?"* | `Hardened` · `Baseline` · `Weak` | Low-frequency scan (`1h–24h`): CIS/STIG baseline, approved listeners vs. live socket table, default-deny firewall, MAC (`SELinux`/`AppArmor`/VBS), EDR liveness, & per-service cgroup/Job Object blast-radius limits. | Fleet Baseline Drift & Uncontained-Service Matrix (highlighting hosts where a single un-sandboxed service can cause host-wide Lens 1 starvation). |
| **6. Observability Posture** *(Hurts Next — Partially Live, Backlog to Complete)* | *"Would we detect, attribute and explain an impact?"* | `Diagnosable` · `Partial` · `Blind` | Evaluates **Detected** (`psi=1` + 6 domains), **Attributed** (per-cgroup/PID/socket ESTATS/`tcp_info`), & **Explained** (`systemd` journal / Windows Event IDs `2004, 129, 153, 4231, 1000, 1002, 6008` + `pmlogger` archive). | Fleet Observability Coverage Matrix (`hosts × signal`) + Common-Factor blind-spot correlation. |

---

### 7.2 Holistic Host & Cohort Verdict Composition (`Slide 24` Rules)

Every host in `host_stats` and `pmfleet` computes a deterministic **5-Tier Holistic Verdict** where **Lens 1 decides active unhealthiness and Lenses 2–6 raise exposure**, evaluated top-to-bottom (**first matching row wins**):

| Priority | Holistic Host Verdict | Exact Evaluation Rule | Operational Action (`Slide 24` & `Slide 31`) |
| :---: | :--- | :--- | :--- |
| **1** | **`Unknown`** *(Grey `#6b7280`)* | Telemetry is stale (`> 30s`), host is `DARK`, or Lens 1 data is missing. | Telemetry pipeline alert / Dark-Host investigation; **never** counted as `Healthy` or `Unimpaired`. |
| **2** | **`Unhealthy`** *(Red `#ef4444`)* | **Lens 1** is `Impaired` or `Failing` (sustained $\ge 5\text{m}$ or recurring on $\ge 3$ days). | Raises a **Ticket** to the host/platform owner (or attaches to an active **Page** if a customer service on the host is burning its SLO budget). |
| **3** | **`At risk`** *(Amber-Red `#f97316`)* | **Lens 1** is no worse than `Degraded`, **AND any Exposure Lens (2–6) is at its worst level** (`End of life`, `Critically exposed`, `Hazardous`, `Weak`, or `Blind`). | Prioritized remediation ticket routed to the responsible posture owner (OS/Patch/Platform/Security/Observability). |
| **4** | **`Watch`** *(Amber/Blue `#f59e0b`)* | **Lens 1** is `Degraded`, **OR any Exposure Lens (2–6) is at its middle level** (`Lagging`, `Exposed`, `Fragile`, `Baseline`, or `Partial`). | Surfaced in weekly engineering & posture review. |
| **5** | **`Healthy`** *(Green `#22c55e`)* | **Lens 1** is `Unimpaired` **AND all Exposure Lenses (2–6) are at their best level** (`Current`, `Patched`, `Sound`, `Hardened`, `Diagnosable`). | Nominal operation. |

**Three Mandatory Verdict Adjustment Rules:**
1. **Duration Counts:** A Lens 1 signal must persist for $\ge 5\text{ minutes}$ (or recur across $\ge 3$ days) before setting the host verdict.
2. **Configuration Amplifies (`Lens 4 -> Lens 1`):** A `Hazardous` Lens 4 setting in the same subsystem (e.g., percentage dirty limits on a 512 GB host experiencing I/O wait, or small listen backlogs during SYN drops) automatically elevates Lens 1 `Degraded` to `Impaired` (`Unhealthy`).
3. **Blindness Caps Confidence (`Lens 6 -> Band 2`):** When Lens 6 is `Partial` or `Blind` (e.g., missing per-cgroup pressure or missing OS event stream), `host_stats` and `pmfleet` cap the Band 2 Neutral Cause Hypothesis confidence badge at `Medium` or `Low`.

---

### 7.3 `pmfleet` Backlog Items for Holistic Posture (`F-BL-POSTURE-1..5`)

1. **`F-BL-POSTURE-1`: Low-Overhead Daily/Hourly Posture Frame (`Plane C` Slow-Moving Telemetry):**
   - Because posture changes over hours or days rather than seconds, edge collectors emit a separate compact **`posture_envelope`** (`<= 2 KB/host`) every `1h` (or immediately upon package install, kernel/service restart, or `sysctl` change) containing the host's Lens 2–6 ladder states, OS/kernel EOL dates, pending/unloaded patch counts, CISA KEV match count, failed CIS/configuration rule IDs, and owner tag.
   - Zero impact on `Plane A`'s 10s–60s live TSDB cardinality budget.
2. **`F-BL-POSTURE-2`: Estate Exposure Strip in `pmfleet` (`/slo` & `/` Control Tower — `Slide 37`):**
   - Add an **Exposure Counts Strip with 30-Day Sparklines** to `pmfleet` showing the exact count and percentage of fleet hosts at the worst/middle rungs of Lenses 2–6 (`End of life`, `Critically exposed / KEV open`, `Reboot / Service Restart Pending`, `Hazardous Config`, `Weak Security`, `Blind / Partial Observability`).
   - Clicking any exposure counter filters the fleet cohort in `<100ms` to the affected hosts and their assigned owners.
3. **`F-BL-POSTURE-3`: Dedicated Weekly Posture & Lifecycle Review View (`/posture` & Grafana Posture Dashboard — `Slide 40`):**
   - Built at `1-day` resolution for weekly engineering, security, and capacity reviews (rather than 3 AM watch-standing):
     - **Panel P1 (Software Currency Cliff):** Hosts grouped by OS/kernel/runtime line vs. days to End of Support (`Dec 2026 Ubuntu HWE`, `Jan 2027 Windows Server 2016`, `Feb 2027 K8s 1.35`, `May 2027 RHEL 9`, `Oct 2027 vSphere 8`), plus static/vendored binary drift.
     - **Panel P2 (Patch Currency, "Installed vs. Running" & ASD Essential Eight):** Hosts with open CISA KEV vulnerabilities (target: `0`), hosts with security updates installed on disk but **not yet loaded in memory** (pending reboot or daemons mapping deleted libraries), and **Patch Latency** (`P50 / P90 / P99` time from advisory to running fix) against Essential Eight `48h` / `2w` / `1m` clocks.
     - **Panel P3 (Hazardous Configuration Leaderboard):** Hosts with `Hazardous` or `Fragile` settings grouped by rule, owner, and the Lens 1 impact signal they amplify.
     - **Panel P4 (Security & Blast-Radius Containment):** Hosts failing critical CIS/STIG controls, running unapproved listeners, or lacking per-service cgroup/Job Object resource limits.
     - **Panel P5 (Observability Coverage Matrix):** Fleet `hosts × signal` completeness matrix (`PSI enabled`, `per-cgroup attribution`, `per-socket ESTATS/tcp_info`, `systemd/EventLog timeline`, `pmlogger retention`).
4. **`F-BL-POSTURE-4`: Cross-Layer Virtualization & Kubernetes Joins (`Slide 22` & `Slide 23`):**
   - Join guest Linux/Windows VMs to their underlying VMware ESXi host/cluster via **VM Instance UUID** (`cpu.ready.summation`, `cpu.costop.summation`, `mem.vmmemctl` ballooning, `mem.swapinRate`, `disk.kernelLatency`, and snapshot chain age $> 72\text{h}$) so hypervisor contention is never misdiagnosed as a guest OS fault.
   - Join Kubernetes pods/containers to node `pmcd` DaemonSets (Container PSI, `cgroup.cpusched.throttled` period ratio, `OOMKilled`, kubelet relist latency, and `etcd` fsync `P99 > 10ms`).
5. **`F-BL-POSTURE-5`: KEV & Vulnerability Target-List Access Control (`Slide 40` Security Guardrail):**
   - *"A ranked list of hosts with known-exploited vulnerabilities is an attacker's target list."*
   - `pmfleet` enforces strict RBAC on Lens 3/5 host-level vulnerability details: unauthenticated NOC wallboards and general estate views display **aggregate cohort exposure counts and sparklines only**, while host-level KEV/CVE and failed security-control tables require authenticated owner/security-role credentials (`mTLS` client cert or signed session token) and are excluded from public wallboard mode.

---

## 8. Phased Implementation Roadmap (Gated & Tidy-First)

When ready to transition from PRD to execution, `pmfleet` is structured for gated delivery with adversarial reviews at every gate:

1. **Gate 1 — Core Fleet Engine, Sketches, Bitmaps & Honest Accounting (`F1–F10`):**
   - Scaffold `pmfleet` repository (`fleet_collector.py`, `sketches.py`, `registry.py`, `culprit_store.py`, `attribution_engine.py`).
   - Implement Two-Tier Good-Minute SLI math (`F-SLI-A1..A7`, `F-SLI-B1..B4`), `N_expected` Dark-Host Accounting, 30s Staleness Interlock, Roaring Bitmap cohort indexing, and streaming `t-digest` quantiles.
2. **Gate 2 — Tri-OS Edge Collectors & macOS (`darwin_collector.py` + `pmdadarwin`) Integration:**
   - Implement `darwin_collector.py` using Mach/`sysctl`/`libproc`/IOKit `ctypes` bindings plus `pcp_bridge.py` `pmdadarwin` support.
   - Add `/api/stats?mode=fleet_summary` and conditional Top-$K$ culprit envelope emission across `windows_collector.py`, `linux_collector.py`, and `darwin_collector.py`.
3. **Gate 3 — Dual Web UIs (`/` Control Tower Pill+Flyouts & `/slo` 4K 16:9 9-Band Cockpit) + `host_stats` Drill-Down:**
   - Build `web_server.py` (strict `Host` guard, CSP, mTLS/HMAC auth, SSRF-safe live edge proxy) and `static/` UI (`uPlot`/Canvas 4-tier percentile ribbons, fixed y-axes with `▲ OVERFLOW` badges, Neutral Cause Hypothesis card, inline 50% `host_stats` slide-over drawer, and deterministic deep-link URL contract).
4. **Gate 4 — Dashboards-as-Code Grafana Suite, CI Linter & Multi-Scale Playwright Verification:**
   - Build `grafana/generate_fleet_dashboard.py`, `fleet_slo_rules.py`, OS rules (`windows`, `linux`, `darwin`), and `validate_dashboards.py`.
   - Verify end-to-end with deterministic synthetic fixtures (`fleet_10`, `fleet_1k`, `fleet_100k`) and headless Playwright tests asserting `<100ms` cohort filtering, zero console/CSP errors, and full `F1–F10` anti-deception compliance.
5. **Gate 5 (Backlog) — Holistic "Now and Future Risk" Posture Lenses 2–6 (`BL-POSTURE-1..6` & `F-BL-POSTURE-1..5`):**
   - Implement low-frequency edge posture evaluators in `host_stats` (Software Currency EOL catalog, Patch Currency + "installed vs. running" memory/reboot check + CISA KEV + ASD Essential Eight latency, Configuration fault-amplification checks, Security/CIS/blast-radius checks, and unified event timeline).
   - Add the 6-Lens Holistic Verdict Strip to `host_stats` and `pmfleet`, the `/posture` weekly review dashboard, cross-layer VMware/Kubernetes UUID joins, and RBAC wallboard redaction for host-level KEV lists.
