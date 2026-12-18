"""Automated Common-Factor Cohort Attribution Engine (F-SLI-B4),
Directional TCP Topology Correlator ("Host vs. Rack vs. Remote VIP"),
and Sibling-Cohort Robust Z-Score Drift Detector for pmfleet.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .registry import HostInventoryRecord


def _log_likelihood_g_test(a: int, b: int, c: int, d: int) -> Tuple[float, float]:
    """Compute 2x2 log-likelihood ratio G-statistic and approximate p-value (1 dof chi-square).
    Contingency table:
      a = bad with attr,     b = good with attr
      c = bad without attr,  d = good without attr
    """
    n = a + b + c + d
    if n <= 0 or (a + c) == 0 or (b + d) == 0 or (a + b) == 0 or (c + d) == 0:
        return 0.0, 1.0

    row1 = a + b
    row2 = c + d
    col1 = a + c
    col2 = b + d

    expected = [
        (a, (row1 * col1) / n),
        (b, (row1 * col2) / n),
        (c, (row2 * col1) / n),
        (d, (row2 * col2) / n),
    ]
    g = 0.0
    for obs, exp in expected:
        if obs > 0 and exp > 0:
            g += 2.0 * obs * math.log(obs / exp)
    g = max(0.0, g)
    # 1-dof chi-square survival function: erfc(sqrt(g / 2))
    p_val = math.erfc(math.sqrt(g / 2.0))
    return round(g, 3), p_val


def attribute_cohort_common_factors(
    hosts: Sequence[HostInventoryRecord],
    bad_host_ids: Iterable[str],
) -> Dict[str, object]:
    """Implement F-SLI-B4: Single-pass categorical attribution over all active hosts.

    Deterministically classifies breaches into:
      - 'NONE' (0 bad hosts)
      - 'ISOLATED_OUTLIERS' (1–2 hosts or low Risk Ratio with no shared factor)
      - 'CORRELATED_COHORT_INCIDENT' (Risk Ratio >= 3.0 and G-test p < 1e-3, or >=50% concentration in a slice)
    """
    bad_set = set(bad_host_ids)
    active_hosts = [h for h in hosts if h.accounting_bucket() not in ("MAINTENANCE",)]
    total_active = len(active_hosts)
    total_bad = len(bad_set)

    if total_bad == 0 or total_active == 0:
        return {
            "classification": "NONE",
            "scope": "Nominal Fleet",
            "bad_count": 0,
            "active_count": total_active,
            "top_factors": [],
            "summary": "0 active hosts breaching Good-Minute SLIs.",
        }

    # Candidate single and pairwise attributes per host
    attr_bad_counts: Dict[str, int] = defaultdict(int)
    attr_total_counts: Dict[str, int] = defaultdict(int)

    for h in active_hosts:
        is_bad = h.host_id in bad_set
        single_attrs = [
            f"os={h.os_kind}",
            f"role={h.role}",
            f"region={h.region}",
            f"az={h.az}",
            f"rack={h.rack}",
            f"hw_sku={h.hw_sku}",
            f"edr={h.edr_agent}",
        ]
        if h.kernel_version:
            single_attrs.append(f"kernel={h.kernel_version}")
        if h.fltmgr_driver and h.fltmgr_driver != "none":
            single_attrs.append(f"fltmgr={h.fltmgr_driver}")

        # Pairwise conjunctions with OS and Role (e.g., os=windows AND fltmgr=csagent.sys)
        conjunctions = [
            f"os={h.os_kind} AND role={h.role}",
            f"role={h.role} AND az={h.az}",
        ]
        if h.fltmgr_driver and h.fltmgr_driver != "none":
            conjunctions.append(f"os={h.os_kind} AND fltmgr={h.fltmgr_driver}")

        for attr in single_attrs + conjunctions:
            attr_total_counts[attr] += 1
            if is_bad:
                attr_bad_counts[attr] += 1

    candidates: List[Dict[str, object]] = []
    for attr, n_attr in attr_total_counts.items():
        if n_attr == 0 or n_attr == total_active:
            continue
        bad_a = attr_bad_counts.get(attr, 0)
        if bad_a == 0:
            continue
        good_a = n_attr - bad_a
        bad_not_a = total_bad - bad_a
        n_not_a = total_active - n_attr
        good_not_a = n_not_a - bad_not_a

        coverage = bad_a / total_bad
        rate_in = bad_a / n_attr
        # Haldane-Anscombe smoothing when bad_not_a == 0
        rate_out = (bad_not_a / n_not_a) if bad_not_a > 0 else (0.5 / max(1, n_not_a))
        risk_ratio = rate_in / max(1e-6, rate_out)
        g_stat, p_val = _log_likelihood_g_test(bad_a, good_a, bad_not_a, good_not_a)

        candidates.append(
            {
                "attribute": attr,
                "bad_in_slice": bad_a,
                "total_in_slice": n_attr,
                "slice_bad_pct": round(rate_in * 100.0, 2),
                "breach_coverage_pct": round(coverage * 100.0, 1),
                "risk_ratio": round(risk_ratio, 2),
                "g_stat": g_stat,
                "p_value": p_val,
            }
        )

    candidates.sort(
        key=lambda c: (
            1 if (c["bad_in_slice"] >= 2 and c["risk_ratio"] >= 3.0) else 0,  # type: ignore[operator]
            float(c["g_stat"]),  # type: ignore[arg-type]
            float(c["risk_ratio"]),  # type: ignore[arg-type]
            1 if "fltmgr=" in str(c["attribute"]) else 0,
        ),
        reverse=True,
    )

    top_factors = candidates[:5]
    best = top_factors[0] if top_factors else None

    if (
        best is not None
        and int(best["bad_in_slice"]) >= 2  # type: ignore[arg-type]
        and float(best["risk_ratio"]) >= 3.0  # type: ignore[arg-type]
        and (float(best["p_value"]) < 1e-2 or float(best["breach_coverage_pct"]) >= 60.0)  # type: ignore[arg-type]
    ):
        classification = "CORRELATED_COHORT_INCIDENT"
        scope = "Systemic Cohort"
        summary = (
            f"Correlated Cohort Incident: {best['bad_in_slice']}/{total_bad} breaching hosts "
            f"({best['breach_coverage_pct']}% coverage) share [{best['attribute']}] "
            f"(Risk Ratio {best['risk_ratio']}x, slice failure rate {best['slice_bad_pct']}%)."
        )
    else:
        classification = "ISOLATED_OUTLIERS"
        scope = "Localized Outliers"
        summary = (
            f"Localized Outlier Skew: {total_bad}/{total_active} hosts breaching "
            f"with no statistically concentrated cohort factor."
        )

    return {
        "classification": classification,
        "scope": scope,
        "bad_count": total_bad,
        "active_count": total_active,
        "top_factors": top_factors,
        "summary": summary,
    }


def correlate_directional_tcp_topology(
    envelopes: Sequence[Dict[str, object]],
    host_lookup: Dict[str, HostInventoryRecord],
) -> Dict[str, object]:
    """Idea 3: Cross-Fleet Directional TCP Topology Attribution.
    Distinguishes:
      - Case A: Source-Localized Host NIC/Driver Fault
      - Case B: Top-of-Rack / AZ Fabric Congestion
      - Case C: Shared Downstream VIP / Dependency Overload (RTT recorded for attribution, not judged)
    """
    vip_sources: Dict[str, set[str]] = defaultdict(set)
    vip_racks: Dict[str, set[str]] = defaultdict(set)
    vip_retrans: Dict[str, float] = defaultdict(float)
    vip_srtt_samples: Dict[str, List[float]] = defaultdict(list)
    host_vips: Dict[str, set[str]] = defaultdict(set)
    rack_hosts: Dict[str, set[str]] = defaultdict(set)

    for env in envelopes:
        hid = str(env.get("host_id", ""))
        rec = host_lookup.get(hid)
        rack = rec.rack if rec else "unknown"
        for sock in env.get("top_sockets", []):  # type: ignore[union-attr]
            if not isinstance(sock, dict):
                continue
            remote = str(sock.get("remote", ""))
            vip = remote
            if not vip:
                continue
            retrans = float(sock.get("retrans_segs_s", 0.0) or 0.0)
            srtt = sock.get("srtt_ms")
            if retrans > 0 or (isinstance(srtt, (int, float)) and srtt > 80.0):
                vip_sources[vip].add(hid)
                vip_racks[vip].add(rack)
                vip_retrans[vip] += retrans
                if isinstance(srtt, (int, float)):
                    vip_srtt_samples[vip].append(float(srtt))
                host_vips[hid].add(vip)
                rack_hosts[rack].add(hid)

    findings: List[Dict[str, object]] = []
    for vip, src_hosts in sorted(vip_sources.items(), key=lambda kv: len(kv[1]), reverse=True):
        srtts = sorted(vip_srtt_samples.get(vip, []))
        med_srtt = srtts[len(srtts) // 2] if srtts else None
        if len(src_hosts) >= 2 and len(vip_racks[vip]) >= 2:
            verdict = "SHARED_DOWNSTREAM_VIP_OVERLOAD"
            explanation = (
                f"{len(src_hosts)} hosts across {len(vip_racks[vip])} racks show elevated TCP "
                f"retransmits/RTT exclusively to remote VIP {vip} (Downstream dependency, not host hardware)."
            )
        elif len(src_hosts) >= 2 and len(vip_racks[vip]) == 1:
            only_rack = next(iter(vip_racks[vip]))
            verdict = "RACK_OR_AZ_FABRIC_CONGESTION"
            explanation = (
                f"{len(src_hosts)} hosts concentrated in rack {only_rack} experiencing loss toward {vip} "
                f"(Top-of-Rack / AZ fabric path)."
            )
        else:
            only_host = next(iter(src_hosts))
            verdict = "LOCAL_HOST_EGRESS_FAULT"
            explanation = (
                f"Isolated to source host {only_host} across {len(host_vips[only_host])} destination VIP(s)."
            )
        findings.append(
            {
                "remote_vip": vip,
                "affected_hosts": len(src_hosts),
                "affected_racks": len(vip_racks[vip]),
                "total_retrans_segs_s": round(vip_retrans[vip], 1),
                "median_srtt_ms_unjudged": round(med_srtt, 1) if med_srtt is not None else None,
                "verdict": verdict,
                "explanation": explanation,
            }
        )

    return {
        "directional_findings": findings[:5],
        "primary_verdict": findings[0]["verdict"] if findings else "NOMINAL_TCP_TOPOLOGY",
    }


def compute_sibling_robust_zscores(
    hosts: Sequence[HostInventoryRecord],
    metric_key: str = "storage.await_ms",
    threshold_z: float = 4.5,
) -> List[Dict[str, object]]:
    """Idea 4: Sibling-Cohort Robust Z-Score (Median & MAD) within (os_kind, role, hw_sku) peer groups."""
    groups: Dict[Tuple[str, str, str], List[Tuple[HostInventoryRecord, float]]] = defaultdict(list)
    for h in hosts:
        if h.accounting_bucket() not in ("FRESH_GOOD", "FRESH_BAD"):
            continue
        val = h.latest_metrics.get(metric_key)
        if val is not None and not math.isnan(val):
            groups[(h.os_kind, h.role, h.hw_sku)].append((h, float(val)))

    stragglers: List[Dict[str, object]] = []
    for (os_k, role, sku), items in groups.items():
        if len(items) < 4:
            continue
        vals = sorted(v for _, v in items)
        n = len(vals)
        median = vals[n // 2] if n % 2 == 1 else 0.5 * (vals[n // 2 - 1] + vals[n // 2])
        abs_devs = sorted(abs(v - median) for v in vals)
        mad = abs_devs[n // 2] if n % 2 == 1 else 0.5 * (abs_devs[n // 2 - 1] + abs_devs[n // 2])
        denom = max(0.25, 1.4826 * mad)

        for h, v in items:
            z = (v - median) / denom
            if z >= threshold_z and v > median + 2.0:
                stragglers.append(
                    {
                        "host_id": h.host_id,
                        "hostname": h.hostname,
                        "peer_group": f"{os_k}/{role}/{sku}",
                        "metric": metric_key,
                        "value": round(v, 2),
                        "peer_median": round(median, 2),
                        "robust_z": round(z, 2),
                    }
                )

    stragglers.sort(key=lambda x: float(x["robust_z"]), reverse=True)  # type: ignore[arg-type]
    return stragglers[:10]


def correlate_cross_layer_infrastructure(
    hosts: Sequence[HostInventoryRecord],
) -> Dict[str, object]:
    """F-BL-POSTURE-4 (Slides 22–23): Join guest OS hosts to VMware ESXi hypervisors (via vm_uuid / esxi_host)
    and Kubernetes clusters/cgroups so hypervisor contention (cpu.ready / ballooning / snapshot age)
    or container cgroup throttling is never misdiagnosed as a guest OS fault.
    """
    esxi_groups: Dict[str, List[HostInventoryRecord]] = defaultdict(list)
    k8s_groups: Dict[str, List[HostInventoryRecord]] = defaultdict(list)

    for h in hosts:
        if h.accounting_bucket() not in ("FRESH_GOOD", "FRESH_BAD"):
            continue
        if h.esxi_host:
            esxi_groups[h.esxi_host].append(h)
        if h.k8s_cluster:
            k8s_groups[h.k8s_cluster].append(h)

    esxi_findings: List[Dict[str, object]] = []
    for esxi, members in sorted(esxi_groups.items()):
        steal_vals = [float(m.latest_metrics.get("cpu.steal_pct") or 0.0) for m in members]
        balloon_hosts = [m.host_id for m in members if float(m.latest_metrics.get("vm.balloon_mb") or 0.0) > 0.0]
        snap_age_max = max((float(m.latest_metrics.get("vm.snapshot_age_h") or 0.0) for m in members), default=0.0)
        max_steal = max(steal_vals, default=0.0)
        if max_steal >= 5.0 or balloon_hosts or snap_age_max > 72.0:
            verdict = "HYPERVISOR_CONTENTION"
        else:
            verdict = "NOMINAL_HYPERVISOR"
        esxi_findings.append(
            {
                "esxi_host": esxi,
                "guest_count": len(members),
                "max_cpu_ready_steal_pct": round(max_steal, 2),
                "ballooned_guests": len(balloon_hosts),
                "max_snapshot_age_h": round(snap_age_max, 1),
                "verdict": verdict,
            }
        )

    k8s_findings: List[Dict[str, object]] = []
    for cluster, members in sorted(k8s_groups.items()):
        throttled = [
            m.host_id
            for m in members
            if float(m.latest_metrics.get("cgroup.cpu_throttled_pct") or 0.0) >= 15.0
        ]
        oom_kills = sum(int(m.latest_metrics.get("mem.oom_kills") or 0) for m in members)
        k8s_findings.append(
            {
                "k8s_cluster": cluster,
                "node_count": len(members),
                "cgroup_throttled_nodes": len(throttled),
                "total_oom_kills": oom_kills,
                "verdict": "CGROUP_QUOTA_THROTTLING" if throttled else "NOMINAL_K8S_NODES",
            }
        )

    return {
        "vmware_esxi": esxi_findings,
        "kubernetes_cgroups": k8s_findings,
    }
