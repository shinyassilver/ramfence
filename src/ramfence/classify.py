"""Fault classification, empirical channel-hash inference, and degrading-DIMM safety rails.

Crucial real-world rule: NOT every RAM error should be masked with `memmap=`.
  - LOCALIZED_ROW_DAMAGE   (sticky errors tightly clustered in <= N row windows,
                            stable byte lanes) -> SAFE_TO_MASK
  - WHOLE_CHIP_OR_RANK     (sticky errors confined to 1 byte lane across many
                            scattered clusters on 1 channel/rank) -> WARN_RANK_OR_REPLACE
  - IMC_OR_OC_INSTABILITY  (mostly transient sticky=False, random byte lanes or
                            multiple channels) -> DO_NOT_MASK_FIX_OC
  - DEGRADING_DIMM         (new failing row clusters keep appearing across boots
                            or scans in history) -> REPLACE_DIMM
"""
from __future__ import annotations

import collections
from typing import Any

from ramfence.ranges import DEFAULT_ROW_WINDOW, MAX_E820_RANGES, coalesce_ranges, fmt_size


def find_empirical_xor_invariants(
    addrs: list[int],
    *,
    min_addrs: int = 8,
    min_clusters: int = 2,
    cluster_align: int = 64 * 1024,
) -> list[dict[str, Any]]:
    """Infer candidate 2-bit channel/rank XOR invariants (e.g. `b8 ^ b14 == 0`) from raw error addresses.

    Works with ZERO IMC register access (useful under Secure Boot Lockdown or on unknown CPUs).
    Only considers bit pairs where at least one bit varies across the observed addresses
    (filtering out trivially constant high address bits).
    """
    unique = sorted(set(addrs))
    if len(unique) < min_addrs:
        return []
    clusters = {a & ~(cluster_align - 1) for a in unique}
    if len(clusters) < min_clusters:
        return []

    # Find which address bits [6..34] actually vary across the error addresses.
    varying = [
        b for b in range(6, 35)
        if len({(a >> b) & 1 for a in unique}) == 2
    ]
    # Filter out spurious high-bit coincidences that only reflect which few 64K clusters failed:
    # a true DRAM channel/rank interleave hash involves at least one low intra-cluster bit (< 16).
    invariants: list[dict[str, Any]] = []
    for i, b1 in enumerate(varying):
        if b1 >= 16:
            break
        for b2 in varying[i + 1:]:
            vals = {((a >> b1) ^ (a >> b2)) & 1 for a in unique}
            if len(vals) == 1:
                v = next(iter(vals))
                invariants.append({
                    "expr": f"b{b1} ^ b{b2} == {v}",
                    "bits": [b1, b2],
                    "value": v,
                    "support_addrs": len(unique),
                    "support_clusters": len(clusters),
                })
    return invariants


def assess_degradation(
    current_clusters: list[tuple[int, int]],
    history: list[dict[str, Any]],
) -> dict[str, Any]:
    """Detect whether new bad row clusters are actively appearing across scans/boots."""
    prior_events = [h for h in history if h.get("kind") in ("scan", "guard") and h.get("clusters")]
    seen_before: set[int] = set()
    growth_events = 0
    for ev in prior_events:
        ev_starts = {int(c, 16) if isinstance(c, str) else int(c) for c in ev.get("clusters", [])}
        if seen_before and (ev_starts - seen_before):
            growth_events += 1
        seen_before |= ev_starts

    cur_starts = {s for s, _ in current_clusters}
    new_vs_history = sorted(cur_starts - seen_before) if seen_before else []
    if new_vs_history:
        growth_events += 1

    degrading = growth_events >= 2 or (bool(seen_before) and len(new_vs_history) >= 3)
    return {
        "prior_observations": len(prior_events),
        "new_clusters_vs_history": [hex(s) for s in new_vs_history],
        "growth_events": growth_events,
        "degrading": degrading,
    }


def classify_errors(
    records: list[dict[str, Any]],
    *,
    align: int = DEFAULT_ROW_WINDOW,
    topology: Any | None = None,
    history: list[dict[str, Any]] | None = None,
    max_safe_clusters: int = 16,
) -> dict[str, Any]:
    """Classify JSONL error records from `ramfence scan` and recommend a safe action."""
    if not records:
        return {
            "verdict": "CLEAN",
            "safe_to_mask": False,
            "recommended_action": "No RAM errors detected.",
            "total_records": 0,
            "clusters": [],
            "lanes": {},
            "sticky_ratio": 1.0,
            "xor_invariants": [],
            "warnings": [],
        }

    total = len(records)
    sticky_n = sum(1 for r in records if r.get("sticky", True))
    sticky_ratio = sticky_n / total

    phys_addrs: list[int] = []
    lanes: collections.Counter[int] = collections.Counter()
    channels: collections.Counter[int] = collections.Counter()
    ranks: collections.Counter[tuple[int, int, int]] = collections.Counter()
    cluster_map: dict[int, dict[str, Any]] = {}

    for r in records:
        phys_raw = r.get("phys")
        phys = int(phys_raw, 16) if isinstance(phys_raw, str) else (int(phys_raw) if phys_raw is not None else None)
        lane = int(r["lane"]) if r.get("lane") is not None else (phys & 7 if phys is not None else -1)
        if lane >= 0:
            lanes[lane] += 1
        if phys is None:
            continue
        phys_addrs.append(phys)
        win = phys & ~(align - 1)
        c = cluster_map.setdefault(win, {"start": win, "size": align, "count": 0, "unique_addrs": set(),
                                         "lanes": set(), "bits": set(), "sticky": 0})
        c["count"] += 1
        c["unique_addrs"].add(phys)
        if lane >= 0:
            c["lanes"].add(lane)
        for b in r.get("bits", []):
            c["bits"].add(int(b))
        if r.get("sticky", True):
            c["sticky"] += 1

        if topology is not None:
            try:
                dec = topology.decode(phys)
                if dec.get("channel") is not None:
                    channels[int(dec["channel"])] += 1
                if dec.get("channel") is not None and dec.get("dimm") is not None and dec.get("rank") is not None:
                    ranks[(int(dec["channel"]), int(dec["dimm"]), int(dec["rank"]))] += 1
            except Exception:
                pass

    raw_ranges = [(s, align) for s in sorted(cluster_map)]
    coalesced = coalesce_ranges(raw_ranges)
    invariants = find_empirical_xor_invariants(phys_addrs)
    degradation = assess_degradation(coalesced, history or [])

    warnings: list[str] = []
    if not phys_addrs:
        return {
            "verdict": "MISSING_PHYS_ADDRS",
            "safe_to_mask": False,
            "recommended_action": "Re-run scanner as root (sudo) so /proc/self/pagemap exposes physical addresses.",
            "total_records": total,
            "clusters": [],
            "lanes": dict(lanes),
            "sticky_ratio": round(sticky_ratio, 4),
            "xor_invariants": [],
            "degradation": degradation,
            "warnings": ["No physical addresses recorded (likely run without CAP_SYS_ADMIN)."],
        }

    # Safety Rail 1: Transient / non-sticky errors across multiple lanes or spread over many clusters
    # strongly indicate IMC, XMP/DOCP, VSOC, Curve Optimizer, heat, or power instability.
    n_clusters = len(coalesced)
    n_lanes = len(lanes)
    single_lane_dominant = bool(lanes) and (lanes.most_common(1)[0][1] / total) >= 0.90

    if sticky_ratio < 0.50:
        verdict = "IMC_OR_OC_INSTABILITY"
        safe_to_mask = False
        action = (
            "DO NOT MASK RAM. Majority of errors are transient (sticky < 50%), which points to "
            "XMP/DOCP timings, VSOC/VDDQ voltage, CPU Curve Optimizer/undervolt, cooling, or IMC instability "
            "(or an unlocked-copy tester bug if not using ramfence's zero-copy scanner). "
            "Test at JEDEC stock clocks/voltages before fencing any addresses."
        )
        warnings.append(f"Low sticky ratio ({sticky_ratio:.1%}): masking physical addresses will NOT prevent silent corruption.")
    elif degradation["degrading"]:
        verdict = "DEGRADING_DIMM"
        safe_to_mask = False
        action = (
            "REPLACE THE FAILING DIMM. New bad row clusters have appeared repeatedly across scans/boots "
            f"({degradation['growth_events']} growth events). Masking is only a temporary stopgap."
        )
        warnings.append("Active hardware degradation detected across history.")
    elif n_clusters > max_safe_clusters and single_lane_dominant:
        verdict = "WHOLE_CHIP_OR_RANK"
        safe_to_mask = False
        top_lane = lanes.most_common(1)[0][0]
        action = (
            f"Errors are concentrated on byte lane {top_lane} (DDR4 x8 Chip D{top_lane}) across {n_clusters} "
            "disjoint clusters. Fencing individual rows is unreliable; either quarantine that DRAM rank "
            "(`ramfence plan --gate-rank`) or replace the DIMM."
        )
        warnings.append(f"Too many scattered clusters ({n_clusters} > {max_safe_clusters}) on single chip D{top_lane}.")
    elif n_clusters > MAX_E820_RANGES or (n_clusters > max_safe_clusters and n_lanes >= 3):
        verdict = "WIDESPREAD_OR_IMC_FAULT"
        safe_to_mask = False
        action = (
            f"DO NOT MASK ({n_clusters} disjoint clusters across {n_lanes} byte lanes). "
            "Check XMP/DOCP stability at JEDEC speeds, reseat DIMMs, or replace the faulty stick."
        )
        warnings.append(f"Faults span {n_clusters} clusters and {n_lanes} byte lanes.")
    else:
        verdict = "LOCALIZED_ROW_DAMAGE"
        safe_to_mask = True
        total_bytes = sum(sz for _, sz in coalesced)
        action = (
            f"SAFE TO MASK: {n_clusters} localized cluster(s) totaling {fmt_size(total_bytes)} "
            f"(sticky={sticky_ratio:.1%}, lanes={sorted(lanes)}). "
            "Apply boot-time memmap= + memtest=4, enable the boot guard, and re-verify after reboot."
        )
        if len(channels) > 1:
            warnings.append(f"Errors span {len(channels)} memory channels ({dict(channels)}); check DIMM seating/OC too.")

    cluster_summaries = []
    for s, sz in coalesced:
        records_n = 0
        unique_addrs: set[int] = set()
        c_lanes: set[int] = set()
        c_bits: set[int] = set()
        for win in range(s, s + sz, align):
            c = cluster_map.get(win)
            if c is None:
                continue
            records_n += c["count"]
            unique_addrs |= c["unique_addrs"]
            c_lanes |= c["lanes"]
            c_bits |= c["bits"]
        cluster_summaries.append({
            "start": hex(s),
            "size": sz,
            "human": fmt_size(sz),
            "memmap": f"memmap={fmt_size(sz)}${s:#x}",
            "records": records_n,
            "unique_bytes": len(unique_addrs),
            "lanes": sorted(c_lanes),
            "bits": sorted(c_bits),
        })

    return {
        "verdict": verdict,
        "safe_to_mask": safe_to_mask,
        "recommended_action": action,
        "total_records": total,
        "unique_phys_bytes": len(set(phys_addrs)),
        "sticky_ratio": round(sticky_ratio, 4),
        "lanes": {str(k): v for k, v in sorted(lanes.items())},
        "channels": {str(k): v for k, v in sorted(channels.items())},
        "ranks": {f"ch{c}:dimm{d}:rank{rk}": v for (c, d, rk), v in sorted(ranks.items())},
        "clusters": cluster_summaries,
        "xor_invariants": invariants,
        "degradation": degradation,
        "warnings": warnings,
    }
