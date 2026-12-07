"""Kernel log / dmesg triage: detect single-bit pointer-flip segfaults, early_memtest & MCEs.

Before even running a full RAM scan, Linux segfault logs often reveal the exact
failing DDR4 byte lane:
  - `segfault at 8000000008`  -> `null (0x0 + 8) | bit 39` -> byte lane 4, bit 7 (Chip D4)
  - `segfault at 80000000`    -> `null | bit 31`           -> byte lane 3, bit 7 (Chip D3)
  - `segfault at 7f712345678` -> `0x7ff... ^ bit 39`       -> byte lane 4, bit 7 (Chip D4)
  - `segfault at 1fffffff8`   -> `(null + bit 33) - 8`     -> byte lane 4, bit 1 (Chip D4)
"""
from __future__ import annotations

import collections
import re
from typing import Any

from ramfence.ranges import DEFAULT_ROW_WINDOW, MIN_FENCE_ADDR, PAGE, coalesce_ranges

# Linux kernel segfault line:
#   proc[1234]: segfault at 8000000008 ip 000055... sp 00007f... error 4 in ...
SEGFAULT_RE = re.compile(
    r"(\S+)\[(\d+)\]:\s+segfault\s+at\s+([0-9a-fA-F]+)\s+ip\s+([0-9a-fA-F]+)\s+sp\s+([0-9a-fA-F]+)"
)
# General protection fault (non-canonical pointer caused by flipping bit >= 47 or bit 48..63)
GPF_RE = re.compile(r"(\S+)\[(\d+)\]:\s+general protection fault\b", re.IGNORECASE)
# Linux early_memtest bad-range log:
#   early_memtest: 0x0000000148b60000 - 0x0000000148b61000 pattern ffffffffffffffff
MEMTEST_BAD_RE = re.compile(
    r"0x([0-9a-fA-F]+)\s*-\s*0x([0-9a-fA-F]+)\s+pattern\s+([0-9a-fA-F]+)"
)
# Linux MCE / EDAC physical address log:
#   mce: [Hardware Error]: ADDR 148b60040
#   EDAC MC0: 1 CE ... page:0x148b60 offset:0x40
MCE_ADDR_RE = re.compile(r"\bADDR\s+(?:0x)?([0-9a-fA-F]{6,16})\b")
EDAC_PAGE_RE = re.compile(r"\bpage:(?:0x)?([0-9a-fA-F]{4,12})\s+offset:(?:0x)?([0-9a-fA-F]{1,4})\b")


def classify_fault_address(addr: int, ip: int = 0, sp: int = 0) -> dict[str, Any] | None:
    """Detect whether a segfault address looks like a single-bit flip of NULL or a canonical pointer.

    Returns a dict with `kind`, `bit`, `lane` (bit // 8), `bit_in_byte` (bit % 8),
    or None if it looks like an ordinary NULL deref or unrelated crash.
    """
    if addr < 0x10000:
        return None  # ordinary NULL + small struct offset

    # 1. Check `NULL + (1 << bit) +/- small_offset` (e.g. 0x8000000008, 0x80000000, 0x1fffffff8)
    for bit in range(20, 48):
        p2 = 1 << bit
        delta = addr - p2
        if -0x1000 <= delta <= 0x10000:
            return {
                "kind": "null_plus_bit",
                "bit": bit,
                "lane": bit // 8,
                "bit_in_byte": bit % 8,
                "offset": delta,
                "direction": "0->1",
            }

    # 2. Check single-bit flip relative to a nearby canonical userland pointer (ip / sp / 0x55xx / 0x7fxx).
    #    On x86-64 Linux, userland PIE/heap lives around 0x55..0x56 and mmap/stack around 0x7e..0x7f.
    refs = [r for r in (ip, sp) if r >= 0x10000000]
    for bit in range(24, 48):
        flipped = addr ^ (1 << bit)
        for ref in refs:
            # If flipping ONE bit brings `addr` into the same 256 GB region as `ip` or `sp`
            # (where `addr` itself was NOT in that region!), that's a classic single-bit pointer flip!
            if abs(addr - ref) > (1 << 28) and abs(flipped - ref) < (1 << 28):
                direction = "0->1" if ((addr >> bit) & 1) else "1->0"
                return {
                    "kind": "ptr_xor_bit",
                    "bit": bit,
                    "lane": bit // 8,
                    "bit_in_byte": bit % 8,
                    "ref": hex(ref),
                    "direction": direction,
                }
    return None


def parse_dmesg_memtest(text: str, align: int = DEFAULT_ROW_WINDOW) -> list[tuple[int, int]]:
    """Extract all bad physical ranges reported by Linux early_memtest and expand to `align`."""
    found: list[tuple[int, int]] = []
    for line in text.splitlines():
        m = MEMTEST_BAD_RE.search(line)
        if not m:
            continue
        lo = int(m.group(1), 16)
        hi = int(m.group(2), 16)
        if hi <= lo:
            hi = lo + PAGE
        al_lo = lo & ~(align - 1)
        al_hi = (hi + align - 1) & ~(align - 1)
        if al_lo >= MIN_FENCE_ADDR:
            found.append((al_lo, al_hi - al_lo))
    return coalesce_ranges(found)


def triage_kernel_log(text: str, align: int = DEFAULT_ROW_WINDOW) -> dict[str, Any]:
    """Analyze dmesg / journalctl text for bit-flip segfaults, early_memtest hits, and MCE/EDAC addresses."""
    segfaults: list[dict[str, Any]] = []
    bit_hits: list[dict[str, Any]] = []
    lane_counts: collections.Counter[int] = collections.Counter()
    bit_counts: collections.Counter[int] = collections.Counter()
    gpf_count = 0
    mce_addrs: set[int] = set()

    for line in text.splitlines():
        m = SEGFAULT_RE.search(line)
        if m:
            proc, pid, addr_s, ip_s, sp_s = m.groups()
            addr = int(addr_s, 16)
            ip = int(ip_s, 16)
            sp = int(sp_s, 16)
            sf: dict[str, Any] = {"proc": proc, "pid": int(pid), "addr": hex(addr), "ip": hex(ip), "sp": hex(sp)}
            sig = classify_fault_address(addr, ip, sp)
            if sig is not None:
                sf["bit_flip"] = sig
                bit_hits.append(sf)
                lane_counts[sig["lane"]] += 1
                bit_counts[sig["bit"]] += 1
            segfaults.append(sf)
            continue

        if GPF_RE.search(line):
            gpf_count += 1

        mm = MCE_ADDR_RE.search(line)
        if mm:
            pa = int(mm.group(1), 16)
            if pa >= MIN_FENCE_ADDR:
                mce_addrs.add(pa)

        em = EDAC_PAGE_RE.search(line)
        if em:
            pa = (int(em.group(1), 16) << 12) | int(em.group(2), 16)
            if pa >= MIN_FENCE_ADDR:
                mce_addrs.add(pa)

    memtest_ranges = parse_dmesg_memtest(text, align=align)
    mce_ranges = coalesce_ranges([((a & ~(align - 1)), align) for a in sorted(mce_addrs)])

    suspected_lanes = [
        {
            "lane": lane,
            "ddr4_x8_chip": f"D{lane}",
            "hits": cnt,
            "bits": sorted(b for b in bit_counts if b // 8 == lane),
        }
        for lane, cnt in lane_counts.most_common()
    ]

    summary_notes: list[str] = []
    if suspected_lanes:
        top = suspected_lanes[0]
        summary_notes.append(
            f"{len(bit_hits)}/{len(segfaults)} segfaults match single-bit pointer flips; "
            f"dominant byte lane is lane {top['lane']} ({top['ddr4_x8_chip']}, bits {top['bits']}, {top['hits']} hits)."
        )
    if gpf_count:
        summary_notes.append(
            f"{gpf_count} general protection fault(s) seen (can indicate upper canonical pointer bits 47..63 / lanes 5..7 flipping)."
        )
    if memtest_ranges:
        summary_notes.append(f"Found {len(memtest_ranges)} early_memtest failing row range(s).")
    if mce_ranges:
        summary_notes.append(f"Found {len(mce_addrs)} MCE/EDAC physical address(es) across {len(mce_ranges)} row range(s).")
    if not summary_notes:
        summary_notes.append("No obvious single-bit RAM flip signatures, early_memtest hits, or MCE/EDAC addresses found.")

    return {
        "total_segfaults": len(segfaults),
        "single_bit_segfaults": len(bit_hits),
        "gpf_count": gpf_count,
        "suspected_lanes": suspected_lanes,
        "bit_counts": {str(b): c for b, c in bit_counts.most_common()},
        "early_memtest_ranges": [{"start": hex(s), "size": sz} for s, sz in memtest_ranges],
        "mce_edac_ranges": [{"start": hex(s), "size": sz} for s, sz in mce_ranges],
        "notes": summary_notes,
        "examples": bit_hits[:10],
    }
