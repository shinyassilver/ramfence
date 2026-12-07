"""Physical address range alignment, coalescing, subtraction, and kernel-parameter safety."""
from __future__ import annotations

import re

PAGE = 4096
DEFAULT_ROW_WINDOW = 32 * 1024  # 32 KB aligned row segment (covers DDR4 2-channel 8-page row bursts)
MIN_FENCE_ADDR = 0x1000000      # 16 MB: never fence x86-64 low DMA / early kernel boot memory
MAX_E820_RANGES = 64            # Safe e820 split budget (more disjoint faults = replace DIMM!)

SIZE_SUFFIXES = {"K": 1024, "M": 1 << 20, "G": 1 << 30}
ADDR_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]{4,16}$")
SAFE_PARAM_RE = re.compile(r"^[A-Za-z0-9_.,=:$+-]+$")


def parse_size(text: str) -> int:
    s = text.strip().upper()
    if s and s[-1] in SIZE_SUFFIXES:
        val = int(s[:-1], 0) * SIZE_SUFFIXES[s[-1]]
    else:
        val = int(s, 0)
    if val < PAGE or (val & (PAGE - 1)):
        raise ValueError(f"size {text!r} must be a positive multiple of 4K")
    return val


def fmt_size(n: int) -> str:
    for suffix, mult in (("G", 1 << 30), ("M", 1 << 20), ("K", 1024)):
        if n >= mult and n % mult == 0:
            return f"{n // mult}{suffix}"
    return str(n)


def parse_range_spec(spec: str, align: int = DEFAULT_ROW_WINDOW) -> tuple[int, int]:
    """Parse 'ADDR', 'ADDR:SIZE', or 'START-END' into an aligned (start, size) pair."""
    s = spec.strip()
    if ":" in s:
        a, sz_s = s.split(":", 1)
        start = int(a, 16)
        size = parse_size(sz_s)
        end = start + size
    elif "-" in s:
        a, b = s.split("-", 1)
        start = int(a, 16)
        end = int(b, 16)
        if end <= start:
            raise ValueError(f"empty range {spec!r}")
    else:
        if not ADDR_RE.match(s):
            raise ValueError(f"invalid hex address {spec!r}")
        start = int(s, 16)
        end = start + 1

    if align < PAGE or (align & (align - 1)):
        raise ValueError(f"align must be a power of two >= 4K, got {align}")
    lo = start & ~(align - 1)
    hi = (end + align - 1) & ~(align - 1)
    if lo < MIN_FENCE_ADDR:
        raise ValueError(f"refusing to fence low memory below 16 MB ({lo:#x})")
    return lo, hi - lo


def coalesce_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and merge overlapping or adjacent (start, size) physical ranges."""
    if not ranges:
        return []
    ordered = sorted((s, s + sz) for s, sz in ranges if sz > 0)
    if not ordered:
        return []
    merged: list[list[int]] = [[ordered[0][0], ordered[0][1]]]
    for s, e in ordered[1:]:
        if s <= merged[-1][1]:
            if e > merged[-1][1]:
                merged[-1][1] = e
        else:
            merged.append([s, e])
    return [(s, e - s) for s, e in merged]


def subtract_ranges(
    ranges: list[tuple[int, int]],
    remove: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Return coalesced ranges with every interval in `remove` carved out."""
    cur = coalesce_ranges(ranges)
    for rs, rsz in coalesce_ranges(remove):
        re_ = rs + rsz
        nxt: list[tuple[int, int]] = []
        for s, sz in cur:
            e = s + sz
            if re_ <= s or rs >= e:
                nxt.append((s, sz))
            else:
                if s < rs:
                    nxt.append((s, rs - s))
                if re_ < e:
                    nxt.append((re_, e - re_))
        cur = nxt
    return coalesce_ranges(cur)


def validate_kernel_param(param: str) -> str:
    p = param.strip()
    if not p or not SAFE_PARAM_RE.match(p):
        raise ValueError(f"unsafe kernel parameter rejected: {param!r}")
    return p


def build_kernel_params(
    ranges: list[tuple[int, int]],
    *,
    memtest: int = 4,
    extra_params: list[str] | None = None,
    max_ranges: int = MAX_E820_RANGES,
) -> list[str]:
    """Build coalesced `memtest=` + `memmap=` + extra kernel parameters with e820 cap enforcement."""
    merged = coalesce_ranges(ranges)
    if len(merged) > max_ranges:
        raise ValueError(
            f"refusing to emit {len(merged)} disjoint memmap= ranges (cap={max_ranges}); "
            "coarsen --align (e.g. 2M), quarantine the rank, or replace the DIMM"
        )
    if memtest < 0 or memtest > 17:
        raise ValueError(f"memtest must be 0..17, got {memtest}")
    params: list[str] = []
    if memtest > 0:
        params.append(f"memtest={memtest}")
    for start, size in merged:
        if start < MIN_FENCE_ADDR:
            raise ValueError(f"refusing to fence low memory below 16 MB ({start:#x})")
        params.append(f"memmap={fmt_size(size)}${start:#x}")
    for p in (extra_params or []):
        vp = validate_kernel_param(p)
        if vp not in params:
            params.append(vp)
    return params
