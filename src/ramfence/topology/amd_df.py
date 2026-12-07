"""AMD Zen 1/2/3/4/5 (DF2, DF3, DF4) physical-to-DRAM address decoder.

Register definitions and channel hash formulas match upstream Linux
`drivers/ras/amd/atl/{dehash,map,reg_fields,internal}.{c,h}`:
  - DF2 (Zen 1 / Zen+ / Zen 2, Family 17h):
      chan = b[intlv] ^ b12 ^ b18 ^ b21 ^ b30
  - DF3 (Zen 3, Vermeer / Cezanne / Milan):
      chan = b[intlv] ^ b14 ^ (b18 & h64k) ^ (b23 & h2m) ^ (b32 & h1g)
  - DF4 (Zen 4 / Zen 5, Raphael / Genoa / Granite Ridge):
      chan = b8 ^ b14 ^ (b16 & h64k) ^ (b21 & h2m) ^ (b30 & h1g)  (single-socket)

SAFETY WARNING (SMN locking):
  Live UMC chip-select reads write PCI 0000:00:00.0 config 0x60/0x64 from
  userspace WITHOUT holding the kernel's SMN mutex (`amd_smn_read`).
  By default, live SMN reads REFUSE to run while `ryzen_smu` or known SMN
  pollers are active unless `force_unsafe_smn=True` is passed.
"""
from __future__ import annotations

import dataclasses
import os
import struct
from pathlib import Path
from typing import Any

from ramfence.ranges import fmt_size

# AMD DF2/DF3 PCI Device 18h Function 0 (0000:00:18.0) register offsets
DF_DRAM_HOLE_CTL = 0x104
DF_DRAM_BASE_0 = 0x110
DF_DRAM_LIMIT_0 = 0x114
DF3_GLOBAL_CTL = 0x044
DF_NUM_MAPS = 16

# PCI 0000:00:00.0 SMN indirect window
NB_SMN_INDEX = 0x60
NB_SMN_DATA = 0x64

# UMC channel SMN base addresses (2-channel client AM4/AM5)
UMC_BASE = (0x00050000, 0x00150000)
UMCCH_BASE_ADDR = 0x0000
UMCCH_BASE_ADDR_SEC = 0x0010
UMCCH_ADDR_MASK = 0x0020
UMCCH_ADDR_MASK_SEC = 0x0028
UMCCH_DIMM_CFG = 0x0080
UMCCH_UMC_CFG = 0x0100

# DF3 interleave modes
INTLV_NONE = 0x0
INTLV_NOHASH_2CHAN = 0x1
INTLV_DF3_COD4_2CHAN_HASH = 0xC
INTLV_DF4_2CHAN_HASH = 0x10  # logical tag for DF4 2-channel hash

INTLV_NAMES = {
    INTLV_NONE: "NONE (non-interleaved)",
    INTLV_NOHASH_2CHAN: "NOHASH_2CHAN (2-channel unhashed)",
    INTLV_DF3_COD4_2CHAN_HASH: "DF3_COD4_2CHAN_HASH (2-channel hashed)",
    INTLV_DF4_2CHAN_HASH: "DF4_2CHAN_HASH (2-channel hashed)",
}

SMU_FS = Path("/sys/kernel/ryzen_smu_drv")


def _bits(val: int, hi: int, lo: int) -> int:
    return (val >> lo) & ((1 << (hi - lo + 1)) - 1)


def _bit(val: int, pos: int) -> int:
    return (val >> pos) & 1


def _ctz(val: int) -> int:
    return (val & -val).bit_length() - 1 if val else -1


@dataclasses.dataclass
class AmdDramMap:
    num: int
    base_reg: int
    limit_reg: int
    ctl_reg: int
    df_rev: str = "DF3"  # "DF2", "DF3", or "DF4"

    @property
    def valid(self) -> bool:
        return bool(_bit(self.base_reg, 0))

    @property
    def legacy_hole_en(self) -> bool:
        return bool(_bit(self.base_reg, 1))

    @property
    def intlv_mode(self) -> int:
        if self.df_rev == "DF2":
            return _bits(self.base_reg, 7, 4)
        if self.df_rev == "DF4":
            return _bits(self.base_reg, 6, 2)
        return _bits(self.base_reg, 5, 2)

    @property
    def intlv_addr_sel(self) -> int:
        if self.df_rev == "DF2":
            return _bits(self.base_reg, 10, 8)
        return _bits(self.base_reg, 11, 9)

    @property
    def intlv_bit_pos(self) -> int:
        return {0: 8, 1: 9, 2: 10, 3: 11, 4: 12}.get(self.intlv_addr_sel, 8)

    @property
    def base_addr(self) -> int:
        return _bits(self.base_reg, 31, 12) << 28

    @property
    def limit_addr(self) -> int:
        return ((_bits(self.limit_reg, 31, 12) + 1) << 28) - 1

    @property
    def dst_fabric_id(self) -> int:
        return _bits(self.limit_reg, 9, 0) if self.df_rev != "DF2" else _bits(self.limit_reg, 7, 0)

    @property
    def hash_64k(self) -> bool:
        if self.df_rev == "DF4":
            return bool(_bit(self.ctl_reg, 8))
        return bool(_bit(self.ctl_reg, 20)) if self.df_rev == "DF3" else True

    @property
    def hash_2m(self) -> bool:
        if self.df_rev == "DF4":
            return bool(_bit(self.ctl_reg, 9))
        return bool(_bit(self.ctl_reg, 21)) if self.df_rev == "DF3" else True

    @property
    def hash_1g(self) -> bool:
        if self.df_rev == "DF4":
            return bool(_bit(self.ctl_reg, 10))
        return bool(_bit(self.ctl_reg, 22)) if self.df_rev == "DF3" else True


@dataclasses.dataclass
class UmcChannel:
    channel: int
    cs_bases: list[int]
    cs_bases_sec: list[int]
    cs_masks: list[int]
    cs_masks_sec: list[int]
    dimm_cfg: int = 0
    umc_cfg: int = 0

    def enabled_cs(self) -> list[int]:
        return [cs for cs, r in enumerate(self.cs_bases) if (r & 1)]

    def match_cs(self, norm_addr: int) -> list[dict[str, Any]]:
        """Match normalized channel address against UMC BaseAddr/AddrMask (bits [39:9] in reg[31:1])."""
        matches = []
        for cs in range(4):
            base_reg = self.cs_bases[cs]
            if not (base_reg & 1):
                continue
            dimm = cs >> 1
            mask_reg = self.cs_masks[dimm]
            addr_39_9 = (norm_addr >> 9) & 0x7FFFFFFF
            base_39_9 = (base_reg >> 1) & 0x7FFFFFFF
            mask_39_9 = (mask_reg >> 1) & 0x7FFFFFFF
            if (addr_39_9 & ~mask_39_9) == (base_39_9 & ~mask_39_9):
                matches.append({
                    "cs": cs,
                    "dimm": dimm,
                    "rank": cs & 1,
                    "base_norm": base_39_9 << 9,
                    "mask_norm": mask_39_9 << 9,
                })
        return matches

    def rank_select_bits(self, dimm: int = 0) -> list[int]:
        b0 = self.cs_bases[dimm * 2]
        b1 = self.cs_bases[dimm * 2 + 1]
        if not ((b0 & 1) and (b1 & 1)):
            return []
        mask_39_9 = (self.cs_masks[dimm] >> 1) & 0x7FFFFFFF
        diff = ((b0 >> 1) ^ (b1 >> 1)) & ~mask_39_9
        return [bit + 9 for bit in range(31) if (diff >> bit) & 1]


@dataclasses.dataclass
class AmdTopology:
    df_rev: str  # "DF2", "DF3", "DF4"
    dram_hole_reg: int
    maps: list[AmdDramMap]
    umcs: list[UmcChannel]
    cpu_model: str = ""

    @property
    def dram_hole_valid(self) -> bool:
        return bool(_bit(self.dram_hole_reg, 0))

    @property
    def dram_hole_base(self) -> int:
        return _bits(self.dram_hole_reg, 31, 24) << 24

    @property
    def dram_hole_size(self) -> int:
        return ((1 << 32) - self.dram_hole_base) if self.dram_hole_valid else 0

    def find_map(self, phys_addr: int) -> AmdDramMap | None:
        for m in self.maps:
            if m.valid and m.base_addr <= phys_addr <= m.limit_addr:
                return m
        return None

    def _remove_base_and_hole(self, m: AmdDramMap, addr: int) -> int:
        a = addr
        if m.legacy_hole_en and self.dram_hole_valid and a >= self.dram_hole_base:
            a -= self.dram_hole_size
        return a - m.base_addr

    def _add_base_and_hole(self, m: AmdDramMap, addr: int) -> int:
        a = addr + m.base_addr
        if m.legacy_hole_en and self.dram_hole_valid and a >= self.dram_hole_base:
            a += self.dram_hole_size
        return a

    def _channel_bit(self, m: AmdDramMap, phys_addr: int, ib: int) -> int:
        """Compute hashed channel select bit matching Linux `drivers/ras/amd/atl/dehash.c`."""
        b_intlv = _bit(phys_addr, ib)
        if m.intlv_mode == INTLV_NOHASH_2CHAN:
            return b_intlv
        if m.df_rev == "DF2":
            return b_intlv ^ _bit(phys_addr, 12) ^ _bit(phys_addr, 18) ^ _bit(phys_addr, 21) ^ _bit(phys_addr, 30)
        if m.df_rev == "DF4":
            return (
                _bit(phys_addr, 8)
                ^ _bit(phys_addr, 14)
                ^ (_bit(phys_addr, 16) & int(m.hash_64k))
                ^ (_bit(phys_addr, 21) & int(m.hash_2m))
                ^ (_bit(phys_addr, 30) & int(m.hash_1g))
            )
        # DF3 (Zen 3)
        return (
            b_intlv
            ^ _bit(phys_addr, 14)
            ^ (_bit(phys_addr, 18) & int(m.hash_64k))
            ^ (_bit(phys_addr, 23) & int(m.hash_2m))
            ^ (_bit(phys_addr, 32) & int(m.hash_1g))
        )

    def sys_to_chan_norm(self, phys_addr: int) -> tuple[AmdDramMap, int, int]:
        m = self.find_map(phys_addr)
        if m is None:
            raise ValueError(f"physical address {phys_addr:#x} not covered by any valid AMD DF DRAM map")
        if m.intlv_mode == INTLV_NONE:
            return m, m.dst_fabric_id & 1, self._remove_base_and_hole(m, phys_addr)
        ib = 8 if m.df_rev == "DF4" else m.intlv_bit_pos
        chan = self._channel_bit(m, phys_addr, ib)
        unholed = self._remove_base_and_hole(m, phys_addr)
        low_mask = (1 << ib) - 1
        norm = ((unholed >> (ib + 1)) << ib) | (unholed & low_mask)
        return m, chan, norm

    def decode(self, phys_addr: int) -> dict[str, Any]:
        m, chan, norm = self.sys_to_chan_norm(phys_addr)
        cs_info = self.umcs[chan].match_cs(norm) if chan < len(self.umcs) else []
        hit = cs_info[0] if cs_info else {"cs": None, "dimm": None, "rank": None}
        lane = phys_addr & 7
        return {
            "backend": f"amd_{self.df_rev.lower()}",
            "phys": hex(phys_addr),
            "channel": chan,
            "dimm": hit["dimm"],
            "rank": hit["rank"],
            "cs": hit["cs"],
            "norm": hex(norm),
            "byte_lane": lane,
            "ddr4_x8_chip": f"D{lane}",
            "intlv_mode": INTLV_NAMES.get(m.intlv_mode, hex(m.intlv_mode)),
        }

    def rank_gate_plan(self, target_addr: int, keep_low_mb: int = 64) -> dict[str, Any]:
        """Compute coarse `memmap=` (stock kernel) or `dram_gate=` buddy-exclusion plan for target rank."""
        m, chan, norm = self.sys_to_chan_norm(target_addr)
        matches = self.umcs[chan].match_cs(norm) if chan < len(self.umcs) else []
        if not matches:
            raise ValueError(f"no enabled UMC{chan} chip-select matches {target_addr:#x} (norm={norm:#x})")
        hit = matches[0]
        umc = self.umcs[chan]
        is_2chan = m.intlv_mode != INTLV_NONE
        ib = (8 if m.df_rev == "DF4" else m.intlv_bit_pos) if is_2chan else 0
        rank_bits = umc.rank_select_bits(hit["dimm"])

        raw_span = self._remove_base_and_hole(m, m.limit_addr) + 1
        chan_span = (raw_span >> 1) if is_2chan else raw_span
        span_bits = max(1, (chan_span - 1).bit_length())
        norm_span_mask = ((1 << span_bits) - 1) & ~0x1FF

        cmp_mask = (~hit["mask_norm"]) & norm_span_mask
        cmp_val = hit["base_norm"] & cmp_mask
        low_bit = _ctz(cmp_mask)
        phys_stride = (1 << (low_bit + (1 if is_2chan else 0))) if low_bit >= 0 else chan_span
        coarse_ok = (not is_2chan or phys_stride >= (64 << 20)) and (cmp_mask != 0)
        keep_low = keep_low_mb << 20

        coarse_ranges: list[tuple[int, int]] = []
        if coarse_ok:
            step = 1 << low_bit
            cur_start: int | None = None
            for n_off in range(0, chan_span, step):
                if (n_off & cmp_mask) == cmp_val:
                    if cur_start is None:
                        cur_start = n_off
                elif cur_start is not None:
                    p_lo = max(keep_low, self._add_base_and_hole(m, cur_start << (1 if is_2chan else 0)))
                    p_hi = self._add_base_and_hole(m, (n_off << (1 if is_2chan else 0)) - 1) + 1
                    if p_hi > p_lo:
                        coarse_ranges.append((p_lo, p_hi - p_lo))
                    cur_start = None
            if cur_start is not None:
                p_lo = max(keep_low, self._add_base_and_hole(m, cur_start << (1 if is_2chan else 0)))
                p_hi = self._add_base_and_hole(m, (chan_span << (1 if is_2chan else 0)) - 1) + 1
                if p_hi > p_lo:
                    coarse_ranges.append((p_lo, p_hi - p_lo))

        hole_hex = f"{self.dram_hole_base:#x}" if (m.legacy_hole_en and self.dram_hole_valid) else "0x0"
        dram_gate_param = f"dram_gate=mask={cmp_mask:#x},val={cmp_val:#x},intlv={ib},hole={hole_hex},min={keep_low:#x}"
        return {
            "target_addr": hex(target_addr),
            "target_channel": chan,
            "target_dimm": hit["dimm"],
            "target_rank": hit["rank"],
            "target_cs": hit["cs"],
            "single_rank_dimm": len(umc.enabled_cs()) <= 1,
            "channel_interleaving": is_2chan,
            "dual_channel_preserved": is_2chan,
            "rank_select_norm_bits": rank_bits,
            "phys_stride_bytes": phys_stride,
            "coarse_memmap_possible": bool(coarse_ok and coarse_ranges),
            "coarse_memmap_params": [f"memmap={fmt_size(sz)}${st:#x}" for st, sz in coarse_ranges],
            "dram_gate_kernel_param": dram_gate_param,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": "amd_df",
            "df_rev": self.df_rev,
            "cpu_model": self.cpu_model,
            "dram_hole_reg": self.dram_hole_reg,
            "maps": [dataclasses.asdict(m) for m in self.maps],
            "umcs": [dataclasses.asdict(u) for u in self.umcs],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> AmdTopology:
        return cls(
            df_rev=d.get("df_rev", "DF3"),
            dram_hole_reg=int(d["dram_hole_reg"]),
            maps=[AmdDramMap(**m) for m in d["maps"]],
            umcs=[UmcChannel(**u) for u in d["umcs"]],
            cpu_model=d.get("cpu_model", ""),
        )


def active_smn_blockers(
    *,
    smu_fs: Path = SMU_FS,
    proc_root: Path = Path("/proc"),
) -> list[str]:
    """Detect active userspace/driver SMN users that can race with unlocked PCI 0x60/0x64 access."""
    blockers: list[str] = []
    if smu_fs.exists():
        blockers.append(f"ryzen_smu driver loaded ({smu_fs})")
    try:
        for p in proc_root.iterdir():
            if not p.name.isdigit() or int(p.name) == os.getpid():
                continue
            try:
                cmd = (p / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            except OSError:
                continue
            if any(tok in cmd for tok in ("ryzenadj", "ryzen_smu", "zenmonitor", "zenpower", "hwwatch")):
                blockers.append(f"SMN client pid={p.name} ({cmd.strip()[:50]})")
                break
    except OSError:
        pass
    return blockers


def check_smn_safety(
    force_unsafe_smn: bool = False,
    *,
    smu_fs: Path = SMU_FS,
    proc_root: Path = Path("/proc"),
) -> None:
    if force_unsafe_smn:
        return
    blockers = active_smn_blockers(smu_fs=smu_fs, proc_root=proc_root)
    if blockers:
        raise RuntimeError(
            "refusing unlocked userspace SMN access (PCI 0000:00:00.0 0x60/0x64): "
            + "; ".join(blockers)
            + ". Stop SMN pollers / unload ryzen_smu first, or pass --force-unsafe-smn "
            "only after verifying no kernel or userspace SMN client is active."
        )


def _read_pci_u32(bdf: str, offset: int) -> int:
    with open(f"/sys/bus/pci/devices/{bdf}/config", "rb") as f:
        f.seek(offset)
        raw = f.read(4)
    if len(raw) != 4:
        raise OSError(f"short PCI read at {bdf}+{offset:#x}")
    return struct.unpack("<I", raw)[0]


def _read_smn_u32(smn_addr: int, root_bdf: str = "0000:00:00.0") -> int:
    with open(f"/sys/bus/pci/devices/{root_bdf}/config", "r+b", buffering=0) as f:
        f.seek(NB_SMN_INDEX)
        f.write(struct.pack("<I", smn_addr))
        f.seek(NB_SMN_DATA)
        raw = f.read(4)
    if len(raw) != 4:
        raise OSError(f"short SMN read at {smn_addr:#x}")
    return struct.unpack("<I", raw)[0]


def read_live_amd_topology(
    *,
    df_rev: str = "DF3",
    cpu_model: str = "",
    force_unsafe_smn: bool = False,
) -> AmdTopology:
    """Read live AMD DF2/DF3 PCI + UMC SMN registers (requires root and no active SMN conflict)."""
    if os.geteuid() != 0:
        raise PermissionError("reading AMD PCI/SMN registers requires root (sudo)")
    check_smn_safety(force_unsafe_smn=force_unsafe_smn)
    df_bdf = "0000:00:18.0"
    if not Path(f"/sys/bus/pci/devices/{df_bdf}/config").exists():
        raise FileNotFoundError(f"{df_bdf} not found: not an AMD Zen Data Fabric host")
    hole_reg = _read_pci_u32(df_bdf, DF_DRAM_HOLE_CTL)
    ctl_reg = _read_pci_u32(df_bdf, DF3_GLOBAL_CTL)
    maps = [
        AmdDramMap(
            num=i,
            base_reg=_read_pci_u32(df_bdf, DF_DRAM_BASE_0 + 8 * i),
            limit_reg=_read_pci_u32(df_bdf, DF_DRAM_LIMIT_0 + 8 * i),
            ctl_reg=ctl_reg,
            df_rev=df_rev,
        )
        for i in range(DF_NUM_MAPS)
    ]
    umcs = []
    for ch, base in enumerate(UMC_BASE):
        umcs.append(UmcChannel(
            channel=ch,
            cs_bases=[_read_smn_u32(base + UMCCH_BASE_ADDR + 4 * cs) for cs in range(4)],
            cs_bases_sec=[_read_smn_u32(base + UMCCH_BASE_ADDR_SEC + 4 * cs) for cs in range(4)],
            cs_masks=[_read_smn_u32(base + UMCCH_ADDR_MASK + 4 * d) for d in range(2)],
            cs_masks_sec=[_read_smn_u32(base + UMCCH_ADDR_MASK_SEC + 4 * d) for d in range(2)],
            dimm_cfg=_read_smn_u32(base + UMCCH_DIMM_CFG),
            umc_cfg=_read_smn_u32(base + UMCCH_UMC_CFG),
        ))
    return AmdTopology(df_rev=df_rev, dram_hole_reg=hole_reg, maps=maps, umcs=umcs, cpu_model=cpu_model)
