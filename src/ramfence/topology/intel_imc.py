"""Intel 6th-14th Gen client DDR4 IMC decoder (PCI 0000:00:00.0 MCHBAR).

Register offsets and bitfields match upstream Linux `drivers/edac/igen6_edac.c`
and `drivers/edac/ie31200_edac.c`:
  - PCI 0000:00:00.0: MCHBAR (0x48/0x4c), TOUUD (0xA8), TOLUD (0xBC)
  - MCHBAR + 0x5000: MAD_INTER_CHANNEL (DDR type, ECHM, ch_l_map, ch_s_size)
  - MCHBAR + 0x5004 / 0x5008: MAD_INTRA_CH0 / MAD_INTRA_CH1 (dimm_l_map)
  - MCHBAR + 0x500C / 0x5010: MAD_DIMM_CH0 / MAD_DIMM_CH1 (dimm L/S sizes, width, ranks)
  - MCHBAR + 0x5024 / 0x5028: CHANNEL_HASH / CHANNEL_EHASH (hash_mask, lsb, mode)

NOTE (Secure Boot / Kernel Lockdown):
  Reading MCHBAR MMIO from `/dev/mem` requires root AND fails with EPERM under
  Linux Kernel Lockdown (`integrity` / `confidentiality`). Callers should catch
  PermissionError and fall back cleanly to SMBIOS + empirical XOR attribution.
"""
from __future__ import annotations

import dataclasses
import mmap
import os
import struct
from typing import Any

MCHBAR_LOW_OFF = 0x48
MCHBAR_HIGH_OFF = 0x4C
TOUUD_OFF = 0xA8
TOLUD_OFF = 0xBC

IMC_BASE = 0x5000
MAD_INTER_CHANNEL_OFF = IMC_BASE + 0x00
MAD_INTRA_CH0_OFF = IMC_BASE + 0x04
MAD_INTRA_CH1_OFF = IMC_BASE + 0x08
MAD_DIMM_CH0_OFF = IMC_BASE + 0x0C
MAD_DIMM_CH1_OFF = IMC_BASE + 0x10
CHANNEL_HASH_OFF = IMC_BASE + 0x24
CHANNEL_EHASH_OFF = IMC_BASE + 0x28

DDR_TYPES = {0: "DDR4", 1: "DDR3", 2: "LPDDR3", 3: "LPDDR4", 4: "WIO2", 5: "DDR5"}


def _bits(val: int, hi: int, lo: int) -> int:
    return (val >> lo) & ((1 << (hi - lo + 1)) - 1)


def _parity(x: int) -> int:
    return bin(x).count("1") & 1


@dataclasses.dataclass
class IntelImcTopology:
    mad_inter: int
    mad_intra: list[int]
    mad_dimm: list[int]
    channel_hash: int
    channel_ehash: int
    tolud: int
    touud: int
    cpu_model: str = ""

    @property
    def ddr_type(self) -> str:
        return DDR_TYPES.get(_bits(self.mad_inter, 2, 0), "UNKNOWN")

    @property
    def echm(self) -> bool:
        return bool(_bits(self.mad_inter, 3, 3))

    @property
    def ch_l_map(self) -> int:
        return _bits(self.mad_inter, 4, 4)

    @property
    def ch_s_size(self) -> int:
        """Size of the smaller channel S (bytes), in 512 MB units."""
        return _bits(self.mad_inter, 19, 12) << 29

    @property
    def hash_reg(self) -> int:
        return self.channel_ehash if self.echm else self.channel_hash

    @property
    def hash_enabled(self) -> bool:
        return bool(_bits(self.hash_reg, 28, 28))

    @property
    def hash_mask(self) -> int:
        return _bits(self.hash_reg, 19, 6) << 6

    @property
    def hash_lsb_bit(self) -> int:
        return 6 + _bits(self.hash_reg, 26, 24)

    @property
    def tolud_addr(self) -> int:
        return self.tolud & 0xFFF00000

    def _remove_mmio_hole(self, phys_addr: int) -> int:
        if phys_addr >= (1 << 32) and self.tolud_addr:
            return phys_addr - ((1 << 32) - self.tolud_addr)
        return phys_addr

    def decode(self, phys_addr: int) -> dict[str, Any]:
        """Decode system physical address to Intel client channel, DIMM slot, and DDR4 byte lane."""
        dram_addr = self._remove_mmio_hole(phys_addr)
        dual_zone_limit = self.ch_s_size * 2

        if dual_zone_limit > 0 and dram_addr < dual_zone_limit:
            # Dual-channel interleaved Zone 0
            if self.hash_enabled and self.hash_mask:
                chan = _parity(dram_addr & self.hash_mask)
            else:
                chan = (dram_addr >> self.hash_lsb_bit) & 1
            lsb = self.hash_lsb_bit
            chan_addr = ((dram_addr >> (lsb + 1)) << lsb) | (dram_addr & ((1 << lsb) - 1))
        else:
            # Single-channel Zone 1 (maps strictly to the larger channel L)
            chan = self.ch_l_map
            chan_addr = dram_addr - self.ch_s_size

        intra = self.mad_intra[chan] if chan < len(self.mad_intra) else 0
        dimm_reg = self.mad_dimm[chan] if chan < len(self.mad_dimm) else 0
        dimm_l_map = _bits(intra, 0, 0)
        dimm_l_size = _bits(dimm_reg, 6, 0) << 29
        dimm_s_size = _bits(dimm_reg, 22, 16) << 29
        dimm = dimm_l_map if (dimm_s_size == 0 or chan_addr < dimm_l_size) else (1 - dimm_l_map)

        lane = phys_addr & 7
        return {
            "backend": "intel_mchbar",
            "phys": hex(phys_addr),
            "channel": chan,
            "dimm": dimm,
            "rank": None,
            "chan_addr": hex(chan_addr),
            "byte_lane": lane,
            "ddr4_x8_chip": f"D{lane}" if self.ddr_type == "DDR4" else f"lane_{lane}",
            "ddr_type": self.ddr_type,
        }

    def to_dict(self) -> dict[str, Any]:
        return {"backend": "intel_imc", **dataclasses.asdict(self)}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> IntelImcTopology:
        f = {k: v for k, v in d.items() if k != "backend"}
        return cls(**f)


def read_live_intel_topology(*, cpu_model: str = "") -> IntelImcTopology:
    """Read live Intel client IMC registers via PCI 0000:00:00.0 + MCHBAR `/dev/mem`."""
    if os.geteuid() != 0:
        raise PermissionError("reading Intel MCHBAR registers requires root (sudo)")
    pci_path = "/sys/bus/pci/devices/0000:00:00.0/config"
    with open(pci_path, "rb") as f:
        def _u32(off: int) -> int:
            f.seek(off)
            return struct.unpack("<I", f.read(4))[0]

        mch_lo = _u32(MCHBAR_LOW_OFF)
        mch_hi = _u32(MCHBAR_HIGH_OFF)
        tolud = _u32(TOLUD_OFF)
        touud_lo = _u32(TOUUD_OFF)
        touud_hi = _u32(TOUUD_OFF + 4)

    if not (mch_lo & 1):
        raise RuntimeError("Intel MCHBAR enable bit (bit 0) is not set on 0000:00:00.0")
    mchbar = ((mch_hi << 32) | mch_lo) & ~0x7FFF
    touud = ((touud_hi << 32) | touud_lo) & ~0xFFFFF

    try:
        fd = os.open("/dev/mem", os.O_RDONLY | os.O_SYNC)
    except PermissionError as exc:
        raise PermissionError(
            "cannot open /dev/mem to read Intel MCHBAR (likely blocked by Secure Boot / Kernel Lockdown); "
            "localized row masking and empirical XOR attribution still work without MCHBAR"
        ) from exc
    try:
        with mmap.mmap(fd, 0x8000, mmap.MAP_SHARED, mmap.PROT_READ, offset=mchbar) as mm:
            def _mmio32(off: int) -> int:
                return struct.unpack_from("<I", mm, off)[0]

            mad_inter = _mmio32(MAD_INTER_CHANNEL_OFF)
            if mad_inter == 0xFFFFFFFF:
                raise RuntimeError("Intel MCHBAR returned 0xFFFFFFFF (unsupported IMC base on this generation)")
            return IntelImcTopology(
                mad_inter=mad_inter,
                mad_intra=[_mmio32(MAD_INTRA_CH0_OFF), _mmio32(MAD_INTRA_CH1_OFF)],
                mad_dimm=[_mmio32(MAD_DIMM_CH0_OFF), _mmio32(MAD_DIMM_CH1_OFF)],
                channel_hash=_mmio32(CHANNEL_HASH_OFF),
                channel_ehash=_mmio32(CHANNEL_EHASH_OFF),
                tolud=tolud,
                touud=touud,
                cpu_model=cpu_model,
            )
    finally:
        os.close(fd)
