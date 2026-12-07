"""Tests for SMBIOS, Lockdown, AMD DF2/DF3/DF4, and Intel MCHBAR topology decoders."""
from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

from ramfence.topology import infer_amd_df_rev
from ramfence.topology.amd_df import (
    INTLV_DF3_COD4_2CHAN_HASH,
    INTLV_DF4_2CHAN_HASH,
    AmdDramMap,
    AmdTopology,
    UmcChannel,
    check_smn_safety,
)
from ramfence.topology.intel_imc import IntelImcTopology
from ramfence.topology.smbios import detect_lockdown_mode, parse_dmidecode_t17


def _umc_reg(addr_39_9: int, enable: bool = False) -> int:
    return (((addr_39_9 >> 9) & 0x7FFFFFFF) << 1) | (1 if enable else 0)


class TopologyTests(unittest.TestCase):
    def test_smbios_dmidecode_and_lockdown_parsing(self):
        sample = """
Handle 0x0010, DMI type 17, 92 bytes
Memory Device
\tTotal Width: 64 bits
\tData Width: 64 bits
\tSize: 16 GB
\tLocator: DIMM_A2
\tBank Locator: P0 CHANNEL A
\tType: DDR4
\tSpeed: 3600 MT/s
\tManufacturer: G Skill Intl
\tSerial Number: 00001234
\tPart Number: F4-3600C16-16GTZN
\tRank: 2
\tConfigured Memory Speed: 3600 MT/s

Handle 0x0011, DMI type 17, 92 bytes
Memory Device
\tSize: No Module Installed
\tLocator: DIMM_A1
"""
        slots = parse_dmidecode_t17(sample)
        self.assertEqual(len(slots), 2)
        self.assertTrue(slots[0].populated)
        self.assertEqual(slots[0].locator, "DIMM_A2")
        self.assertEqual(slots[0].size_mb, 16384)
        self.assertEqual(slots[0].ranks, 2)
        self.assertFalse(slots[0].is_ecc)
        self.assertFalse(slots[1].populated)

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "lockdown"
            lp.write_text("none [integrity] confidentiality\n", encoding="utf-8")
            self.assertEqual(detect_lockdown_mode(lp), "integrity")

    def test_amd_df2_df3_df4_decode_and_rank_plan(self):
        self.assertEqual(infer_amd_df_rev(0x17, 0x71), "DF2")
        self.assertEqual(infer_amd_df_rev(0x19, 0x21), "DF3")
        self.assertEqual(infer_amd_df_rev(0x19, 0x61), "DF4")

        # DF3 (Zen 3) with all 3 hash bits enabled: Spots 1, 2, 3 all hash to chan 1.
        base_reg = 1 | (1 << 1) | (INTLV_DF3_COD4_2CHAN_HASH << 2)
        limit_reg = ((0x83FFFFFFF >> 28) << 12)
        ctl_reg = (1 << 20) | (1 << 21) | (1 << 22)
        hole_reg = (0xC0 << 24) | 1
        umc = UmcChannel(
            channel=1,
            cs_bases=[_umc_reg(0, True), _umc_reg(1 << 15, True), 0, 0],
            cs_bases_sec=[0, 0, 0, 0],
            cs_masks=[_umc_reg(((1 << 34) - 1) ^ (1 << 15)), 0],
            cs_masks_sec=[0, 0],
        )
        topo_df3 = AmdTopology(
            df_rev="DF3", dram_hole_reg=hole_reg,
            maps=[AmdDramMap(0, base_reg, limit_reg, ctl_reg, df_rev="DF3")],
            umcs=[UmcChannel(0, umc.cs_bases, umc.cs_bases_sec, umc.cs_masks, umc.cs_masks_sec), umc],
        )
        chans = {topo_df3.decode(a)["channel"] for a in (0x148B60004, 0x204C18003, 0x761C60007)}
        self.assertEqual(chans, {1})

        plan = topo_df3.rank_gate_plan(0x148B60000)
        self.assertFalse(plan["coarse_memmap_possible"])
        self.assertEqual(plan["dram_gate_kernel_param"], "dram_gate=mask=0x8000,val=0x0,intlv=8,hole=0xc0000000,min=0x4000000")

        # DF4 (Zen 4) hash check: flip bit 16 with h64k=1 flips channel!
        ctl_df4 = (1 << 8) | (1 << 9) | (1 << 10)
        topo_df4 = AmdTopology(
            df_rev="DF4", dram_hole_reg=hole_reg,
            maps=[AmdDramMap(0, 1 | (1 << 1) | (INTLV_DF4_2CHAN_HASH << 2), limit_reg, ctl_df4, df_rev="DF4")],
            umcs=[UmcChannel(0, umc.cs_bases, umc.cs_bases_sec, umc.cs_masks, umc.cs_masks_sec), umc],
        )
        c0 = topo_df4.decode(0x100000000)["channel"]
        c1 = topo_df4.decode(0x100010000)["channel"]  # bit 16 toggled
        self.assertNotEqual(c0, c1)

        # DF2 (Zen 1/2) hash check: flip bit 12 toggles channel!
        topo_df2 = AmdTopology(
            df_rev="DF2", dram_hole_reg=hole_reg,
            maps=[AmdDramMap(0, 1 | (1 << 1) | (2 << 4), limit_reg, 0, df_rev="DF2")],
            umcs=[UmcChannel(0, umc.cs_bases, umc.cs_bases_sec, umc.cs_masks, umc.cs_masks_sec), umc],
        )
        self.assertNotEqual(topo_df2.decode(0x100000000)["channel"], topo_df2.decode(0x100001000)["channel"])

    def test_amd_smn_safety_blocker(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            smu = d / "ryzen_smu_drv"
            smu.mkdir()
            proc = d / "proc"
            proc.mkdir()
            with self.assertRaises(RuntimeError):
                check_smn_safety(False, smu_fs=smu, proc_root=proc)
            check_smn_safety(True, smu_fs=smu, proc_root=proc)
            check_smn_safety(False, smu_fs=d / "missing", proc_root=proc)

    def test_intel_mchbar_decode_dual_and_asymmetric_zones(self):
        # 2 channels: ch_s_size = 16 GB (32 * 512 MB), DDR4 (type=0), ECHM=0, ch_l_map=0
        mad_inter = (0 << 0) | (0 << 3) | (0 << 4) | (32 << 12)
        # CHANNEL_HASH: enabled (bit 28), lsb=0 (bit 6), hash_mask = bits 6 and 14 -> (1<<0 | 1<<8) << 6
        ch_hash = (1 << 28) | (0 << 24) | ((1 | (1 << 8)) << 6)
        # DIMM L = 16 GB (32 * 512 MB), DIMM S = 0
        mad_dimm = [32, 32]
        topo = IntelImcTopology(
            mad_inter=mad_inter, mad_intra=[0, 0], mad_dimm=mad_dimm,
            channel_hash=ch_hash, channel_ehash=0,
            tolud=0xC0000000, touud=0x840000000, cpu_model="Intel Core i7-12700K",
        )
        d0 = topo.decode(0x100000004)  # unholed 0xC0000004 -> bit6=0, bit14=0 -> chan 0, lane 4
        d1 = topo.decode(0x100000044)  # bit6 toggled -> chan 1
        d2 = topo.decode(0x100004044)  # bit6 & bit14 both toggled -> chan 0 again!
        self.assertEqual(d0["ddr_type"], "DDR4")
        self.assertEqual(d0["byte_lane"], 4)
        self.assertEqual(d0["ddr4_x8_chip"], "D4")
        self.assertNotEqual(d0["channel"], d1["channel"])
        self.assertEqual(d0["channel"], d2["channel"])


if __name__ == "__main__":
    unittest.main()
