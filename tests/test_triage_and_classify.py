"""Tests for ramfence.triage and ramfence.classify (safety rails + empirical XOR solver)."""
from __future__ import annotations

import unittest

from ramfence.classify import classify_errors, find_empirical_xor_invariants
from ramfence.triage import classify_fault_address, triage_kernel_log


class TriageAndClassifyTests(unittest.TestCase):
    def test_triage_detects_single_bit_segfaults_memtest_and_mce(self):
        # Classic single-bit signatures (null+bit39, null+bit31, (null+bit33)-8, ptr^bit39)
        self.assertEqual(classify_fault_address(0x8000000008)["bit"], 39)
        self.assertEqual(classify_fault_address(0x8000000008)["lane"], 4)
        self.assertEqual(classify_fault_address(0x80000000)["bit"], 31)
        self.assertEqual(classify_fault_address(0x80000000)["lane"], 3)
        self.assertEqual(classify_fault_address(0x1FFFFFFF8)["bit"], 33)
        self.assertEqual(classify_fault_address(0x1FFFFFFF8)["lane"], 4)
        ptr_sig = classify_fault_address(0x7F7012345678, ip=0x555555550000, sp=0x7FF012340000)
        self.assertIsNotNone(ptr_sig)
        self.assertEqual(ptr_sig["bit"], 39)
        self.assertIsNone(classify_fault_address(0x00000018))  # ordinary NULL deref

        log = (
            "[ 100.1] worker[101]: segfault at 8000000008 ip 000055a000001000 sp 00007ff000001000 error 4 in worker\n"
            "[ 101.2] worker[102]: segfault at 7f7000001234 ip 000055a000001000 sp 00007ff000001000 error 4 in worker\n"
            "[ 102.3] worker[103]: segfault at 80000000 ip 000055a000001000 sp 00007ff000001000 error 4 in worker\n"
            "[ 103.4] worker[104]: general protection fault ip:55a000001000 sp:7ff000001000 error:0\n"
            "[   0.5]   0x0000000148b60000 - 0x0000000148b61000 pattern ffffffffffffffff\n"
            "[ 104.5] mce: [Hardware Error]: ADDR 761c60040\n"
        )
        tri = triage_kernel_log(log)
        self.assertEqual(tri["total_segfaults"], 3)
        self.assertEqual(tri["single_bit_segfaults"], 3)
        self.assertEqual(tri["gpf_count"], 1)
        self.assertEqual(tri["suspected_lanes"][0]["lane"], 4)
        self.assertEqual(tri["suspected_lanes"][0]["ddr4_x8_chip"], "D4")
        self.assertEqual(tri["early_memtest_ranges"][0]["start"], "0x148b60000")
        self.assertEqual(tri["mce_edac_ranges"][0]["start"], "0x761c60000")

    def test_classify_localized_row_damage_and_empirical_xor_solver(self):
        # Generate sticky errors across 3 localized 32K spots, all with b8 ^ b14 == 0
        recs = []
        for base, lane in ((0x148B60000, 4), (0x204C18000, 3), (0x761C60000, 7)):
            for page in range(8):
                for b8 in (0, 1):
                    # Set b14 == b8 AFTER combining page offset so b8 ^ b14 == 0 strictly!
                    off = (page << 12) | (b8 << 8)
                    phys = ((base | off | lane) & ~(1 << 14)) | (b8 << 14)
                    recs.append({"phys": hex(phys), "lane": lane, "bits": [7], "sticky": True})

        res = classify_errors(recs)
        self.assertEqual(res["verdict"], "LOCALIZED_ROW_DAMAGE")
        self.assertTrue(res["safe_to_mask"])
        self.assertEqual(len(res["clusters"]), 3)
        exprs = [inv["expr"] for inv in res["xor_invariants"]]
        self.assertIn("b8 ^ b14 == 0", exprs)
        self.assertTrue(len(find_empirical_xor_invariants([int(r["phys"], 16) for r in recs])) >= 1)

    def test_classify_refuses_transient_imc_instability(self):
        recs = [
            {"phys": hex(0x100000000 + i * 0x100000 + (i % 8)), "lane": i % 8, "bits": [i % 8], "sticky": False}
            for i in range(20)
        ]
        res = classify_errors(recs)
        self.assertEqual(res["verdict"], "IMC_OR_OC_INSTABILITY")
        self.assertFalse(res["safe_to_mask"])

    def test_classify_flags_whole_chip_and_degrading_dimm(self):
        # 20 scattered clusters all on lane 4 (Chip D4) -> WHOLE_CHIP_OR_RANK
        scattered_d4 = [
            {"phys": hex(0x100000000 + i * 0x10000000 + 4), "lane": 4, "bits": [7], "sticky": True}
            for i in range(20)
        ]
        res_chip = classify_errors(scattered_d4)
        self.assertEqual(res_chip["verdict"], "WHOLE_CHIP_OR_RANK")
        self.assertFalse(res_chip["safe_to_mask"])

        # Localized errors that keep growing across prior history -> DEGRADING_DIMM
        history = [
            {"kind": "guard", "clusters": ["0x148b60000"]},
            {"kind": "guard", "clusters": ["0x148b60000", "0x204c18000"]},
        ]
        cur = [
            {"phys": "0x148b60004", "lane": 4, "bits": [7], "sticky": True},
            {"phys": "0x204c18003", "lane": 3, "bits": [7], "sticky": True},
            {"phys": "0x761c60007", "lane": 7, "bits": [7], "sticky": True},
        ]
        res_deg = classify_errors(cur, history=history)
        self.assertEqual(res_deg["verdict"], "DEGRADING_DIMM")
        self.assertFalse(res_deg["safe_to_mask"])

    def test_classify_aggregates_coalesced_adjacent_clusters(self):
        # Two adjacent 32K windows (0x148b60000 and 0x148b68000) coalesce into one 64K cluster.
        recs = [
            {"phys": "0x148b60004", "lane": 4, "bits": [7], "sticky": True},
            {"phys": "0x148b60004", "lane": 4, "bits": [7], "sticky": True},
            {"phys": "0x148b68003", "lane": 3, "bits": [2], "sticky": True},
        ]
        res = classify_errors(recs, align=32 * 1024)
        self.assertEqual(len(res["clusters"]), 1)
        c = res["clusters"][0]
        self.assertEqual(c["start"], "0x148b60000")
        self.assertEqual(c["size"], 64 * 1024)
        self.assertEqual(c["records"], 3)
        self.assertEqual(c["unique_bytes"], 2)
        self.assertEqual(c["lanes"], [3, 4])
        self.assertEqual(c["bits"], [2, 7])


if __name__ == "__main__":
    unittest.main()
