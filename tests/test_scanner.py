"""Tests for native C11 scanner, zero-copy Python fallback, and end-to-end CLI flow."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from ramfence import cli, scanner


class ScannerAndCliTests(unittest.TestCase):
    def test_native_c_scanner_self_test_and_clean_scan(self):
        binary = scanner.find_native_scanner()
        if binary is None:
            self.skipTest("bin/ramfence-scan not built (run `make scanner`)")
        r = subprocess.run([str(binary), "--self-test"], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("ALL PASS", r.stdout)

        with tempfile.TemporaryDirectory() as td:
            out_p = Path(td) / "scan.jsonl"
            rc, recs = scanner.run_native_scanner(
                binary, chunks=2, chunk_mb=2, rounds=1, rapid_cycles=1,
                mode="stress", threads=2, out_path=out_p,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(recs, [])

    def test_lane7_torture_binary_and_cli_planner(self):
        lane7_bin = Path(__file__).resolve().parents[1] / "bin" / "ramfence-lane7-test"
        if lane7_bin.is_file():
            r = subprocess.run([str(lane7_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertIn("ALL PASS", r.stdout)

        lane7_lz4_bin = Path(__file__).resolve().parents[1] / "bin" / "ramfence-lane7-lz4-test"
        if lane7_lz4_bin.is_file():
            r2 = subprocess.run([str(lane7_lz4_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(r2.returncode, 0, msg=r2.stdout + r2.stderr)
            self.assertIn("ALL PASS", r2.stdout)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["lane7", "--phys-base", "0x100000000", "--phys-size", "16G", "--bad-lane", "4"])
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertEqual(plan["isolated_chip"], "D4")
        self.assertFalse(plan["compress"])
        self.assertEqual(plan["usable_4k_pages"], (16 << 30) // 4688)
        self.assertAlmostEqual(plan["efficiency_pct"], 87.372, places=2)
        self.assertIn("memmap=16G$0x100000000", plan["boot_memmap"])
        self.assertTrue(any("bad_lane=4" in c for c in plan["commands"]))
        self.assertTrue(any("Memory Interleaving" in b for b in plan["bios_prerequisites"]))
        self.assertIn("/sys/block/ramfence_lane0/lane7/", plan["sysfs_stats"])
        self.assertIn("KVM", plan["kvm_vm_tiering"])

        # Compressed LZ4 15-class slab planner mode (default 150% -> 24 GiB on 16 GiB bad rank)
        buf_c = io.StringIO()
        with contextlib.redirect_stdout(buf_c):
            rc_c = cli.main(["lane7", "--phys-base", "0x100000000", "--phys-size", "16G", "--bad-lane", "4", "--compress"])
        self.assertEqual(rc_c, 0)
        plan_c = json.loads(buf_c.getvalue())
        self.assertTrue(plan_c["compress"])
        self.assertEqual(plan_c["logical_ratio_pct"], 150)
        self.assertAlmostEqual(plan_c["efficiency_pct"], 150.0, places=2)
        self.assertTrue(any("compress=1 logical_ratio_pct=150" in c for c in plan_c["commands"]))

        # Reject phys-size smaller than one 4688-byte physical slot or invalid ratio
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_small = cli.main(["lane7", "--phys-base", "0x100000000", "--phys-size", "4K", "--bad-lane", "4"])
        self.assertEqual(rc_small, 2)
        with contextlib.redirect_stderr(err_buf):
            rc_ratio = cli.main(["lane7", "--phys-base", "0x100000000", "--phys-size", "16G", "--bad-lane", "4", "--compress", "--logical-ratio-pct", "999"])
        self.assertEqual(rc_ratio, 2)

    def test_python_zerocopy_clean_and_random_ref_flip_isolation(self):
        recs, ref_errs = scanner.scan_python_zerocopy(
            rounds=1, hold_s=0.0, rapid_cycles=1, chunk_count=2, chunk_size=2 << 20,
        )
        self.assertEqual((len(recs), ref_errs), (0, 0))

        # Flip 1 byte in ref_mv during the random pattern verify pass; register _pattern_byte catches it!
        real_fill = scanner._fill_ref
        calls = {"n": 0}

        def hook(ref_mv, bval, rnd_mv, rot):
            real_fill(ref_mv, bval, rnd_mv, rot)
            if bval is None:
                calls["n"] += 1
                if calls["n"] == 3:
                    ref_mv[512] ^= 0x80

        with unittest.mock.patch.object(scanner, "_fill_ref", side_effect=hook):
            recs2, ref_errs2 = scanner.scan_python_zerocopy(
                rounds=1, hold_s=0.0, rapid_cycles=1, chunk_count=2, chunk_size=2 << 20,
            )
        self.assertEqual(len(recs2), 0)
        self.assertEqual(ref_errs2, 1)

    def test_cli_end_to_end_classify_plan_and_apply_refuses_unstable_oc(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # 1. Localized scan JSONL -> plan + apply --dry-run succeed!
            good_jsonl = d / "good.jsonl"
            good_jsonl.write_text(
                "\n".join(json.dumps({"phys": hex(0x148B60004 + i * 4096), "lane": 4, "bits": [7], "sticky": True})
                          for i in range(4)) + "\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["plan", "--from-scan", str(good_jsonl), "--align", "32K", "--memtest", "4"])
            self.assertEqual(rc, 0)
            plan = json.loads(buf.getvalue())
            self.assertIn("memmap=32K$0x148b60000", plan["kernel_params"])

            buf2 = io.StringIO()
            with unittest.mock.patch("ramfence.cli.DEFAULT_STATE_PATH", d / "fences"):
                with contextlib.redirect_stdout(buf2):
                    rc_app = cli.main([
                        "apply", "--from-scan", str(good_jsonl), "--bootloader", "print", "--dry-run",
                    ])
            self.assertEqual(rc_app, 0)
            self.assertIn("memmap=32K$0x148b60000", buf2.getvalue())

            # 2. Transient multi-lane OC instability -> plan/apply REFUSE with exit 2 unless --force!
            bad_jsonl = d / "unstable.jsonl"
            bad_jsonl.write_text(
                "\n".join(json.dumps({"phys": hex(0x100000000 + i * 0x100000 + (i % 8)), "lane": i % 8,
                                      "bits": [1], "sticky": False}) for i in range(12)) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(cli.main(["plan", "--from-scan", str(bad_jsonl)]), 2)
            with unittest.mock.patch("ramfence.cli.DEFAULT_STATE_PATH", d / "fences"):
                self.assertEqual(cli.main(["apply", "--from-scan", str(bad_jsonl), "--bootloader", "print", "--dry-run"]), 2)


if __name__ == "__main__":
    unittest.main()
