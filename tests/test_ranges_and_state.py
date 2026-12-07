"""Tests for ramfence.ranges and ramfence.state."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ramfence.ranges import (
    DEFAULT_ROW_WINDOW,
    build_kernel_params,
    coalesce_ranges,
    parse_range_spec,
    subtract_ranges,
)
from ramfence.state import append_history, read_history, read_state, write_state


class RangesAndStateTests(unittest.TestCase):
    def test_parse_coalesce_subtract_and_2m_alignment(self):
        r1 = parse_range_spec("0x148b6067c", align=DEFAULT_ROW_WINDOW)
        r2 = parse_range_spec("0x148b67fff", align=DEFAULT_ROW_WINDOW)
        self.assertEqual(r1, (0x148B60000, 32 * 1024))
        self.assertEqual(r2, (0x148B60000, 32 * 1024))
        self.assertEqual(coalesce_ranges([r1, r2]), [(0x148B60000, 32 * 1024)])

        r2m = parse_range_spec("0x148b60000:32K", align=2 << 20)
        self.assertEqual(r2m, (0x148A00000, 2 << 20))

        split = subtract_ranges([(0x148B60000, 32 * 1024)], [(0x148B62000, 4096)])
        self.assertEqual(split, [(0x148B60000, 8192), (0x148B63000, 20480)])

    def test_safety_floor_e820_cap_and_param_whitelist(self):
        with self.assertRaises(ValueError):
            parse_range_spec("0x00800000")  # < 16 MB floor
        too_many = [(0x100000000 + i * 0x100000, 4096) for i in range(65)]
        with self.assertRaises(ValueError):
            build_kernel_params(too_many, memtest=4)
        for bad in ('foo";rm -rf /', "bar`id`", "a b", "baz$(id)"):
            with self.assertRaises(ValueError):
                build_kernel_params([], memtest=0, extra_params=[bad])

    def test_state_plain_text_json_compat_and_history(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            p = d / "fences"
            cfg = {
                "ranges": [(0x148B60000, 32 * 1024), (0x204C18000, 4096)],
                "memtest": 4,
                "align": 2 << 20,
                "extra_params": ["dram_gate=mask=0x8000,val=0x0,intlv=8,hole=0xc0000000,min=0x4000000"],
            }
            write_state(cfg, p)
            back = read_state(p)
            self.assertEqual(back["ranges"], cfg["ranges"])
            self.assertEqual(back["memtest"], 4)
            self.assertEqual(back["align"], 2 << 20)
            self.assertEqual(back["extra_params"], cfg["extra_params"])

            # Legacy JSON state also parses cleanly.
            jp = d / "legacy.json"
            jp.write_text(json.dumps({
                "memtest": 2,
                "align": 32768,
                "ranges": [{"start": "0x761c60000", "size": 32768}],
            }), encoding="utf-8")
            jback = read_state(jp)
            self.assertEqual(jback["ranges"], [(0x761C60000, 32768)])
            self.assertEqual(jback["memtest"], 2)

            hp = d / "history.jsonl"
            append_history({"kind": "scan", "clusters": ["0x148b60000"]}, hp)
            append_history({"kind": "guard", "clusters": ["0x148b60000"]}, hp)
            hist = read_history(hp)
            self.assertEqual(len(hist), 2)
            self.assertEqual(hist[0]["kind"], "scan")


if __name__ == "__main__":
    unittest.main()
