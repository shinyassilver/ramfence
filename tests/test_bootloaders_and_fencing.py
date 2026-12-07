"""Tests for multi-bootloader safe writers, /proc/iomem redaction, guard, and systemd unit."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from ramfence.bootloaders import apply_bootloader, grub_cfg_expected_token, render_grub_dropin
from ramfence.fencing import (
    install_systemd_guard,
    iomem_is_redacted,
    run_guard,
)
from ramfence.ranges import build_kernel_params
from ramfence.state import write_state


class BootloadersAndFencingTests(unittest.TestCase):
    def test_grub_debian_escaping_and_atomic_rollback(self):
        params = build_kernel_params([(0x148B60000, 32 * 1024)], memtest=4)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_p = d / "fences"
            drop_p = d / "90-ramfence.cfg"
            grub_p = d / "grub.cfg"

            # Verify real /bin/sh evaluation produces single backslash `\$` for grub.cfg!
            drop_p.write_text(render_grub_dropin(params, state_path=state_p), encoding="utf-8")
            ev = subprocess.check_output(
                ["/bin/sh", "-c", f'GRUB_CMDLINE_LINUX="quiet"; . "{drop_p}"; printf "%s" "$GRUB_CMDLINE_LINUX"'],
                text=True,
            )
            self.assertIn(grub_cfg_expected_token("memmap=32K$0x148b60000"), ev)

            def fake_ok(*_cmd, **_kw):
                raw = subprocess.check_output(
                    ["/bin/sh", "-c", f'GRUB_CMDLINE_LINUX=""; . "{drop_p}"; printf "%s" "$GRUB_CMDLINE_LINUX"'],
                    text=True,
                )
                grub_p.write_text(f"linux /boot/vmlinuz-6.17 root=/dev/nvme0n1p2 {raw}\n", encoding="utf-8")
                return 0, "ok"

            with unittest.mock.patch("ramfence.bootloaders.sh", side_effect=fake_ok):
                ok, backend, _ = apply_bootloader(
                    params, bootloader="grub-debian", state_path=state_p, dropin_path=drop_p, grub_cfg_path=grub_p,
                )
                self.assertTrue(ok)
                self.assertEqual(backend, "grub-debian")

            # Now simulate failed update-grub -> must roll back drop-in to prior content!
            prev_drop = drop_p.read_text(encoding="utf-8")
            with unittest.mock.patch("ramfence.bootloaders.sh", return_value=(1, "syntax error")):
                ok2, _, _ = apply_bootloader(
                    build_kernel_params([(0x761C60000, 32 * 1024)], memtest=4),
                    bootloader="grub-debian", state_path=state_p, dropin_path=drop_p, grub_cfg_path=grub_p,
                )
                self.assertFalse(ok2)
                self.assertEqual(drop_p.read_text(encoding="utf-8"), prev_drop)

    def test_systemd_boot_and_uki_use_raw_dollar_and_replace_old_memmap(self):
        params = build_kernel_params([(0x148B60000, 32 * 1024)], memtest=4)
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            entries = d / "entries"
            entries.mkdir()
            e1 = entries / "arch.conf"
            e1.write_text(
                "title Arch Linux\nlinux /vmlinuz-linux\n"
                "options root=UUID=1234 rw memmap=4K$0x99999000 memtest=1 quiet\n",
                encoding="utf-8",
            )
            ok, backend, _ = apply_bootloader(
                params, bootloader="systemd-boot", state_path=d / "fences", sd_boot_dir=entries,
            )
            self.assertTrue(ok)
            self.assertEqual(backend, "systemd-boot")
            text = e1.read_text(encoding="utf-8")
            # Raw `$` (NO backslash!) and old memmap/memtest cleanly replaced while preserving root/rw/quiet!
            self.assertIn("memmap=32K$0x148b60000", text)
            self.assertNotIn("\\$", text)
            self.assertNotIn("0x99999000", text)
            self.assertIn("root=UUID=1234 rw quiet", text)

            uki = d / "cmdline"
            uki.write_text("root=PARTUUID=abcd memtest=2 quiet\n", encoding="utf-8")
            ok_u, _, _ = apply_bootloader(
                params, bootloader="uki-cmdline", state_path=d / "fences", uki_cmdline_path=uki,
            )
            self.assertTrue(ok_u)
            utxt = uki.read_text(encoding="utf-8")
            self.assertIn("memmap=32K$0x148b60000", utxt)
            self.assertNotIn("\\$", utxt)
            self.assertIn("memtest=4", utxt)

    def test_guard_mirroring_redacted_iomem_and_systemd_unit(self):
        self.assertTrue(iomem_is_redacted("00000000-00000000 : System RAM\n"))
        self.assertFalse(iomem_is_redacted("148b60000-148b67fff : Reserved\n"))

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            state_p = d / "fences"
            hist_p = d / "history.jsonl"
            iomem_p = d / "iomem"
            log_p = d / "guard.jsonl"
            mirror = d / "remote-monitor"
            write_state({"ranges": [(0x148B60000, 32 * 1024)], "memtest": 4, "align": 32768, "extra_params": []},
                        state_p)
            iomem_p.write_text("148b60000-148b67fff : Reserved\n", encoding="utf-8")

            rc, st = run_guard(
                state_path=state_p, history_path=hist_p, iomem_path=iomem_p,
                dmesg_text="", log_path=log_p, mirror_dir=mirror, strict=True, auto_offline=False,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(st["reserved_pages"], 8)
            self.assertTrue(st["mirror_synced"])
            latest = json.loads((mirror / "ramfence-guard-latest.json").read_text(encoding="utf-8"))
            self.assertEqual(latest["exit_code"], 0)

            # Redacted /proc/iomem fails with rc=2 and mirrors failure!
            iomem_p.write_text("00000000-00000000 : Reserved\n", encoding="utf-8")
            rc2, st2 = run_guard(
                state_path=state_p, history_path=hist_p, iomem_path=iomem_p,
                dmesg_text="", log_path=log_p, mirror_dir=mirror, strict=True, auto_offline=False,
            )
            self.assertEqual(rc2, 2)
            self.assertTrue(st2["iomem_redacted"])

        ok_u, unit_txt = install_systemd_guard(
            before_service="my-worker.service", after_service="remote-fs.target",
            mirror_dir=Path("/mnt/monitor"), strict=True, dry_run=True,
        )
        self.assertTrue(ok_u)
        self.assertIn("Before=my-worker.service", unit_txt)
        self.assertIn("After=local-fs.target remote-fs.target", unit_txt)
        self.assertIn("Requires=ramfence-guard.service", unit_txt)
        self.assertIn("--mirror-dir /mnt/monitor", unit_txt)


if __name__ == "__main__":
    unittest.main()
