"""Multi-bootloader safe kernel-parameter writers with parse-back verification & atomic rollback.

Supports:
  - `grub-debian`:   Debian/Ubuntu/Mint GRUB2 (/etc/default/grub.d/90-ramfence.cfg + update-grub, `\\$` escaping)
  - `grub-mkconfig`: Fedora/RHEL/Arch GRUB2 (/etc/default/grub.d/90-ramfence.cfg + grub2-mkconfig/grub-mkconfig)
  - `systemd-boot`:  /boot/loader/entries/*.conf `options` lines (raw `$`, NO shell escaping!)
  - `uki-cmdline`:   /etc/kernel/cmdline (raw `$`, for mkinitcpio/dracut UKI setups)
  - `print`:         Print raw kernel parameters without touching bootloader files
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ramfence.ranges import validate_kernel_param

DEFAULT_GRUB_DROPIN = Path("/etc/default/grub.d/90-ramfence.cfg")
DEFAULT_SD_BOOT_DIR = Path("/boot/loader/entries")
DEFAULT_UKI_CMDLINE = Path("/etc/kernel/cmdline")

MANAGED_PARAM_RE = re.compile(r"^(?:memmap=|memtest=|dram_gate=)")


def sh(*cmd: str, timeout: int = 300) -> tuple[int, str]:
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    return r.returncode, (r.stdout + r.stderr).strip()


def kernel_has_memtest(release: str | None = None) -> bool:
    rel = release or os.uname().release
    for candidate in (Path(f"/boot/config-{rel}"), Path("/proc/config.gz")):
        if candidate.name.endswith(".gz") and candidate.exists():
            import gzip
            try:
                with gzip.open(candidate, "rt", encoding="utf-8", errors="replace") as f:
                    return "CONFIG_MEMTEST=y" in f.read()
            except OSError:
                continue
        elif candidate.exists():
            try:
                return "CONFIG_MEMTEST=y" in candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return False


def grub_escape_param(param: str) -> str:
    r"""Escape `$` for double-quoted /bin/sh assignment in /etc/default/grub.d/*.cfg.

    /bin/sh turns `\\\$` into `\$` in grub.cfg; GRUB's boot parser turns `\$` into `$`
    on the Linux kernel command line.
    """
    vp = validate_kernel_param(param)
    return vp.replace("$", "\\\\\\$")


def grub_cfg_expected_token(param: str) -> str:
    return validate_kernel_param(param).replace("$", "\\$")


def render_grub_dropin(params: list[str], *, state_path: Path) -> str:
    escaped = " ".join(grub_escape_param(p) for p in params)
    if not escaped:
        return "# ramfence: no active exclusions\n"
    return (
        "# ramfence: bad RAM fenced at boot (do not hand-edit; managed by `ramfence`)\n"
        f"# Source state: {state_path}\n"
        f'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX {escaped}"\n'
    )


def detect_bootloader() -> str:
    """Auto-detect the active Linux bootloader."""
    if DEFAULT_SD_BOOT_DIR.is_dir() and any(DEFAULT_SD_BOOT_DIR.glob("*.conf")):
        return "systemd-boot"
    if shutil.which("update-grub") and Path("/etc/default/grub.d").is_dir():
        return "grub-debian"
    if (shutil.which("grub2-mkconfig") or shutil.which("grub-mkconfig")) and Path("/etc/default/grub").exists():
        return "grub-mkconfig"
    if DEFAULT_UKI_CMDLINE.exists():
        return "uki-cmdline"
    return "print"


def _apply_grub_common(
    params: list[str],
    *,
    state_path: Path,
    dropin_path: Path,
    grub_cfg_path: Path,
    rebuild_cmd: list[str],
    dry_run: bool,
) -> tuple[bool, str]:
    dropin_text = render_grub_dropin(params, state_path=state_path)
    if dry_run:
        return True, f"DRY RUN ({' '.join(rebuild_cmd)}):\n{dropin_text}"

    old_drop = dropin_path.read_text(encoding="utf-8") if dropin_path.exists() else None
    dropin_path.parent.mkdir(parents=True, exist_ok=True)
    dropin_path.write_text(dropin_text, encoding="utf-8")

    code, out = sh(*rebuild_cmd, timeout=300)
    grub_text = grub_cfg_path.read_text(encoding="utf-8", errors="replace") if grub_cfg_path.exists() else ""
    linux_lines = [
        ln.strip() for ln in grub_text.splitlines()
        if ln.strip().startswith(("linux ", "linux\t", "linuxefi ", "linuxefi\t")) and "vmlinuz" in ln
    ]
    expected = [grub_cfg_expected_token(p) for p in params]
    ok = code == 0 and bool(linux_lines) and all(all(tok in ln for tok in expected) for ln in linux_lines[:2])
    if not ok:
        if old_drop is None:
            dropin_path.unlink(missing_ok=True)
        else:
            dropin_path.write_text(old_drop, encoding="utf-8")
        sh(*rebuild_cmd, timeout=300)
        return False, f"GRUB update/verification failed (rolled back): {out[-400:]} | linux={linux_lines[:1]}"
    return True, f"applied to {dropin_path} & verified {grub_cfg_path} ({len(params)} params)"


def update_options_line(line: str, params: list[str]) -> str:
    """Replace ramfence-managed tokens (`memmap=`, `memtest=`, `dram_gate=`) on an options/cmdline line."""
    validated = [validate_kernel_param(p) for p in params]
    stripped = line.rstrip("\r\n")
    prefix = ""
    rest = stripped
    if stripped.startswith("options ") or stripped.startswith("options\t"):
        prefix = "options "
        rest = stripped[len("options"):].strip()
    kept = [tok for tok in rest.split() if not MANAGED_PARAM_RE.match(tok)]
    combined = kept + validated
    return (prefix + " ".join(combined)).rstrip() + "\n"


def _apply_systemd_boot(
    params: list[str],
    *,
    entries_dir: Path = DEFAULT_SD_BOOT_DIR,
    dry_run: bool = False,
) -> tuple[bool, str]:
    entries = sorted(p for p in entries_dir.glob("*.conf") if p.is_file())
    if not entries:
        return False, f"no systemd-boot entry *.conf files found in {entries_dir}"

    updated_texts: dict[Path, str] = {}
    originals: dict[Path, str] = {}
    for entry in entries:
        orig = entry.read_text(encoding="utf-8")
        originals[entry] = orig
        new_lines: list[str] = []
        found_opt = False
        for ln in orig.splitlines(keepends=True):
            if ln.lstrip().startswith(("options ", "options\t")):
                new_lines.append(update_options_line(ln, params))
                found_opt = True
            else:
                new_lines.append(ln)
        if not found_opt:
            new_lines.append(update_options_line("options ", params))
        updated_texts[entry] = "".join(new_lines)

    if dry_run:
        preview = "\n".join(f"--- {p} ---\n{txt}" for p, txt in updated_texts.items())
        return True, f"DRY RUN (systemd-boot, raw $ — no shell escaping):\n{preview}"

    try:
        for entry, text in updated_texts.items():
            tmp = entry.with_name(f".{entry.name}.tmp")
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, entry)
        # Verify every entry contains every raw param token (systemd-boot does NOT unescape `\$`).
        for entry in entries:
            opt_lines = [ln for ln in entry.read_text(encoding="utf-8").splitlines()
                         if ln.lstrip().startswith(("options ", "options\t"))]
            if not opt_lines or not all(p in opt_lines[0].split() for p in params):
                raise RuntimeError(f"verification failed for {entry}")
    except Exception as exc:
        for entry, orig in originals.items():
            entry.write_text(orig, encoding="utf-8")
        return False, f"systemd-boot update failed (rolled back): {exc}"

    return True, f"applied raw params to {len(entries)} systemd-boot entries in {entries_dir}"


def _apply_uki_cmdline(
    params: list[str],
    *,
    cmdline_path: Path = DEFAULT_UKI_CMDLINE,
    dry_run: bool = False,
) -> tuple[bool, str]:
    orig = cmdline_path.read_text(encoding="utf-8") if cmdline_path.exists() else ""
    new_text = update_options_line(orig.strip(), params)
    if dry_run:
        return True, f"DRY RUN ({cmdline_path}, raw $):\n{new_text}"
    cmdline_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cmdline_path.with_name(f".{cmdline_path.name}.tmp")
    tmp.write_text(new_text, encoding="utf-8")
    os.replace(tmp, cmdline_path)
    return True, f"updated {cmdline_path} (rebuild your UKI / initramfs to take effect)"


def apply_bootloader(
    params: list[str],
    *,
    bootloader: str = "auto",
    state_path: Path,
    dropin_path: Path = DEFAULT_GRUB_DROPIN,
    grub_cfg_path: Path | None = None,
    sd_boot_dir: Path = DEFAULT_SD_BOOT_DIR,
    uki_cmdline_path: Path = DEFAULT_UKI_CMDLINE,
    dry_run: bool = False,
) -> tuple[bool, str, str]:
    """Apply validated kernel params to the selected bootloader; returns (ok, backend_used, message)."""
    backend = detect_bootloader() if bootloader == "auto" else bootloader
    if backend == "print":
        return True, "print", f"Kernel cmdline parameters (raw, unescaped):\n  {' '.join(params)}"
    if backend == "grub-debian":
        cfg_p = grub_cfg_path or Path("/boot/grub/grub.cfg")
        ok, msg = _apply_grub_common(
            params, state_path=state_path, dropin_path=dropin_path,
            grub_cfg_path=cfg_p, rebuild_cmd=["update-grub"], dry_run=dry_run,
        )
        return ok, backend, msg
    if backend == "grub-mkconfig":
        mk = shutil.which("grub2-mkconfig") or shutil.which("grub-mkconfig") or "grub-mkconfig"
        cfg_p = grub_cfg_path or (Path("/boot/grub2/grub.cfg") if Path("/boot/grub2").is_dir() else Path("/boot/grub/grub.cfg"))
        ok, msg = _apply_grub_common(
            params, state_path=state_path, dropin_path=dropin_path,
            grub_cfg_path=cfg_p, rebuild_cmd=[mk, "-o", str(cfg_p)], dry_run=dry_run,
        )
        return ok, backend, msg
    if backend == "systemd-boot":
        ok, msg = _apply_systemd_boot(params, entries_dir=sd_boot_dir, dry_run=dry_run)
        return ok, backend, msg
    if backend == "uki-cmdline":
        ok, msg = _apply_uki_cmdline(params, cmdline_path=uki_cmdline_path, dry_run=dry_run)
        return ok, backend, msg
    return False, backend, f"unknown bootloader backend: {backend!r}"
