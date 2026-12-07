"""Live page offlining, /proc/iomem verification, boot guard, and systemd unit installation."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import time
from pathlib import Path
from typing import Any

from ramfence.bootloaders import sh
from ramfence.classify import assess_degradation
from ramfence.ranges import DEFAULT_ROW_WINDOW, PAGE, coalesce_ranges, fmt_size
from ramfence.state import (
    DEFAULT_HISTORY_PATH,
    DEFAULT_STATE_PATH,
    append_history,
    now_utc,
    read_history,
    read_state,
)
from ramfence.triage import parse_dmesg_memtest

SOFT_OFFLINE = Path("/sys/devices/system/memory/soft_offline_page")
HARD_OFFLINE = Path("/sys/devices/system/memory/hard_offline_page")
DEFAULT_GUARD_LOG = Path("/var/lib/ramfence/guard.jsonl")
DEFAULT_UNITS_DIR = Path("/etc/systemd/system")

IOMEM_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:\s*(.+?)\s*$")
DRAM_GATE_DMESG_RE = re.compile(r"\bdram_gate:\s*(.+)")


def iomem_is_redacted(iomem_text: str) -> bool:
    """Return True when /proc/iomem zeroes all addresses (non-root %pK redaction)."""
    seen = 0
    for line in iomem_text.splitlines():
        m = IOMEM_LINE_RE.match(line)
        if not m:
            continue
        seen += 1
        if int(m.group(1), 16) != 0 or int(m.group(2), 16) != 0:
            return False
    return seen > 0


def parse_iomem_reserved(iomem_text: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for line in iomem_text.splitlines():
        m = IOMEM_LINE_RE.match(line)
        if not m:
            continue
        label = m.group(3).lower()
        if "reserved" in label or "unusable" in label or "bad" in label:
            lo = int(m.group(1), 16)
            hi = int(m.group(2), 16)
            if hi >= lo and (lo != 0 or hi != 0):
                out.append((lo, hi - lo + 1))
    return coalesce_ranges(out)


def check_iomem_coverage(
    ranges: list[tuple[int, int]],
    iomem_text: str,
) -> tuple[list[int], list[int]]:
    reserved = parse_iomem_reserved(iomem_text)
    cov, exposed = [], []
    for start, size in coalesce_ranges(ranges):
        for p in range(start, start + size, PAGE):
            if any(rs <= p and p + PAGE <= rs + rsz for rs, rsz in reserved):
                cov.append(p)
            else:
                exposed.append(p)
    return cov, exposed


def parse_dmesg_dram_gate(dmesg_text: str) -> list[str]:
    return [m.group(1).strip() for ln in dmesg_text.splitlines() if (m := DRAM_GATE_DMESG_RE.search(ln))]


def offline_pages(
    pages: list[int],
    *,
    hard: bool = False,
    sysfs_path: Path | None = None,
) -> tuple[list[int], list[tuple[int, str]]]:
    """Immediately take physical 4 KB pages offline via Linux memory-failure sysfs."""
    target = sysfs_path or (HARD_OFFLINE if hard else SOFT_OFFLINE)
    ok_pages: list[int] = []
    failed: list[tuple[int, str]] = []
    for p in sorted(set(pages)):
        try:
            with open(target, "w", encoding="utf-8") as f:
                f.write(f"{p:#x}\n")
                f.flush()
            ok_pages.append(p)
            print(f"{now_utc()}  offlined {p:#x} via {target.name}", flush=True)
        except OSError as exc:
            failed.append((p, str(exc)))
            print(f"{now_utc()}  OFFLINE FAILED {p:#x} via {target.name}: {exc}", flush=True)
    return ok_pages, failed


def _write_guard_logs(
    status: dict[str, Any],
    *,
    log_path: Path,
    mirror_dir: Path | None,
    wait_mount_s: float = 0.0,
) -> bool:
    line = json.dumps(status) + "\n"
    latest_text = json.dumps(status, indent=2) + "\n"
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
        tmp_l = log_path.with_name(".guard-latest.part")
        tmp_l.write_text(latest_text, encoding="utf-8")
        os.replace(tmp_l, log_path.with_name("guard-latest.json"))
    except OSError:
        pass

    if mirror_dir is None:
        return False

    deadline = time.monotonic() + max(0.0, wait_mount_s)
    while wait_mount_s > 0 and not mirror_dir.exists() and time.monotonic() < deadline:
        time.sleep(1.0)
    try:
        mirror_dir.mkdir(parents=True, exist_ok=True)
        dst_jsonl = mirror_dir / "ramfence-guard.jsonl"
        if log_path.exists():
            tmp_j = mirror_dir / ".ramfence-guard.jsonl.part"
            shutil.copyfile(log_path, tmp_j)
            os.replace(tmp_j, dst_jsonl)
        else:
            with open(dst_jsonl, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
        tmp_cur = mirror_dir / ".ramfence-guard-latest.json.part"
        tmp_cur.write_text(latest_text, encoding="utf-8")
        os.replace(tmp_cur, mirror_dir / "ramfence-guard-latest.json")
        return True
    except OSError:
        return False


def run_guard(
    *,
    state_path: Path | None = None,
    history_path: Path | None = None,
    iomem_path: Path = Path("/proc/iomem"),
    dmesg_text: str | None = None,
    soft_offline_path: Path = SOFT_OFFLINE,
    log_path: Path = DEFAULT_GUARD_LOG,
    mirror_dir: Path | None = None,
    wait_mount_s: float = 0.0,
    strict: bool = False,
    auto_offline: bool = True,
) -> tuple[int, dict[str, Any]]:
    """Verify boot-time /proc/iomem fencing, harvest new early_memtest hits, track DIMM degradation."""
    cfg = read_state(state_path)
    if dmesg_text is None:
        _, dmesg_text = sh("dmesg", timeout=30)
    align = int(cfg.get("align", DEFAULT_ROW_WINDOW))
    memtest_hits = parse_dmesg_memtest(dmesg_text, align=align)
    existing_set = set(coalesce_ranges(cfg["ranges"]))
    combined = coalesce_ranges(cfg["ranges"] + memtest_hits)
    new_from_memtest = [r for r in combined if r not in existing_set]

    dram_gate_configured = any(p.startswith("dram_gate=") for p in cfg.get("extra_params", []))
    dram_gate_lines = parse_dmesg_dram_gate(dmesg_text)
    dram_gate_active = bool(dram_gate_lines)

    iomem_text = iomem_path.read_text(encoding="utf-8", errors="replace") if iomem_path.exists() else ""
    redacted = iomem_is_redacted(iomem_text)
    if redacted:
        reserved_pages, exposed_pages = [], []
        offlined: list[int] = []
        offline_errors: list[tuple[int, str]] = []
        unprotected: list[int] = []
        rc = 2
        reason = "cannot verify /proc/iomem: addresses are zeroed (must run as root)"
    else:
        reserved_pages, exposed_pages = check_iomem_coverage(combined, iomem_text)
        offlined = []
        offline_errors = []
        if exposed_pages and auto_offline:
            offlined, offline_errors = offline_pages(exposed_pages, hard=False, sysfs_path=soft_offline_path)
        unprotected = [p for p in exposed_pages if p not in set(offlined)]
        if unprotected:
            rc = 2
            reason = f"{len(unprotected)} bad page(s) remain unprotected after live offline"
        elif strict and exposed_pages:
            rc = 1
            reason = f"strict guard: {len(exposed_pages)} bad page(s) were not Reserved at boot"
        elif strict and dram_gate_configured and not dram_gate_active:
            rc = 1
            reason = "strict guard: dram_gate= configured but inactive in dmesg (unpatched kernel?)"
        else:
            rc = 0
            reason = "ok"

    hist_p = DEFAULT_HISTORY_PATH if history_path is None else history_path
    degradation = assess_degradation(combined, read_history(hist_p))
    if combined and not redacted:
        try:
            append_history({"kind": "guard", "clusters": [hex(s) for s, _ in combined]}, hist_p)
        except OSError:
            pass

    status = {
        "at": now_utc(),
        "host": socket.gethostname(),
        "exit_code": rc,
        "blocked": rc != 0,
        "reason": reason,
        "iomem_redacted": redacted,
        "configured_ranges": len(cfg["ranges"]),
        "memtest_new_ranges": [f"{fmt_size(sz)}${s:#x}" for s, sz in new_from_memtest],
        "reserved_pages": len(reserved_pages),
        "exposed_pages_before_offline": len(exposed_pages),
        "offlined_live_pages": len(offlined),
        "unprotected_pages": [hex(p) for p in unprotected],
        "offline_errors": [[hex(p), err] for p, err in offline_errors],
        "dram_gate_configured": dram_gate_configured,
        "dram_gate_active": dram_gate_active,
        "degradation": degradation,
    }
    status["mirror_synced"] = _write_guard_logs(
        status, log_path=log_path, mirror_dir=mirror_dir, wait_mount_s=wait_mount_s,
    )
    deg_note = " WARNING:DEGRADING_DIMM" if degradation["degrading"] else ""
    print(
        f"{status['at']}  ramfence-guard: rc={rc} reserved={len(reserved_pages)} "
        f"exposed={len(exposed_pages)} offlined={len(offlined)} unprotected={len(unprotected)} "
        f"new_memtest={len(new_from_memtest)}{deg_note} ({reason})",
        flush=True,
    )
    return rc, status


def render_systemd_guard_unit(
    *,
    ramfence_bin: str = "/usr/local/bin/ramfence",
    before_service: str | None = None,
    after_service: str | None = None,
    mirror_dir: Path | None = None,
    strict: bool = False,
) -> tuple[str, str | None]:
    """Render `ramfence-guard.service` (and optional drop-in for a dependent service)."""
    after = "local-fs.target" + (f" {after_service}" if after_service else "")
    wants = f"Wants={after_service}\n" if after_service else ""
    before = f"Before={before_service}\n" if before_service else ""
    mirror_arg = f" --mirror-dir {mirror_dir} --wait-mount 30" if mirror_dir else ""
    strict_arg = " --strict" if strict else ""
    unit = (
        "[Unit]\n"
        "Description=Verify bad RAM ranges are fenced at boot (ramfence)\n"
        f"{before}"
        "DefaultDependencies=no\n"
        f"After={after}\n"
        f"{wants}\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart={ramfence_bin} guard{strict_arg}{mirror_arg}\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    dropin = (
        "[Unit]\n"
        "Requires=ramfence-guard.service\n"
        "After=ramfence-guard.service\n"
    ) if before_service else None
    return unit, dropin


def install_systemd_guard(
    *,
    units_dir: Path = DEFAULT_UNITS_DIR,
    ramfence_bin: str | None = None,
    before_service: str | None = None,
    after_service: str | None = None,
    mirror_dir: Path | None = None,
    strict: bool = False,
    dry_run: bool = False,
) -> tuple[bool, str]:
    exe = ramfence_bin or shutil.which("ramfence") or "/usr/local/bin/ramfence"
    unit, dropin = render_systemd_guard_unit(
        ramfence_bin=exe, before_service=before_service, after_service=after_service,
        mirror_dir=mirror_dir, strict=strict,
    )
    if dry_run:
        out = f"--- ramfence-guard.service ---\n{unit}"
        if dropin and before_service:
            out += f"\n--- {before_service}.d/10-ramfence-guard.conf ---\n{dropin}"
        return True, out

    units_dir.mkdir(parents=True, exist_ok=True)
    (units_dir / "ramfence-guard.service").write_text(unit, encoding="utf-8")
    if dropin and before_service:
        d = units_dir / f"{before_service}.d"
        d.mkdir(parents=True, exist_ok=True)
        (d / "10-ramfence-guard.conf").write_text(dropin, encoding="utf-8")
    sh("systemctl", "daemon-reload", timeout=60)
    code, out = sh("systemctl", "enable", "--now", "ramfence-guard.service", timeout=60)
    return code == 0, out or "ramfence-guard.service enabled"
