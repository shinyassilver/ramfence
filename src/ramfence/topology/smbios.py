"""SMBIOS Type 17 DIMM slot inventory (`dmidecode -t 17`) and Linux Lockdown detection."""
from __future__ import annotations

import dataclasses
import re
import subprocess
from pathlib import Path
from typing import Any


@dataclasses.dataclass
class DimmSlot:
    locator: str
    bank_locator: str = ""
    size_mb: int = 0
    ddr_type: str = ""
    speed_mts: int = 0
    configured_mts: int = 0
    ranks: int = 0
    data_width_bits: int = 64
    total_width_bits: int = 64
    manufacturer: str = ""
    part_number: str = ""
    serial: str = ""

    @property
    def is_ecc(self) -> bool:
        return self.total_width_bits > self.data_width_bits

    @property
    def populated(self) -> bool:
        return self.size_mb > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            **dataclasses.asdict(self),
            "is_ecc": self.is_ecc,
            "populated": self.populated,
        }


_SIZE_RE = re.compile(r"^(\d+)\s*(MB|GB|MiB|GiB)\b", re.IGNORECASE)
_INT_RE = re.compile(r"^(\d+)")


def parse_dmidecode_t17(text: str) -> list[DimmSlot]:
    """Parse `dmidecode -t 17` output into populated/empty DimmSlot records."""
    slots: list[DimmSlot] = []
    cur: dict[str, str] | None = None

    def _flush() -> None:
        if not cur or not cur.get("Locator"):
            return
        size_mb = 0
        ms = _SIZE_RE.match(cur.get("Size", ""))
        if ms:
            n = int(ms.group(1))
            unit = ms.group(2).upper()
            size_mb = n * 1024 if unit.startswith("G") else n

        def _num(key: str, default: int = 0) -> int:
            m = _INT_RE.match(cur.get(key, ""))
            return int(m.group(1)) if m else default

        slots.append(DimmSlot(
            locator=cur.get("Locator", ""),
            bank_locator=cur.get("Bank Locator", ""),
            size_mb=size_mb,
            ddr_type=cur.get("Type", ""),
            speed_mts=_num("Speed"),
            configured_mts=_num("Configured Memory Speed") or _num("Configured Clock Speed"),
            ranks=_num("Rank"),
            data_width_bits=_num("Data Width", 64),
            total_width_bits=_num("Total Width", 64),
            manufacturer=cur.get("Manufacturer", ""),
            part_number=cur.get("Part Number", ""),
            serial=cur.get("Serial Number", ""),
        ))

    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Memory Device"):
            _flush()
            cur = {}
            continue
        if cur is None or ":" not in line:
            continue
        k, _, v = line.partition(":")
        val = v.strip()
        if val.lower() in ("unknown", "not specified", "no module installed", "none", "[empty]"):
            val = ""
        cur[k.strip()] = val
    _flush()
    return slots


def read_live_dimm_slots() -> list[DimmSlot]:
    """Query SMBIOS Type 17 via `dmidecode -t 17` (returns empty list if unavailable)."""
    try:
        r = subprocess.run(["dmidecode", "-t", "17"], capture_output=True, text=True, timeout=15, check=False)
    except OSError:
        return []
    if r.returncode != 0:
        return []
    return parse_dmidecode_t17(r.stdout)


def detect_lockdown_mode(lockdown_path: Path = Path("/sys/kernel/security/lockdown")) -> str:
    """Return Linux kernel lockdown mode: 'none', 'integrity', 'confidentiality', or 'unknown'."""
    try:
        text = lockdown_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "unknown"
    m = re.search(r"\[([a-z]+)\]", text)
    return m.group(1) if m else "unknown"
