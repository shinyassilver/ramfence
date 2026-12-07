"""Persistent plain-text fence state (/etc/ramfence/fences) and fault growth history."""
from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import Any

from ramfence.ranges import (
    ADDR_RE,
    DEFAULT_ROW_WINDOW,
    PAGE,
    coalesce_ranges,
    fmt_size,
    parse_size,
    validate_kernel_param,
)

DEFAULT_STATE_PATH = Path("/etc/ramfence/fences")
DEFAULT_HISTORY_PATH = Path("/var/lib/ramfence/history.jsonl")


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_state_text(text: str) -> dict[str, Any]:
    """Parse `/etc/ramfence/fences` (also compatible with bare `0x...` + `memtest N` lists)."""
    ranges: list[tuple[int, int]] = []
    memtest = 0
    align = DEFAULT_ROW_WINDOW
    extra: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        w = line.split()
        if len(w) == 1 and ADDR_RE.match(w[0]):
            ranges.append((int(w[0], 16) & ~(PAGE - 1), PAGE))
        elif len(w) == 3 and w[0] == "range" and ADDR_RE.match(w[1]):
            ranges.append((int(w[1], 16) & ~(PAGE - 1), parse_size(w[2])))
        elif len(w) == 2 and w[0] == "memtest" and w[1].isdigit():
            memtest = int(w[1])
        elif len(w) == 2 and w[0] == "align":
            align = parse_size(w[1])
        elif len(w) == 2 and w[0] == "extra":
            vp = validate_kernel_param(w[1])
            if vp not in extra:
                extra.append(vp)
    return {
        "ranges": coalesce_ranges(ranges),
        "memtest": memtest,
        "align": align,
        "extra_params": extra,
    }


def format_state_text(cfg: dict[str, Any]) -> str:
    """Render state to plain-text `/etc/ramfence/fences`."""
    lines: list[str] = ["# ramfence bad-RAM fence state (managed by `ramfence`)"]
    for s, sz in coalesce_ranges(cfg.get("ranges", [])):
        if sz == PAGE:
            lines.append(f"{s:#x}")
        else:
            lines.append(f"range {s:#x} {fmt_size(sz)}")
    if int(cfg.get("memtest", 0)) > 0:
        lines.append(f"memtest {int(cfg['memtest'])}")
    if int(cfg.get("align", DEFAULT_ROW_WINDOW)) != DEFAULT_ROW_WINDOW:
        lines.append(f"align {fmt_size(int(cfg['align']))}")
    for p in cfg.get("extra_params", []):
        lines.append(f"extra {validate_kernel_param(p)}")
    return "\n".join(lines) + "\n"


def read_state(path: Path | None = None) -> dict[str, Any]:
    p = DEFAULT_STATE_PATH if path is None else path
    if not p.exists():
        return {"ranges": [], "memtest": 0, "align": DEFAULT_ROW_WINDOW, "extra_params": []}
    text = p.read_text(encoding="utf-8")
    if text.lstrip().startswith("{"):
        data = json.loads(text)
        ranges = [(int(r["start"], 16), int(r["size"])) for r in data.get("ranges", [])]
        return {
            "ranges": coalesce_ranges(ranges),
            "memtest": int(data.get("memtest", 0)),
            "align": int(data.get("align", DEFAULT_ROW_WINDOW)),
            "extra_params": list(data.get("extra_params", [])),
        }
    return parse_state_text(text)


def write_state(cfg: dict[str, Any], path: Path | None = None) -> None:
    p = DEFAULT_STATE_PATH if path is None else path
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f".{p.name}.tmp")
    tmp.write_text(format_state_text(cfg), encoding="utf-8")
    os.replace(tmp, p)


def append_history(event: dict[str, Any], path: Path | None = None) -> None:
    """Append a flushed fault/guard observation to `/var/lib/ramfence/history.jsonl`."""
    p = DEFAULT_HISTORY_PATH if path is None else path
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {"at": now_utc(), **event}
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
        f.flush()


def read_history(path: Path | None = None) -> list[dict[str, Any]]:
    p = DEFAULT_HISTORY_PATH if path is None else path
    if not p.exists():
        return []
    out: list[dict[str, Any]] = []
    for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    return out
