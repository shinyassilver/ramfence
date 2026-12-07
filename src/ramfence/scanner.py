"""RAM scanner interface: invokes native C11 `ramfence-scan` (MOVNTI/CLFLUSH) or zero-copy Python fallback."""
from __future__ import annotations

import ctypes
import json
import mmap
import os
import shutil
import struct
import subprocess
import time
from pathlib import Path
from typing import Any

from ramfence.ranges import PAGE
from ramfence.state import now_utc

_LIBC = ctypes.CDLL(None, use_errno=True)
REF_SLICE = 1 << 20
DEFAULT_CHUNK = 64 << 20
_MASK64 = (1 << 64) - 1


def find_native_scanner() -> Path | None:
    """Locate compiled `ramfence-scan` C11 binary beside the repo or on PATH."""
    repo_bin = Path(__file__).resolve().parents[2] / "bin" / "ramfence-scan"
    if repo_bin.is_file() and os.access(repo_bin, os.X_OK):
        return repo_bin
    on_path = shutil.which("ramfence-scan")
    return Path(on_path) if on_path else None


def run_native_scanner(
    binary: Path,
    *,
    gb: float = 0.0,
    keep_gb: float = 4.0,
    chunk_mb: int = 64,
    chunks: int = 0,
    rounds: int = 1,
    rapid_cycles: int = 1,
    hold_s: float = 0.0,
    mode: str = "standard",
    threads: int = 1,
    use_flush: bool = True,
    out_path: Path | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """Run native C11 scanner streaming stdout live; returns (returncode, parsed_error_records)."""
    cmd = [
        str(binary),
        "--mode", mode,
        "--threads", str(threads),
        "--gb", str(gb),
        "--keep-gb", str(keep_gb),
        "--chunk-mb", str(chunk_mb),
        "--rounds", str(rounds),
        "--rapid-cycles", str(rapid_cycles),
        "--hold", str(hold_s),
    ]
    if chunks > 0:
        cmd += ["--chunks", str(chunks)]
    if not use_flush:
        cmd.append("--no-flush")
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        cmd += ["--out", str(out_path)]

    records: list[dict[str, Any]] = []
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            print(line, end="", flush=True)
            s = line.strip()
            if s.startswith("ERROR {"):
                try:
                    records.append(json.loads(s[len("ERROR "):]))
                except json.JSONDecodeError:
                    pass
        rc = proc.wait()
    return rc, records


# --------------------------------------------------------------------------- Zero-copy Python fallback

def _vaddr(mm: mmap.mmap) -> int:
    return ctypes.addressof(ctypes.c_char.from_buffer(mm))


def _pfn(pm_fh: Any, vaddr: int) -> int:
    if pm_fh is None:
        return 0
    try:
        pm_fh.seek((vaddr // PAGE) * 8)
        raw = pm_fh.read(8)
    except OSError:
        return 0
    if len(raw) != 8:
        return 0
    v = int.from_bytes(raw, "little")
    return v & ((1 << 55) - 1) if (v >> 63) & 1 else 0


def _splitmix64(x: int) -> int:
    z = (x + 0x9E3779B97F4A7C15) & _MASK64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
    return (z ^ (z >> 31)) & _MASK64


def _pattern_byte(pos: int) -> int:
    w = _splitmix64((pos >> 3) ^ 0x52414D46454E4345)
    return (w >> ((pos & 7) * 8)) & 0xFF


def _init_mlocked_random(rnd_mm: mmap.mmap) -> None:
    for word_i in range(REF_SLICE >> 3):
        struct.pack_into("<Q", rnd_mm, word_i << 3, _splitmix64(word_i ^ 0x52414D46454E4345))


def _fill_ref(ref_mv: memoryview, byte_val: int | None, rnd_mv: memoryview, rot: int) -> None:
    if byte_val is not None:
        ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(ref_mv)), byte_val, len(ref_mv))
    else:
        r = rot % REF_SLICE
        split = REF_SLICE - r
        ref_mv[:split] = rnd_mv[r:]
        ref_mv[split:] = rnd_mv[:r]


def scan_python_zerocopy(
    *,
    gb: float = 0.0,
    keep_gb: float = 4.0,
    rounds: int = 1,
    hold_s: float = 0.0,
    rapid_cycles: int = 1,
    out_path: Path | None = None,
    chunk_count: int | None = None,
    chunk_size: int = DEFAULT_CHUNK,
) -> tuple[list[dict[str, Any]], int]:
    """Zero-copy Python fallback scanner (mlock'd chunks + mlock'd ref + register-computed SplitMix64)."""
    mem_avail_kb = 0
    try:
        for ln in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if ln.startswith("MemAvailable:"):
                mem_avail_kb = int(ln.split()[1])
                break
    except OSError:
        pass

    if chunk_count is None:
        avail = mem_avail_kb * 1024 - int(keep_gb * (1 << 30))
        want = int(gb * (1 << 30)) if gb > 0 else avail
        n_chunks = max(1, min(want, avail) // chunk_size)
    else:
        n_chunks = chunk_count

    pm_fh = None
    try:
        pm_fh = open("/proc/self/pagemap", "rb", buffering=0)  # noqa: SIM115
    except OSError:
        pass

    ref_mm = mmap.mmap(-1, REF_SLICE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    _LIBC.mlock(ctypes.c_void_p(_vaddr(ref_mm)), ctypes.c_size_t(REF_SLICE))
    ref_mv = memoryview(ref_mm)

    rnd_mm = mmap.mmap(-1, REF_SLICE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    _LIBC.mlock(ctypes.c_void_p(_vaddr(rnd_mm)), ctypes.c_size_t(REF_SLICE))
    _init_mlocked_random(rnd_mm)
    rnd_mv = memoryview(rnd_mm)

    chunks: list[mmap.mmap] = []
    mvs: list[memoryview] = []
    records: list[dict[str, Any]] = []
    ref_errors = 0
    pats: list[tuple[str, int | None]] = [("00", 0x00), ("ff", 0xFF), ("55", 0x55), ("aa", 0xAA), ("random", None)]
    slice_sz = min(REF_SLICE, chunk_size)
    cpus = sorted(os.sched_getaffinity(0))

    try:
        for _ in range(n_chunks):
            mm = mmap.mmap(-1, chunk_size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
            _LIBC.mlock(ctypes.c_void_p(_vaddr(mm)), ctypes.c_size_t(chunk_size))
            chunks.append(mm)
            mvs.append(memoryview(mm))
        print(f"{now_utc()}  ramfence-scan(python): locked {len(chunks)} x {chunk_size >> 20} MB "
              f"({len(chunks) * chunk_size / (1 << 30):.2f} GB), rounds={rounds}, rapid_cycles={rapid_cycles}",
              flush=True)

        for r in range(1, rounds + 1):
            for pname, bval in pats:
                t0 = time.time()
                pass_errs = 0
                for _cyc in range(max(1, rapid_cycles)):
                    for k, mv in enumerate(mvs):
                        rot = (k * 4099) % REF_SLICE
                        _fill_ref(ref_mv, bval, rnd_mv, rot)
                        for s_off in range(0, chunk_size, slice_sz):
                            mv[s_off:s_off + slice_sz] = ref_mv[:slice_sz]
                    if hold_s > 0:
                        time.sleep(hold_s)
                    for k, (mm, mv) in enumerate(zip(chunks, mvs)):
                        rot = (k * 4099) % REF_SLICE
                        _fill_ref(ref_mv, bval, rnd_mv, rot)
                        base = _vaddr(mm)
                        for s_off in range(0, chunk_size, slice_sz):
                            if mv[s_off:s_off + slice_sz] == ref_mv[:slice_sz]:
                                continue
                            for p_off in range(s_off, s_off + slice_sz, PAGE):
                                p_end = min(p_off + PAGE, s_off + slice_sz)
                                r_off = p_off - s_off
                                if mv[p_off:p_end] == ref_mv[r_off:r_off + (p_end - p_off)]:
                                    continue
                                for j in range(p_end - p_off):
                                    off = p_off + j
                                    got = mm[off]
                                    if got == ref_mm[r_off + j]:
                                        continue
                                    true_w = bval if bval is not None else _pattern_byte((rot + off) % REF_SLICE)
                                    if got == true_w:
                                        ref_errors += 1
                                        ref_mm[r_off + j] = true_w
                                        continue
                                    rereads = []
                                    if len(cpus) > 1:
                                        for c in (cpus[len(cpus) // 2], cpus[-1]):
                                            try:
                                                os.sched_setaffinity(0, {c})
                                            except OSError:
                                                pass
                                            rereads.append(mm[off])
                                        try:
                                            os.sched_setaffinity(0, set(cpus))
                                        except OSError:
                                            pass
                                    else:
                                        rereads = [mm[off], mm[off]]
                                    frame = _pfn(pm_fh, base + off)
                                    phys = (frame * PAGE + ((base + off) & (PAGE - 1))) if frame else None
                                    diff = got ^ true_w
                                    bits = [b for b in range(8) if (diff >> b) & 1]
                                    rec = {
                                        "at": now_utc(), "round": r, "pattern": pname, "chunk": k, "offset": off,
                                        "phys": hex(phys) if phys else None,
                                        "lane": (phys & 7) if phys is not None else (off & 7),
                                        "want": f"{true_w:02x}", "got": f"{got:02x}", "bits": bits,
                                        "stuck_to": "1" if (got & diff) and not (true_w & diff) else ("0" if (true_w & diff) and not (got & diff) else "mixed"),
                                        "reread": [f"{x:02x}" for x in rereads],
                                        "sticky": all(x == got for x in rereads),
                                    }
                                    records.append(rec)
                                    pass_errs += 1
                                    line = json.dumps(rec)
                                    print(f"  ERROR {line}", flush=True)
                                    if out_path is not None:
                                        out_path.parent.mkdir(parents=True, exist_ok=True)
                                        with open(out_path, "a", encoding="utf-8") as ef:
                                            ef.write(line + "\n")
                                            ef.flush()
                                    mm[off] = true_w
                print(f"{now_utc()}  round {r} pattern {pname:6s}: {pass_errs} bad bytes, "
                      f"ref_flips={ref_errors} ({time.time() - t0:.2f}s)", flush=True)
    finally:
        for mv in mvs:
            mv.release()
        for mm in chunks:
            mm.close()
        rnd_mv.release()
        rnd_mm.close()
        ref_mv.release()
        ref_mm.close()
        if pm_fh is not None:
            pm_fh.close()
    return records, ref_errors
