"""Unified `ramfence` CLI: triage, scan, classify, topology, plan, apply, offline, guard, status."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from ramfence import __version__
from ramfence.bootloaders import apply_bootloader, detect_bootloader, kernel_has_memtest, sh
from ramfence.classify import classify_errors
from ramfence.fencing import (
    check_iomem_coverage,
    install_systemd_guard,
    iomem_is_redacted,
    offline_pages,
    parse_dmesg_dram_gate,
    run_guard,
)
from ramfence.ranges import (
    DEFAULT_ROW_WINDOW,
    PAGE,
    build_kernel_params,
    coalesce_ranges,
    fmt_size,
    parse_range_spec,
    parse_size,
    subtract_ranges,
)
from ramfence.scanner import find_native_scanner, run_native_scanner, scan_python_zerocopy
from ramfence.state import (
    DEFAULT_HISTORY_PATH,
    DEFAULT_STATE_PATH,
    append_history,
    read_history,
    read_state,
    write_state,
)
from ramfence.topology import detect_live_topology, load_topology_json
from ramfence.triage import parse_dmesg_memtest, triage_kernel_log


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if ln:
            out.append(json.loads(ln))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="ramfence",
        description="Diagnose, attribute, classify, and safely fence bad DDR4/DDR5 RAM on Linux.",
    )
    ap.add_argument("--version", action="version", version=f"ramfence {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    # 1. triage
    p_tri = sub.add_parser("triage", help="Analyze dmesg/journalctl for bit-flip segfaults, early_memtest & MCEs")
    p_tri.add_argument("--log", type=Path, help="Read kernel log from file instead of live `dmesg`")
    p_tri.add_argument("--align", default="32K", help="Row alignment for extracted ranges (default: 32K)")

    # 2. scan
    p_sc = sub.add_parser("scan", help="Zero-copy physical RAM scan (C11 MOVNTI/CLFLUSH or Python fallback)")
    p_sc.add_argument("--mode", default="standard", choices=["quick", "standard", "stress"],
                      help="Pattern suite: quick, standard (+walk1/0, march-c), stress (+mod20, rowhammer)")
    p_sc.add_argument("--threads", type=int, default=1, help="Worker threads for C scanner (0 = all online CPUs)")
    p_sc.add_argument("--gb", type=float, default=0.0, help="GB to lock & scan (0 = all but --keep-gb)")
    p_sc.add_argument("--keep-gb", type=float, default=4.0, help="GB to leave free for OS")
    p_sc.add_argument("--rounds", type=int, default=1)
    p_sc.add_argument("--rapid-cycles", type=int, default=1)
    p_sc.add_argument("--hold", type=float, default=0.0, help="Seconds to hold each pattern before verify")
    p_sc.add_argument("--no-flush", action="store_true", help="Disable MOVNTI/CLFLUSH cache bypass (C scanner)")
    p_sc.add_argument("--python-fallback", action="store_true", help="Force Python zero-copy scanner")
    p_sc.add_argument("--out", type=Path, help="Stream JSONL error records to this file (flushed immediately)")
    p_sc.add_argument("--record-history", action="store_true", help="Append detected clusters to degradation history")

    # 3. classify
    p_cls = sub.add_parser("classify", help="Classify scan JSONL errors & advise whether masking is safe")
    p_cls.add_argument("errors_jsonl", type=Path, help="JSONL error file produced by `ramfence scan --out`")
    p_cls.add_argument("--align", default="32K", help="Cluster row alignment (default: 32K)")
    p_cls.add_argument("--topo-json", type=Path, help="Optional dumped IMC topology JSON for channel/rank breakdown")
    p_cls.add_argument("--history", type=Path, default=DEFAULT_HISTORY_PATH, help="History JSONL for degradation check")

    # 4. topology
    p_top = sub.add_parser("topology", help="Inspect CPU, Lockdown, SMBIOS DIMM slots, and AMD/Intel IMC registers")
    p_top.add_argument("--decode", nargs="*", default=[], help="Physical hex addresses to decode")
    p_top.add_argument("--from-json", type=Path, help="Load offline IMC topology JSON instead of live registers")
    p_top.add_argument("--dump-json", type=Path, help="Save live IMC registers to JSON")
    p_top.add_argument("--force-unsafe-smn", action="store_true",
                       help="Allow unlocked AMD PCI 0x60/0x64 SMN access even if ryzen_smu/hwwatch is present")

    # 5. plan
    p_pln = sub.add_parser("plan", help="Generate a safe boot-fencing plan from scan JSONL or explicit addresses")
    p_pln.add_argument("--from-scan", type=Path, help="JSONL error file from `ramfence scan --out`")
    p_pln.add_argument("--add", nargs="*", default=[], help="Hex addresses or START:SIZE ranges")
    p_pln.add_argument("--align", default="32K", help="Alignment (32K for minimal loss, 2M to avoid splitting hugepages)")
    p_pln.add_argument("--memtest", type=int, default=4, help="early_memtest passes (0..17, default 4)")
    p_pln.add_argument("--gate-rank", help="Hex address on a rank to quarantine via AMD DF/UMC rank plan")
    p_pln.add_argument("--keep-low-mb", type=int, default=64, help="Lowest N MB kept ungated for rank quarantine")
    p_pln.add_argument("--topo-json", type=Path, help="Offline topology JSON for --gate-rank")
    p_pln.add_argument("--force-unsafe-smn", action="store_true")
    p_pln.add_argument("--force", action="store_true", help="Emit plan even if classifier marks errors unsafe to mask")

    # 6. apply
    p_app = sub.add_parser("apply", help="Persist fences to /etc/ramfence/fences and configure bootloader safely")
    p_app.add_argument("--from-scan", type=Path, help="Import safe localized clusters from `ramfence scan --out`")
    p_app.add_argument("--add", nargs="*", default=[], help="Hex addresses or START:SIZE ranges to fence")
    p_app.add_argument("--remove", nargs="*", default=[], help="Hex addresses or START:SIZE ranges to remove")
    p_app.add_argument("--align", default="32K", help="Alignment (default: 32K; e.g. 4K, 32K, 2M)")
    p_app.add_argument("--memtest", type=int, default=4, help="Boot early_memtest passes (0..17, default 4)")
    p_app.add_argument("--extra", nargs="*", default=[], help="Extra validated kernel params (e.g. dram_gate=...)")
    p_app.add_argument("--bootloader", default="auto",
                       choices=["auto", "grub-debian", "grub-mkconfig", "systemd-boot", "uki-cmdline", "print"])
    p_app.add_argument("--replace", action="store_true", help="Replace existing saved fences instead of merging")
    p_app.add_argument("--force", action="store_true", help="Apply even if classifier warns against masking")
    p_app.add_argument("--no-check-memtest", action="store_true")
    p_app.add_argument("--dry-run", action="store_true", help="Show bootloader diff without modifying system")

    # 7. offline
    p_off = sub.add_parser("offline", help="Immediately offline configured/given physical pages via sysfs")
    p_off.add_argument("specs", nargs="*", help="Optional extra hex addresses/ranges (default: use /etc/ramfence/fences)")
    p_off.add_argument("--align", default="32K")
    p_off.add_argument("--hard", action="store_true", help="Use hard_offline_page instead of soft_offline_page")

    # 8. guard & install-guard
    p_grd = sub.add_parser("guard", help="Boot-time gatekeeper: verify /proc/iomem + harvest early_memtest + live offline")
    p_grd.add_argument("--mirror-dir", type=Path, help="Also write guard JSONL/latest here (e.g. remote/NAS/Drive mount)")
    p_grd.add_argument("--wait-mount", type=float, default=0.0, help="Seconds to wait for --mirror-dir")
    p_grd.add_argument("--strict", action="store_true", help="Fail non-zero if any page was not Reserved at boot")
    p_grd.add_argument("--no-offline", action="store_true")

    p_ins = sub.add_parser("install-guard", help="Install ramfence-guard.service systemd unit")
    p_ins.add_argument("--before-service", help="Make this service require ramfence-guard.service")
    p_ins.add_argument("--after-service", help="Order ramfence-guard.service after this service (e.g. mount unit)")
    p_ins.add_argument("--mirror-dir", type=Path, help="Remote/monitor directory for guard logs")
    p_ins.add_argument("--strict", action="store_true")
    p_ins.add_argument("--dry-run", action="store_true")

    # 9. lane7 (7/8th-lane single-chip isolation swap/block device planner)
    p_l7 = sub.add_parser("lane7", help="Plan 7/8th-lane single-chip DRAM swap/block recovery (kmod/ramfence_lane7.c)")
    p_l7.add_argument("--phys-base", required=True, help="Hex physical base of memmap-reserved rank (e.g. 0x100000000)")
    p_l7.add_argument("--phys-size", required=True, help="Size of reserved rank (e.g. 8G, 16G, 0x400000000)")
    p_l7.add_argument("--bad-lane", type=int, required=True, choices=range(8), help="Dead DDR4 byte lane 0..7 (e.g. 4 = Chip D4)")
    p_l7.add_argument("--compress", action="store_true", help="Enable LZ4 15-class slab compression (default: raw 87.4%%)")
    p_l7.add_argument("--logical-ratio-pct", type=int, default=150,
                      help="Advertised logical swap %% of phys-size when --compress is set (50..400, default: 150)")

    # 10. status
    sub.add_parser("status", help="Show saved fences, detected bootloader, /proc/iomem coverage (requires root) & dmesg")

    a = ap.parse_args(argv)

    if a.cmd == "triage":
        align = parse_size(a.align)
        text = a.log.read_text(encoding="utf-8", errors="replace") if a.log else sh("dmesg", timeout=30)[1]
        print(json.dumps(triage_kernel_log(text, align=align), indent=2), flush=True)
        return 0

    if a.cmd == "scan":
        native = None if a.python_fallback else find_native_scanner()
        if native is not None:
            rc, recs = run_native_scanner(
                native, gb=a.gb, keep_gb=a.keep_gb, rounds=a.rounds,
                rapid_cycles=a.rapid_cycles, hold_s=a.hold,
                mode=a.mode, threads=a.threads,
                use_flush=not a.no_flush, out_path=a.out,
            )
        else:
            recs, ref_errs = scan_python_zerocopy(
                gb=a.gb, keep_gb=a.keep_gb, rounds=a.rounds,
                rapid_cycles=a.rapid_cycles, hold_s=a.hold, out_path=a.out,
            )
            print(f"SUMMARY: {len(recs)} bad bytes, {ref_errs} reference-buffer flips", flush=True)
            rc = 1 if recs else 0
        if a.record_history and recs:
            cls = classify_errors(recs)
            append_history({"kind": "scan", "clusters": [c["start"] for c in cls["clusters"]]})
        return rc

    if a.cmd == "lane7":
        p_base = int(a.phys_base, 16)
        p_size = parse_size(a.phys_size)
        if a.compress:
            if a.logical_ratio_pct < 50 or a.logical_ratio_pct > 400:
                print(f"ERROR: --logical-ratio-pct ({a.logical_ratio_pct}) must be in 50..400",
                      file=sys.stderr, flush=True)
                return 2
            min_region = 262144  # 256 KiB slab region
            if p_size < min_region:
                print(f"ERROR: --phys-size ({p_size} B) must be at least one {min_region}-byte slab region for --compress",
                      file=sys.stderr, flush=True)
                return 2
            usable_pages = ((p_size // 4096) * a.logical_ratio_pct) // 100
            insmod_extra = f" compress=1 logical_ratio_pct={a.logical_ratio_pct}"
            modprobe_cmd = "sudo modprobe libcrc32c lz4_compress 2>/dev/null || true"
        else:
            slot_bytes = 4688  # 586 * 8 B -> 4096 B payload + 4 B CRC32C + 2 B magic
            if p_size < slot_bytes:
                print(f"ERROR: --phys-size ({p_size} B) must be at least one {slot_bytes}-byte slot",
                      file=sys.stderr, flush=True)
                return 2
            usable_pages = p_size // slot_bytes
            insmod_extra = ""
            modprobe_cmd = "sudo modprobe libcrc32c lz4_compress 2>/dev/null || true"
        usable_bytes = usable_pages * 4096
        print(json.dumps({
            "phys_base": hex(p_base),
            "phys_size": hex(p_size),
            "phys_size_human": fmt_size(p_size),
            "bad_lane": a.bad_lane,
            "isolated_chip": f"D{a.bad_lane}",
            "compress": a.compress,
            "logical_ratio_pct": a.logical_ratio_pct if a.compress else None,
            "usable_4k_pages": usable_pages,
            "usable_mib": round(usable_bytes / (1 << 20), 2),
            "efficiency_pct": round(100.0 * usable_bytes / p_size, 3),
            "boot_memmap": f"memmap={fmt_size(p_size)}${p_base:#x}",
            "bios_prerequisites": [
                "No case opening needed on AMD AM4/AM5: in BIOS go to AMD CBS -> UMC Common Options -> DDR Memory Features.",
                "Set Memory Interleaving = Disabled (separates Channel A healthy RAM from Channel B bad RAM into contiguous ranges).",
                "For dual-rank sticks, also set Chipselect Interleaving = Disabled so only the failing rank needs memmap=.",
            ],
            "commands": [
                f"sudo ramfence apply --add {p_base:#x}:{fmt_size(p_size)} --align 2M --memtest 4",
                "make -C kmod",
                modprobe_cmd,
                f"sudo insmod kmod/ramfence_lane7.ko phys_base={p_base:#x} phys_size={p_size:#x} bad_lane={a.bad_lane} verify_crc=1{insmod_extra}",
                "sudo mkswap /dev/ramfence_lane0 && sudo swapon -p 100 /dev/ramfence_lane0",
            ],
            "sysfs_stats": "/sys/block/ramfence_lane0/lane7/{reads,writes,crc_errors,used_pages,total_pages,zero_pages,compressed_pages,raw_pages,phys_used_bytes,pool_full_errors}",
            "kvm_vm_tiering": (
                "For Linux or Windows VMs under QEMU/KVM (without -mem-prealloc/mlock), enabling /dev/ramfence_lane0 "
                "as high-priority host swap gives automatic in-kernel MGLRU + EPT/NPT cold-page tiering."
            ),
        }, indent=2), flush=True)
        return 0

    if a.cmd == "classify":
        recs = _load_jsonl(a.errors_jsonl)
        topo = load_topology_json(a.topo_json) if a.topo_json else None
        hist = read_history(a.history) if a.history else []
        res = classify_errors(recs, align=parse_size(a.align), topology=topo, history=hist)
        print(json.dumps(res, indent=2), flush=True)
        return 0 if res["verdict"] in ("CLEAN", "LOCALIZED_ROW_DAMAGE") else 1

    if a.cmd == "topology":
        if a.from_json:
            topo = load_topology_json(a.from_json)
            out: dict[str, Any] = {"imc_available": True, "topology": topo.to_dict()}
        else:
            info = detect_live_topology(force_unsafe_smn=a.force_unsafe_smn)
            topo = info.pop("topology")
            out = info
            if topo is not None:
                out["topology"] = topo.to_dict()
                if a.dump_json:
                    a.dump_json.write_text(json.dumps(topo.to_dict(), indent=2) + "\n", encoding="utf-8")
        if a.decode:
            if topo is None:
                out["decoded"] = [{"phys": s, "byte_lane": int(s, 16) & 7, "note": "IMC unavailable"} for s in a.decode]
            else:
                out["decoded"] = [topo.decode(int(s, 16)) for s in a.decode]
        print(json.dumps(out, indent=2), flush=True)
        return 0

    if a.cmd == "plan":
        align = parse_size(a.align)
        ranges: list[tuple[int, int]] = []
        extra: list[str] = []
        cls_result = None
        if a.from_scan:
            recs = _load_jsonl(a.from_scan)
            topo_cls = load_topology_json(a.topo_json) if a.topo_json else None
            cls_result = classify_errors(recs, align=align, topology=topo_cls, history=read_history())
            if not cls_result["safe_to_mask"] and not a.force:
                print(json.dumps(cls_result, indent=2), flush=True)
                print(f"REFUSED: verdict={cls_result['verdict']} (pass --force to override)", file=sys.stderr, flush=True)
                return 2
            for c in cls_result["clusters"]:
                ranges.append((int(c["start"], 16), int(c["size"])))
        for spec in a.add:
            ranges.append(parse_range_spec(spec, align=align))
        rank_plan = None
        if a.gate_rank:
            topo = (load_topology_json(a.topo_json) if a.topo_json
                    else detect_live_topology(force_unsafe_smn=a.force_unsafe_smn)["topology"])
            if topo is None or not hasattr(topo, "rank_gate_plan"):
                print("ERROR: rank quarantine plan requires AMD DF/UMC topology (or --topo-json)", file=sys.stderr, flush=True)
                return 1
            rank_plan = topo.rank_gate_plan(int(a.gate_rank, 16), keep_low_mb=a.keep_low_mb)
            if rank_plan["coarse_memmap_possible"]:
                for mp in rank_plan["coarse_memmap_params"]:
                    sz_s, st_s = mp.split("=", 1)[1].split("$", 1)
                    ranges.append((int(st_s, 16), parse_size(sz_s)))
            else:
                extra.append(rank_plan["dram_gate_kernel_param"])
        params = build_kernel_params(ranges, memtest=a.memtest, extra_params=extra)
        print(json.dumps({
            "bootloader_detected": detect_bootloader(),
            "classification": cls_result,
            "rank_plan": rank_plan,
            "kernel_params": params,
        }, indent=2), flush=True)
        return 0

    if a.cmd == "apply":
        align = parse_size(a.align)
        cfg = {"ranges": [], "memtest": a.memtest, "align": align, "extra_params": []} if a.replace else read_state()
        ranges = list(cfg["ranges"])
        extra = list(cfg.get("extra_params", []))
        if a.from_scan:
            cls = classify_errors(_load_jsonl(a.from_scan), align=align, history=read_history())
            if not cls["safe_to_mask"] and not a.force:
                print(f"REFUSED: classifier verdict={cls['verdict']}: {cls['recommended_action']} (use --force to override)",
                      file=sys.stderr, flush=True)
                return 2
            for c in cls["clusters"]:
                ranges.append((int(c["start"], 16), int(c["size"])))
        for spec in a.add:
            ranges.append(parse_range_spec(spec, align=align))
        if a.remove:
            rem = [parse_range_spec(spec, align=align) for spec in a.remove]
            ranges = subtract_ranges(ranges, rem)
        for p in a.extra:
            if p not in extra:
                extra.append(p)
        if not a.dry_run and not a.no_check_memtest and a.memtest > 0 and not kernel_has_memtest():
            print(f"ERROR: running kernel ({os.uname().release}) lacks CONFIG_MEMTEST=y (pass --memtest 0 or --no-check-memtest)",
                  file=sys.stderr, flush=True)
            return 1
        new_cfg = {"ranges": coalesce_ranges(ranges), "memtest": a.memtest, "align": align, "extra_params": extra}
        params = build_kernel_params(new_cfg["ranges"], memtest=a.memtest, extra_params=extra)
        old_state = DEFAULT_STATE_PATH.read_text(encoding="utf-8") if DEFAULT_STATE_PATH.exists() else None
        if not a.dry_run:
            write_state(new_cfg)
        ok, backend, msg = apply_bootloader(
            params, bootloader=a.bootloader, state_path=DEFAULT_STATE_PATH, dry_run=a.dry_run,
        )
        if not ok and not a.dry_run:
            if old_state is None:
                DEFAULT_STATE_PATH.unlink(missing_ok=True)
            else:
                DEFAULT_STATE_PATH.write_text(old_state, encoding="utf-8")
        print(f"[{backend}] {msg}", flush=True)
        return 0 if ok else 1

    if a.cmd == "offline":
        align = parse_size(a.align)
        ranges = [parse_range_spec(s, align=align) for s in a.specs] if a.specs else list(read_state()["ranges"])
        pages = [p for s, sz in coalesce_ranges(ranges) for p in range(s, s + sz, PAGE)]
        if not pages:
            print("no bad pages configured (pass addresses or run `ramfence apply` first)", file=sys.stderr, flush=True)
            return 1
        ok_p, failed = offline_pages(pages, hard=a.hard)
        print(f"offlined {len(ok_p)}/{len(pages)} pages ({len(failed)} failed)", flush=True)
        return 0 if not failed else 1

    if a.cmd == "guard":
        rc, _ = run_guard(
            mirror_dir=a.mirror_dir, wait_mount_s=a.wait_mount,
            strict=a.strict, auto_offline=not a.no_offline,
        )
        return rc

    if a.cmd == "install-guard":
        ok, msg = install_systemd_guard(
            before_service=a.before_service, after_service=a.after_service,
            mirror_dir=a.mirror_dir, strict=a.strict, dry_run=a.dry_run,
        )
        print(msg, flush=True)
        return 0 if ok else 1

    if a.cmd == "status":
        iomem = Path("/proc/iomem").read_text(encoding="utf-8", errors="replace") if Path("/proc/iomem").exists() else ""
        if os.geteuid() != 0 or iomem_is_redacted(iomem):
            print("ERROR: `ramfence status` must run as root (sudo) — non-root /proc/iomem zeroes all addresses",
                  file=sys.stderr, flush=True)
            return 1
        cfg = read_state()
        cmdline = Path("/proc/cmdline").read_text(encoding="utf-8").strip() if Path("/proc/cmdline").exists() else "?"
        _, dmesg = sh("dmesg", timeout=30)
        cov, exp = check_iomem_coverage(cfg["ranges"], iomem)
        mt = parse_dmesg_memtest(dmesg, align=int(cfg.get("align", DEFAULT_ROW_WINDOW)))
        out = {
            "state_path": str(DEFAULT_STATE_PATH),
            "bootloader_detected": detect_bootloader(),
            "kernel_has_memtest": kernel_has_memtest(),
            "config": {
                "ranges": [f"{fmt_size(sz)}${s:#x}" for s, sz in cfg["ranges"]],
                "memtest": cfg["memtest"],
                "extra_params": cfg["extra_params"],
            },
            "cmdline": cmdline,
            "iomem_reserved_pages": len(cov),
            "iomem_exposed_pages": [hex(p) for p in exp],
            "dmesg_early_memtest_rows": [f"{fmt_size(sz)}${s:#x}" for s, sz in mt],
            "dmesg_dram_gate": parse_dmesg_dram_gate(dmesg),
        }
        print(json.dumps(out, indent=2), flush=True)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
