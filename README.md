# `ramfence`

**Diagnose, attribute, classify, and safely fence bad DDR4/DDR5 RAM on Linux.**

`ramfence` is a zero-dependency Linux toolkit (C11 scanner + Python 3.10+ CLI) for non-ECC
desktops, workstations, and home servers experiencing RAM bit flips or mystery segfaults. It
bridges the gap between finding bad cells and safely fencing them in Linux — while refusing to
mask errors that are actually unstable XMP/DOCP overclocks, IMC/voltage issues, or rapidly dying
DIMMs.

---

## Features

- **Crash-log triage (`ramfence triage`):** Parses `dmesg` / kernel logs for single-bit canonical
  pointer-flip segfaults (e.g., `segfault at 8000000008` → `NULL | bit 39` → DDR4 byte lane 4 /
  Chip `D4`), `early_memtest` ranges, and MCE/EDAC physical addresses.
- **Zero-copy, cache-bypassing multi-threaded C11 scanner (`ramfence scan`):** Locks chunks with
  `mlock()`, computes every expected 64-bit word strictly in CPU registers (SplitMix64 — **zero**
  unlocked copy/reference buffers), streams writes with `MOVNTI` and flushes cache lines with
  `CLFLUSH` so reads exercise physical DRAM, translates faults to physical addresses via
  `/proc/self/pagemap`, and re-reads on multiple CPUs to separate sticky cell damage from transient
  IMC glitches. Supports `--threads N` (`0` = all online CPUs) and three stress profiles via
  `--mode`:
  - `quick`: `00`, `ff`, `55`, `aa`, `random`
  - `standard` (default): `quick` + Walking 1s/0s + 6-phase **March C-**
  - `stress`: `standard` + **Modulo-20** + **Double-Sided Rowhammer** (`CLFLUSH` + `MFENCE`)
  Includes a zero-copy Python fallback if the C binary is not built.
- **Fault classifier & safety rails (`ramfence classify`):**
  - `LOCALIZED_ROW_DAMAGE` → safe to mask (default 32 KB row-aligned windows, or `--align 2M` to
    avoid splitting 2 MB kernel direct-map / THP hugepages).
  - `IMC_OR_OC_INSTABILITY` (low sticky ratio / multi-lane transient flips) → **refuses to mask**
    by default and advises checking XMP/DOCP, VSOC, undervolts, or cooling.
  - `WHOLE_CHIP_OR_RANK` (scattered faults on one byte lane) → advises rank quarantine, DIMM
    replacement, or recovering 87.37% of the quarantined rank via `ramfence_lane7`.
  - `DEGRADING_DIMM` (new clusters appearing across boots/scans in `/var/lib/ramfence/history.jsonl`)
    → warns to replace the stick instead of masking indefinitely.
  - Built-in **empirical XOR channel-hash solver** (e.g. discovers `b8 ^ b14 == 0` directly from
    observed error addresses even under Secure Boot Lockdown).
- **7/8th-lane single-chip isolation driver (`kmod/ramfence_lane7.c`, `ramfence lane7`):** When a
  single x8 DRAM chip (`D0..D7`) fails across an entire rank, reserve that rank with `memmap=` and
  reclaim **87.37%** of its capacity as a high-speed, zero-bad-chip-contact Linux block/swap device
  (`/dev/ramfence_lane0`). Every 4 KiB logical page is packed into `586 × 8 B = 4,688 B` of physical
  DRAM skipping `bad_lane` completely (`586 × 7 = 4,102` healthy bytes = `4,096 B` payload +
  `4 B` CRC32C + `2 B` magic), sustaining **~2.6–3.3 GiB/s per core** with inline CRC32C verification.
- **Platform topology attribution (`ramfence topology`):** Combines SMBIOS Type 17 (`dmidecode`)
  DIMM slot inventory with hardware IMC register decoders for **AMD Zen 1–5 (DF2/DF3/DF4)** (with
  SMN concurrency guard against `ryzen_smu`) and **Intel 6th–14th Gen client DDR4 (`MCHBAR`)**,
  degrading gracefully under Secure Boot / Kernel Lockdown.
- **Multi-bootloader safe fencing (`ramfence apply`):** Supports Debian/Ubuntu/Mint GRUB2
  (`\\\$` escaping), Fedora/RHEL/Arch GRUB2 (`grub2-mkconfig`), `systemd-boot` (raw `$`, no shell
  escaping), and UKI `/etc/kernel/cmdline` — with parse-back verification, e820 split caps, a
  16 MB low-memory safety floor, shell-metacharacter rejection, and atomic rollback on failure.
- **Live protection & boot guard (`ramfence offline`, `ramfence guard`, `ramfence install-guard`):**
  Immediately fences bad pages on a running kernel via `/sys/devices/system/memory/soft_offline_page`,
  and verifies `/proc/iomem` `Reserved` coverage on every boot (refusing redacted non-root views,
  harvesting new `early_memtest` hits, and optionally mirroring JSON status to a remote/NAS/Drive
  monitor directory before starting dependent services).

---

## Quick Start

### Build & Install

```bash
git clone https://github.com/shinyassilver/ramfence.git
cd ramfence
make test            # builds C11 scanner + lane7 torture binary + runs full test suite
make bench-lane7     # benchmarks scalar & AVX2 7/8th-lane packing throughput
sudo make install    # installs /usr/local/bin/ramfence-scan and `ramfence` CLI
```

### Typical Workflow

```bash
# 1. Triage existing kernel logs for single-bit pointer-flip segfaults / early_memtest / MCEs:
sudo ramfence triage

# 2. Scan RAM (zero-copy C11 MOVNTI+CLFLUSH, all CPUs, streaming JSONL as it goes):
sudo ramfence scan --mode stress --threads 0 --keep-gb 4 --rounds 2 --out /var/lib/ramfence/scan.jsonl

# 3. Classify findings and check whether masking is safe:
sudo ramfence classify /var/lib/ramfence/scan.jsonl

# 4. Inspect DIMM slots and (optionally) channel/rank topology:
sudo ramfence topology --decode 0x148b60004 0x204c18003

# 5. Preview the bootloader configuration (dry-run) and immediately soft-offline live pages:
sudo ramfence apply --from-scan /var/lib/ramfence/scan.jsonl --align 32K --memtest 4 --dry-run
sudo ramfence apply --from-scan /var/lib/ramfence/scan.jsonl --align 32K --memtest 4
sudo ramfence offline

# 6. Install the early-boot verification guard (optionally gating a critical service):
sudo ramfence install-guard --strict --before-service my-workload.service

# 7. Reboot, confirm every page is Reserved in /proc/iomem, and re-scan to verify 0 errors:
sudo reboot
sudo ramfence status
sudo ramfence scan --mode standard --threads 0 --keep-gb 4 --rounds 2
```

### Whole-Chip Isolation (`ramfence_lane7` Swap/Block Recovery)

If `ramfence classify` reports `WHOLE_CHIP_OR_RANK` (e.g., byte lane 4 / Chip `D4` failing across
a 16 GiB rank reserved at `0x100000000`), on AMD AM4/AM5 you can separate the bad channel/rank
purely in BIOS without opening the case (`AMD CBS → UMC Common Options → DDR Memory Features`:
set `Memory Interleaving = Disabled` and, for dual-rank sticks, `Chipselect Interleaving = Disabled`),
then reclaim 87.37% (~13.98 GiB) of the reserved range as high-priority RAM-backed swap (which also
gives KVM Linux/Windows VMs automatic in-kernel EPT/NPT cold-page tiering):

```bash
# Raw 87.37% mode (or add `--compress` / `compress=1 logical_ratio_pct=150` for ~150-260% effective capacity):
ramfence lane7 --phys-base 0x100000000 --phys-size 16G --bad-lane 4 --compress
make -C kmod
sudo modprobe libcrc32c lz4_compress 2>/dev/null || true   # needed when using raw insmod
sudo insmod kmod/ramfence_lane7.ko phys_base=0x100000000 phys_size=0x400000000 bad_lane=4 compress=1 logical_ratio_pct=150 verify_crc=1
sudo mkswap /dev/ramfence_lane0 && sudo swapon -p 100 /dev/ramfence_lane0
# Inspect live counters (reads, writes, crc_errors, used_pages, zero_pages, compressed_pages, phys_used_bytes):
grep . /sys/block/ramfence_lane0/lane7/*
```

---

## Documentation

- [Technical Design, Hardware Reference & Secure Boot Matrix](docs/DESIGN.md)
- [No-Case-Open Single-Chip Isolation Roadmap (`docs/ROADMAP.md`)](docs/ROADMAP.md) — Track 0
  `ramfence_lane7` hardening & LZ4 slab compression plan, AMD BIOS channel-interleaving setup,
  KVM host-swap VM tiering, and software/BIOS-only research tracks (physical case-open hardware
  options explicitly struck off).
- [Optional Linux 6.17–7.0 Buddy-Exclusion Patch (`dram-gate-buddy.patch`)](src/ramfence/kernel/README.md)
- [GitHub Actions CI Workflow Template (`docs/ci/ci.yml`)](docs/ci/ci.yml) — copy to `.github/workflows/ci.yml` to enable automated CI (including `kmod/ramfence_lane7.ko` compilation against Ubuntu 24.04 kernel headers).

## Safety Note

Masking bad RAM with `memmap=` is a pragmatic mitigation for **static, localized cell/row damage**
on non-ECC machines (e.g. while waiting on an RMA or keeping a homelab node online). If errors are
transient, span multiple lanes/channels, or keep growing across boots, **do not mask them** —
revert XMP/DOCP/undervolts or replace the failing DIMM.

## License

MIT — see [LICENSE](LICENSE).
