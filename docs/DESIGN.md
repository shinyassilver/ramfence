# `ramfence` Technical Design & Hardware Reference

## 1. Why Existing Non-ECC Linux RAM Workflows Fail

1. **Unlocked copy bugs in userland testers:** Any scanner that copies chunks into temporary
   unlocked buffers (`view = mm[0:CHUNK]`, `want = expected_chunk(...)`) can land its own
   temporary buffer on an unlocked bad page, logging random innocent physical addresses, false
   transient "read glitches", and a fake 50/50 channel split. `ramfence-scan` (`csrc/ramfence_scan.c`)
   locks every tested chunk with `mlock()`, computes every expected 64-bit word strictly in CPU
   registers (SplitMix64), streams writes with `MOVNTI` (`_mm_stream_si64` + `_mm_sfence`), and
   flushes cache lines (`_mm_clflush` + `_mm_mfence`) before verifying.
2. **Bootloader `$` escaping traps:**
   - Debian/Ubuntu/Mint GRUB2 `/etc/default/grub.d/*.cfg` is sourced inside `/bin/sh` double
     quotes, requiring `\\\$` → `\$` in `grub.cfg` → `$` on `/proc/cmdline`.
   - `systemd-boot` (`/boot/loader/entries/*.conf`) and UKI `/etc/kernel/cmdline` pass options
     directly without shell expansion and MUST receive a **raw `$`** (`memmap=32K$0x...`).
   - One wrong backslash silently drops the fence until the next crash. `ramfence apply` writes
     the right format for each bootloader, verifies the generated file, and rolls back atomically
     on failure.
3. **Silent post-boot regressions & `/proc/iomem` redaction:** Kernel or GRUB updates can drop
   exclusions, and non-root `/proc/iomem` zeroes every physical address (`00000000-00000000`).
   `ramfence status` and `ramfence guard` refuse redacted `/proc/iomem` and check every single
   fenced 4 KB page against `Reserved`/`Unusable` ranges on boot.
4. **Knowing when NOT to mask:** Masking physical addresses fixes **localized stuck rows/cells**.
   It does **not** fix XMP/DOCP instability, low VSOC/VDDQ, aggressive undervolts/Curve Optimizer,
   overheating, or a rapidly degrading DIMM. `ramfence classify` blocks `apply` by default unless
   the fault signature is sticky and localized (and tracks fault growth across boots in
   `/var/lib/ramfence/history.jsonl`).

## 2. Why Byte-Lane-Only Masking Is Impossible on x86-64

On a 64-bit non-ECC DDR4 DIMM, each x8 DRAM chip (`D0..D7`) owns one byte lane (`phys_addr & 7`).
You cannot fence only byte lane `k` (e.g. lane 4 = bits 32–39) while keeping the rest of the 4 KB
page usable in Linux:
- Hardware 8-byte x86-64 PTEs store physical frame bits 32–39 above 4 GB directly in byte 4.
- Canonical 64-bit user/kernel pointers (`0x55xx..`, `0x7fxx..`, `0xffff..`), `call`/`ret` return
  addresses, and ELF/vtable pointers span all 8 lanes.
- Variable-length x86-64 instruction fetch reads every byte sequentially.

Consequently:
- For **localized row damage** (a few damaged 32 KB row windows): fence those 32 KB (or 2 MB
  hugepage-aligned) physical windows via `memmap=`.
- For **whole-chip damage** (errors spread across gigabytes on one byte lane): Linux cannot use
  the rank as normal byte-addressable RAM, so the rank is quarantined via `memmap=` — OR reclaimed
  at **87.37% usable capacity** as a software-striped block/swap device via `ramfence_lane7`.

### 2.1 7/8th-Lane Single-Chip Isolation (`kmod/ramfence_lane7.c`)

When a single x8 DRAM chip (`bad_lane` ∈ `{0..7}`) is dead across a `memmap=`-reserved rank,
`kmod/ramfence_lane7_core.h` isolates that chip completely without losing the other 7 healthy chips:

- **Exact lock-free slot geometry:** Each 4,096-byte logical page maps to **`586` physical 8-byte
  words (`4,688` physical bytes = `293 × 16`)**:
  - `586 × 7 = 4,102` healthy bytes = **`4,096` payload bytes + `4` CRC32C bytes + `2` magic bytes (`0xA55A`)**.
  - Net usable capacity: **`4,096 / 4,688 = 87.372%`** (the theoretical 7/8 maximum is `87.500%`).
  - Zero cross-page sharing → 100% lock-free concurrent reads and writes across all CPU cores.
  - Byte `bad_lane` of every 8-byte physical word is masked out on unpack and never trusted; even
    if the dead chip returns `0x00`, `0xFF`, random noise, or bit-flips on every read, all 4,096
    logical bytes unpack bit-for-bit identically.
- **Integrity & throughput:** Inline CRC32C detects any second failing chip (e.g. an unexpected
  error on one of the 7 remaining lanes) and returns `-EIO` instead of silent corruption. In kernel
  mode, `ramfence_lane7_core.h` uses Linux's hardware-accelerated `crc32c()` (`<linux/crc32c.h>`,
  integer-only `crc32q` on x86-64 with zero FPU save/restore overhead) plus an RFC 3720 init check;
  in userspace it supports scalar and AVX2 `vpshufb` at **~2.7–3.5 GiB/s per core**.
- **Optional LZ4 15-class compressed slab (`compress=1`, `kmod/ramfence_lane7_slab.h`):**
  Compresses 4 KiB pages with Linux's `<linux/lz4.h>` (`LZ4_compress_default` / `LZ4_decompress_safe`)
  into 15 fine-grained physical size classes (`256 B .. 4,688 B`) inside recyclable 256 KiB regions,
  with a zero-byte fast path for all-zero pages, inline CRC32C verified on the compressed stream
  before decompression, allocate-before-free `ENOSPC` protection, and 100% healthy-RAM metadata
  (`~0.24%` overhead). Defaults to `logical_ratio_pct=150` (tunable `50..400`), recovering **~150–260%**
  effective capacity from a dead-chip rank.
- **Fault injection & live telemetry:** Passing `selftest_corrupt_lane=1` overwrites `bad_lane`
  with varying garbage on every write for live `fio`/`stress-ng` verification. Live counters are
  exported under `/sys/block/ramfence_lane0/lane7/{reads,writes,crc_errors,used_pages,total_pages,bad_lane,phys_base,phys_size,compress,zero_pages,compressed_pages,raw_pages,phys_used_bytes,pool_full_errors}`.
- **No-case-open AMD BIOS prerequisite & KVM VM tiering:** Because dual-channel interleaving stripes
  256-byte chunks across both channels, AMD AM4/AM5 users should disable `Memory Interleaving` (and
  `Chipselect Interleaving` for dual-rank DIMMs) under `AMD CBS → UMC Common Options → DDR Memory
  Features` so the failing channel/rank forms one contiguous `memmap=` range. Once `/dev/ramfence_lane0`
  is active as high-priority swap (`swapon -p 100`), both bare-metal apps and QEMU/KVM guests
  (Linux or Windows, via Linux MGLRU + KVM EPT/NPT `mmu_notifier`) tier cold pages transparently
  through it at ~1.5–4 µs (raw) or ~3–8 µs (LZ4) via `BLK_FEAT_SYNCHRONOUS`.
- **Instant startup:** A tiny `written_bm` bitmap (or healthy-RAM slab page table) tracks initialized
  slots (avoiding a multi-second wipe on `insmod` and supporting `REQ_OP_DISCARD`).

### 2.2 Multi-Threaded Stress Patterns (`csrc/ramfence_scan.c` v0.2)

Beyond static patterns (`00`, `ff`, `55`, `aa`, `random`), v0.2 adds multi-threaded (`--threads N`,
pthreads over `mlock()`'d chunks) DRAM fault-model passes:
- **Walking 1s / Walking 0s (`walk1`, `walk0`):** Exposes stuck-at and intra-byte bit-line
  crosstalk across all 64 bit positions.
- **6-Phase March C- (`march-c`):** Ascending and descending read/write inversions (`M0..M5`)
  targeting address-decoder faults, transition faults, and coupling faults.
- **Modulo-20 (`mod20`):** Writes an aggressive stride pattern at `i % 20 == 0` with inverted
  neighbors to trigger inter-cell capacitance coupling.
- **Double-Sided Rowhammer (`rowhammer`):** Repeatedly activates aggressor rows at `±64 KiB`
  strides using `CLFLUSH` + `MFENCE` and checks victim rows for retention disturbance.

## 3. Platform Topology & Secure Boot / Kernel Lockdown Matrix

| Capability | Root, No Lockdown | Root, `integrity` Lockdown (Secure Boot) | Non-Root |
| :--- | :---: | :---: | :---: |
| `ramfence triage` (dmesg/log file) | Yes | Yes | Log file only |
| `ramfence scan` (`mlock` + `pagemap` + `CLFLUSH`) | Yes | Yes (`CAP_SYS_ADMIN`) | No PFN (`phys: null`) |
| `ramfence classify` + Empirical XOR solver | Yes | Yes | Yes (from JSONL) |
| `ramfence apply` / `guard` / `status` (`/proc/iomem`) | Yes | Yes | Refused (redacted) |
| Live `soft_offline_page` | Yes | Yes | No |
| SMBIOS DIMM inventory (`dmidecode -t 17`) | Yes | Yes (sysfs DMI) | No |
| AMD DF2/DF3/DF4 PCI + UMC SMN decode | Yes (stop `ryzen_smu` first!) | Blocked (PCI write) | No |
| Intel `MCHBAR` `/dev/mem` decode | Yes | Blocked (`/dev/mem` EPERM) | No |

### Hardware IMC Register Sources (Verified Against Upstream Linux)

- **AMD Zen 1–5 (`src/ramfence/topology/amd_df.py`):** Matches `drivers/ras/amd/atl/dehash.c`:
  - **DF2 (Zen 1 / Zen+ / Zen 2, Family 17h):** `chan = b[intlv] ^ b12 ^ b18 ^ b21 ^ b30`
  - **DF3 (Zen 3, Vermeer / Cezanne / Milan):** `chan = b[intlv] ^ b14 ^ (b18 & h64k) ^ (b23 & h2m) ^ (b32 & h1g)`
  - **DF4 (Zen 4 / Zen 5, Raphael / Genoa):** `chan = b8 ^ b14 ^ (b16 & h64k) ^ (b21 & h2m) ^ (b30 & h1g)` (single-socket)
  - Live UMC SMN reads (`PCI 0000:00:00.0` `0x60`/`0x64`) are unlocked against the kernel's SMN
    mutex, so `ramfence` refuses live SMN reads while `ryzen_smu` or known SMN pollers are active.
- **Intel 6th–14th Gen DDR4 (`src/ramfence/topology/intel_imc.py`):** Matches
  `drivers/edac/igen6_edac.c` / `ie31200_edac.c`: `PCI 0000:00:00.0` `MCHBAR` (`0x48`), `TOLUD`
  (`0xBC`), `TOUUD` (`0xA8`), `MAD_INTER_CHANNEL` (`0x5000`), `MAD_INTRA_CH0/1`, `MAD_DIMM_CH0/1`,
  `CHANNEL_HASH` (`0x5024`), `CHANNEL_EHASH` (`0x5028`).
- **DDR5 Note:** DDR5 splits each DIMM into two independent 32-bit sub-channels (40-bit with
  on-die ECC), so per-chip byte-lane mapping differs from DDR4's 64-bit channel width (`phys & 7`),
  while scanning, classification, row-window coalescing, bootloader fencing, and boot verification
  work identically.
