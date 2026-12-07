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
- For **whole-chip damage** (errors spread across gigabytes on one byte lane): the smallest
  gateable hardware unit excluding 100% of that chip is its **DRAM rank**.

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
