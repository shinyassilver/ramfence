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
- **Zero-copy, cache-bypassing C11 scanner (`ramfence scan`):** Locks chunks with `mlock()`,
  computes every expected 64-bit word strictly in CPU registers (SplitMix64 — **zero** unlocked
  copy/reference buffers), streams writes with `MOVNTI` and flushes cache lines with `CLFLUSH` so
  reads exercise physical DRAM, translates faults to physical addresses via `/proc/self/pagemap`,
  and re-reads on multiple CPUs to separate sticky cell damage from transient IMC glitches.
  Includes a zero-copy Python fallback if the C binary is not built.
- **Fault classifier & safety rails (`ramfence classify`):**
  - `LOCALIZED_ROW_DAMAGE` → safe to mask (default 32 KB row-aligned windows, or `--align 2M` to
    avoid splitting 2 MB kernel direct-map / THP hugepages).
  - `IMC_OR_OC_INSTABILITY` (low sticky ratio / multi-lane transient flips) → **refuses to mask**
    by default and advises checking XMP/DOCP, VSOC, undervolts, or cooling.
  - `WHOLE_CHIP_OR_RANK` (scattered faults on one byte lane) → advises rank quarantine or DIMM
    replacement.
  - `DEGRADING_DIMM` (new clusters appearing across boots/scans in `/var/lib/ramfence/history.jsonl`)
    → warns to replace the stick instead of masking indefinitely.
  - Built-in **empirical XOR channel-hash solver** (e.g. discovers `b8 ^ b14 == 0` directly from
    observed error addresses even under Secure Boot Lockdown).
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
git clone <your-repo-url> ramfence
cd ramfence
make test            # builds C11 scanner (bin/ramfence-scan) + runs full test suite
sudo make install    # installs /usr/local/bin/ramfence-scan and `ramfence` CLI
```

### Typical Workflow

```bash
# 1. Triage existing kernel logs for single-bit pointer-flip segfaults / early_memtest / MCEs:
sudo ramfence triage

# 2. Scan RAM (zero-copy C11 MOVNTI+CLFLUSH, leaving 4 GB free, streaming JSONL as it goes):
sudo ramfence scan --keep-gb 4 --rounds 2 --rapid-cycles 2 --out /var/lib/ramfence/scan.jsonl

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
sudo ramfence scan --keep-gb 4 --rounds 2 --rapid-cycles 4
```

---

## Documentation

- [Technical Design, Hardware Reference & Secure Boot Matrix](docs/DESIGN.md)
- [Optional Linux 6.17–7.0 Buddy-Exclusion Patch (`dram-gate-buddy.patch`)](src/ramfence/kernel/README.md)

## Safety Note

Masking bad RAM with `memmap=` is a pragmatic mitigation for **static, localized cell/row damage**
on non-ECC machines (e.g. while waiting on an RMA or keeping a homelab node online). If errors are
transient, span multiple lanes/channels, or keep growing across boots, **do not mask them** —
revert XMP/DOCP/undervolts or replace the failing DIMM.

## License

MIT — see [LICENSE](LICENSE).
