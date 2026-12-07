# `ramfence` Prototyping & Research Checklist: No-Case-Open Single-Chip Isolation

This roadmap tracks **near-term hardening** of `ramfence` and **software / BIOS-only architectures**
for isolating a single dead x8 DRAM chip (`D0..D7`) on AMD AM4/AM5 (and Linux systems generally)
**without physically opening the machine**.

> **Scope rule:** Any option requiring opening the case or physical board/slot work (BGA hot-air
> chip replacement, DIMM slot shuffling, active DIMM interposers, or installing a CXL FPGA add-in
> card) is struck off as out of scope.

## Baseline Physics & Verified Status

On a standard 64-bit non-ECC DDR4 DIMM, one dead x8 IC removes **1/8th (`12.5%`)** of a rank's
raw bits. Without repairing silicon or leaning on a 9th ECC chip, **`87.5%` usable capacity** is the
Shannon floor for uncompressed storage across the 7 healthy chips (and **>100% effective capacity**
is achievable with pre-packing LZ4 compression).

### Mandatory Prerequisite for Software Isolation: Channel Interleaving (AMD BIOS, No Case Open)

On a dual-channel desktop with **channel interleaving enabled**, hardware stripes Channel A
(healthy) and Channel B (dead chip) every **256 B (AMD)** or **64 B (Intel)** — smaller than a
single 4 KiB page. When two equal-sized DIMMs are interleaved across channels, *every* 4 KiB page
contains bytes from the dead chip, leaving no clean contiguous healthy region for the Linux kernel,
page tables, or DMA rings.

On **AMD AM4/AM5**, you can separate the channels cleanly **purely in BIOS without opening the case**:
1. Enter BIOS → `AMD CBS` → `UMC Common Options` → `DDR Memory Features`.
2. Set **`Memory Interleaving` = `Disabled`** (maps Channel A and Channel B to separate contiguous
   physical address ranges).
3. For dual-rank sticks, also set **`Chipselect Interleaving` = `Disabled`** so only the single
   failing rank (rather than the entire channel) needs `memmap=`.
4. Boot Linux, confirm the bad channel/rank range with `ramfence topology`, reserve it via
   `memmap=`, and reclaim it with `ramfence_lane7`.

### Already Verified (v0.1.0 – v0.2.x)
- [x] Zero-copy, cache-bypassing multi-threaded C11 scanner (`csrc/ramfence_scan.c`): `mlock()`,
      register-only SplitMix64, `MOVNTI`, `CLFLUSH`, Walking 1s/0s, 6-phase March C-, Modulo-20,
      Double-Sided Rowhammer, multi-CPU sticky re-read, `/proc/self/pagemap` physical translation.
- [x] Fault classifier + empirical XOR channel-hash solver + cross-boot degradation tracker
      (`src/ramfence/classify.py`), blocking unsafe masking on transient/OC instability.
- [x] Multi-bootloader safe `memmap=` applier (`grub-debian`, `grub-mkconfig`, `systemd-boot`,
      `uki-cmdline`), live `soft_offline_page`, and boot-time `/proc/iomem` guard (`ramfence guard`).
- [x] AMD Zen 1–5 (DF2/DF3/DF4) & Intel 6th–14th Gen (`MCHBAR`) topology attribution + SMBIOS.
- [x] **7/8th-lane single-chip packing core & kernel driver (`kmod/ramfence_lane7.c`, `kmod/ramfence_lane7_core.h`)**:
      - `586 × 8 B = 4,688 B` per 4 KiB page (`4,096 B` payload + `4 B` CRC32C + `2 B` magic =
        **`87.372%`** usable capacity, lock-free concurrency, zero reads from `bad_lane`).
      - Kernel-mode hardware-accelerated CRC32C (`<linux/crc32c.h>` integer-only `crc32q` on
        x86-64, no FPU save/restore overhead) + RFC 3720 self-check at module init.
      - Fault-injection module param (`selftest_corrupt_lane=1`) + live sysfs telemetry under
        `/sys/block/ramfence_lane0/lane7/{reads,writes,crc_errors,used_pages,total_pages,bad_lane,phys_base,phys_size}`.
      - Compile-verified against both **Ubuntu 24.04 Linux 6.8** and **HWE Linux 7.0** kernel headers,
        plus ASan/UBSan + 8-lane × 5-mode torture harness at **~2.7–3.5 GiB/s per core**.

---

## Architecture Comparison (No-Case-Open Software & BIOS Options)

| Track | Strategy | Dead-Rank Capacity Loss | Expected Speed Impact | OS / App Changes | Status / Verdict |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **0** | **`ramfence_lane7` kmod + LZ4 slab** *(Recommended)* | `12.6%` raw (**net gain** w/ LZ4: ~150–200% effective) | 0% hot; ~1.5–4 µs inline swap fault (`BLK_FEAT_SYNCHRONOUS`) | None (native swap + KVM host swap for VMs) | **Primary track — best overall & easiest** |
| **1** | ~~Custom KVM + `userfaultfd` Hypervisor Tier~~ | `12.6%` raw (or net gain w/ LZ4) | ~0% hot; ~8–20 µs userspace uffd fault | Custom host hypervisor daemon | **Superseded by Track 0 + KVM host swap** |
| **2** | 56-Bit Lane-Skip ABI + Custom LLVM + OS | `12.5%` data (~1% healthy for PTEs/text) | ~15–40% on all memory accesses | Full LLVM + libc + OS rebuild | Academic curiosity only (lowest ROI) |
| **3** | 7-in-8 Cache-Line Repacking (RTL simulation only; ~~CXL FPGA / DIMM interposer~~) | **`12.500%` exact** (~20% w/ RS-ECC) | ~0–12% bandwidth/latency | Zero (in simulation / future IMC) | Pure RTL research only (physical card/interposer struck off) |
| **4** | BIOS/Firmware JEDEC `hPPR` *(localized rows only)* & ECC/Chipkill EDAC triage (~~BGA rework~~) | **`0.0%`** *(where supported)* | **`0.0%`** | Zero | Row-only BIOS repair / server ECC triage (physical rework struck off) |

---

## Track 0 — Primary Path: Hardening `ramfence_lane7` + In-Driver LZ4 Compression

*Goal: make `kmod/ramfence_lane7.c` the fastest, safest, zero-case-open whole-chip recovery path on stock AMD/Linux systems — covering both bare-metal apps and Linux/Windows KVM guests.*

- [x] **Kernel hardware CRC32C (`<linux/crc32c.h>`):** Replaced kernel bit-by-bit fallback with
      Linux's hardware-accelerated `crc32c()` (x86-64 integer-only `crc32q`, zero FPU state) +
      RFC 3720 init check vector.
- [x] **Real-kernel compile verification:** Fixed x86-64 `phys_base` global symbol collision via
      `module_param_named` and verified clean module builds against both **Linux 6.8** (`< 6.9`
      block API) and **Linux 7.0** (`>= 6.9` `queue_limits` + `BLK_FEAT_*` API).
- [x] **Fault-injection kernel test mode (`selftest_corrupt_lane=1`):** Overwrites `bad_lane` with
      varying garbage on every write to validate total chip isolation under `fio --verify=crc32c`
      and `stress-ng --vm`.
- [x] **Live sysfs telemetry:** Exported `/sys/block/ramfence_lane0/lane7/{reads,writes,crc_errors,used_pages,total_pages,bad_lane,phys_base,phys_size}`
      so `ramfence guard` / monitoring can alert immediately if a second healthy chip flips.
- [x] **Optional in-driver LZ4 fixed-chunk 7-of-8 slab (`compress=1`, `logical_ratio_pct=150`):**
      Implemented shared 15-class 256 KiB region slab store (`kmod/ramfence_lane7_slab.h`) with
      100% healthy-RAM metadata, zero-page fast path, inline compressed-stream CRC32C, allocate-before-free
      `ENOSPC` safety, and Linux `<linux/lz4.h>` integration in `kmod/ramfence_lane7.c`. Verified
      under ASan/UBSan (`csrc/ramfence_lane7_lz4_test.c`: self-contained `mini_lz4`, varpack `1..4102`,
      8 lanes × 5 modes, 100k churn/`ENOSPC`, 4-thread stress; **2.61× effective capacity / 261.3% of
      bad rank**, `3.72 µs` read / `7.53 µs` write single-core) and `W=1` kbuild on Linux **6.8** & **7.0**.
- [ ] **Real-hardware runtime soak & DKMS packaging:** Run `fio --verify=crc32c --rw=randrw` and
      `stress-ng --vm` on real AMD hardware with `selftest_corrupt_lane=1`, and verify DKMS install
      across Ubuntu 24.04 (6.8/HWE), Debian 12/13, and Fedora.
- [ ] **Multi-core throughput tuning:** Benchmark 1–16 core `fio` scaling and evaluate whether
      kernel AVX2 (`kernel_fpu_begin()`) improves real swap I/O over scalar packing.
- [ ] **Optional channel-interleaved rank harvesting:** Support non-contiguous bad ranks via
      platform channel/rank hash functions for setups where another non-interleaved healthy region
      hosts the kernel.

---

## Track 1 — Transparent VM Tiering (KVM + EPT/NPT)

*Note: **Track 0 already delivers this in-kernel and faster.** Running QEMU/KVM on a Linux host
with `/dev/ramfence_lane0` enabled as high-priority swap (`swapon -p 100`, without `-mem-prealloc`
or `mlock`) lets Linux's host **MGLRU + KVM `mmu_notifier`** inspect hardware EPT/NPT Accessed bits
and synchronously demote/fault cold Linux or Windows guest pages straight through
`ramfence_lane7` (~1.5–4 µs inline completion, automatic VFIO/DMA pinning safety, zero custom
hypervisor code).*

- [ ] **Document & benchmark Track 0 + KVM host-swap recipe:** Measure cold-fault latency and real
      VM workload throughput (Linux & Windows guests) backed by `/dev/ramfence_lane0` (raw vs LZ4).
- [ ] ~~**Custom userspace `userfaultfd` hypervisor daemon:**~~ *Deprioritized / superseded* —
      userspace uffd + VM-exit round-trips add ~8–20 µs latency, require duplicating MGLRU and
      DMA-pin safety in userspace, and remain blocked from `/dev/mem` under Secure Boot Lockdown.

---

## Track 2 — "Lane-Free" Software Stack (56-Bit ABI + Custom LLVM + OS)

*Research curiosity only — strictly dominated by Track 0 in both performance (~15–40% overhead on
hot accesses) and compatibility (breaks all existing binaries/drivers).*

- [ ] **Pin hardware-walked tables in healthy RAM:** Partition boot memory so x86-64 page tables,
      IDT/GDT, kernel stacks, and DMA rings live exclusively in healthy RAM.
- [ ] **LLVM 56-bit / lane-avoiding pointer & array pass:** Prototype `PDEP`/`PEXT` pointer
      packing, shadow call stack, and `i + (i / 7)` array striding.
- [ ] **Executable `.text` inside the bad rank (stress experiment):** Align x86-64 instructions so
      `bad_lane` always lands on the `<disp8>` byte of `0F 1F 40 <disp8>` (`nop dword ptr [rax + disp8]`).

---

## Track 3 — 7-in-8 Cache-Line Repacking (RTL Simulation Only)

*Physical add-in hardware is out of scope (requires opening the machine and \$5k–\$15k+ server
CXL.mem hosts; inline DDR4 interposers are electrically impractical). Kept only as an optional
software RTL study.*

- [ ] **Cycle-accurate Verilator / LiteDRAM RTL simulation:** Model the exact
      `7 × 64 B == 8 × 56 B == 448 B` cache-line repacking shim (`87.500%` exact capacity) and an
      inline `10 beats × 7 B = 70 B` (`64 B` payload + `6 B` RS-ECC) mode purely in software.
- [ ] ~~**CXL Type-3 FPGA hardware bring-up:**~~ *Struck off (requires opening machine / server CXL hardware).*
- [ ] ~~**Active DIMM interposer hardware:**~~ *Struck off (requires opening machine / fails DDR4 timing budget).*

---

## Track 4 — Zero-Case-Open Firmware / ECC Options

*Goal: recover 0% loss or expose hardware error telemetry purely through BIOS/software without
opening the case.*

- [ ] **JEDEC `hPPR` (Hard Post-Package Repair) — localized bad rows only:** Document invoking
      JEDEC `MR4` `hPPR` eFuse row remapping in BIOS / pre-OS memory training (coreboot / openSIL /
      UEFI boards exposing `Post Package Repair`) using `ramfence topology` bank-group / bank / row
      coordinates. **Important limitation:** each x8 IC only has ~1 spare row per bank, so `hPPR`
      permanently fixes *localized row damage* at 0% loss, **not** whole-chip failure.
- [ ] **Server ECC Chipkill / SDDC attribution:** Extend `ramfence triage` and `ramfence topology`
      to parse Linux EDAC / AMD MCA / Intel IMH corrected-error counters on ECC systems.
- [ ] ~~**BGA hot-air chip replacement & physical DIMM slot shuffling:**~~ *Struck off (requires opening the machine).*

---

## Track 5 — Scanner & Cross-Platform Expansion

- [ ] **Real-hardware validation matrix:** Collect anonymized `ramfence topology` + `ramfence scan`
      traces on AMD Zen 2/3/4/5 (single- & dual-rank, interleaving on/off, DOCP/EXPO on/off) and
      Intel 12th–14th Gen DDR4/DDR5.
- [ ] **DDR5 sub-channel & on-die ECC decoder:** Add DDR5 32-bit sub-channel (`Ch A0/A1`, `Ch B0/B1`)
      byte-lane attribution (`phys & 3` vs DDR4 `phys & 7`) to `src/ramfence/topology/`.
- [ ] **Windows companion tooling:** Prototype a Windows triage + fencing helper reading WHEA Event
      Logs (`Event ID 18/19/47`) and generating `bcdedit /set {badmemory} badmemorylist` exclusions.
