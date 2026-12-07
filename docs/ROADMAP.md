# `ramfence` Prototyping & Research Checklist: Minimal-Loss Single-Chip Isolation

This roadmap tracks both **near-term hardening** of the existing `ramfence` v0.2 toolkit and
**experimental full-stack architectures** aimed at isolating a single dead x8 DRAM chip (`D0..D7`)
with the lowest possible capacity and performance loss.

## Baseline Physics & Verified Status

On a standard 64-bit non-ECC DDR4 DIMM, one dead x8 IC removes **1/8th (`12.5%`)** of a rank's
raw bits. Without repairing/replacing silicon or leaning on a 9th ECC chip, **`87.5%` usable
capacity** is the Shannon floor for uncompressed storage across the 7 healthy chips.

### Already Verified (v0.1.0 – v0.2.0)
- [x] Zero-copy, cache-bypassing multi-threaded C11 scanner (`csrc/ramfence_scan.c`): `mlock()`,
      register-only SplitMix64, `MOVNTI`, `CLFLUSH`, Walking 1s/0s, 6-phase March C-, Modulo-20,
      Double-Sided Rowhammer, multi-CPU sticky re-read, `/proc/self/pagemap` physical translation.
- [x] Fault classifier + empirical XOR channel-hash solver + cross-boot degradation tracker
      (`src/ramfence/classify.py`), blocking unsafe masking on transient/OC instability.
- [x] Multi-bootloader safe `memmap=` applier (`grub-debian`, `grub-mkconfig`, `systemd-boot`,
      `uki-cmdline`), live `soft_offline_page`, and boot-time `/proc/iomem` guard (`ramfence guard`).
- [x] AMD Zen 1–5 (DF2/DF3/DF4) & Intel 6th–14th Gen (`MCHBAR`) topology attribution + SMBIOS.
- [x] **7/8th-lane single-chip packing core (`kmod/ramfence_lane7_core.h`)**: `586 × 8 B = 4,688 B`
      per 4 KiB page (`4,096 B` payload + `4 B` CRC32C + `2 B` magic = **`87.372%`** usable
      capacity, lock-free concurrency, zero reads from `bad_lane`). Torture-verified across all
      8 lanes × 4 dead-chip destruction modes + 56 healthy-lane bit-flip checks at **2.56–3.26 GiB/s
      per core** (scalar & AVX2 + inline CRC32C).

---

## Architecture Comparison (Targets to Prototype & Test)

| Track | Strategy | Dead-Rank Capacity Loss | Expected Speed Impact | OS / App Changes | Hardware Required |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **0** | `ramfence_lane7` kmod + LZ4 (`zswap`/swap) | `12.6%` raw (or **net gain** w/ LZ4) | Swap/block path (~1.5–4 µs) | None (block device) | Stock x86-64 PC |
| **1** | KVM EPT/NPT Compressed 7-of-8 Hypervisor Tier | `12.6%` raw (**−40% to −75%** w/ LZ4) | ~0–2% hot; ~1.5 µs cold fault | None inside guest VM | Stock x86-64 PC |
| **2** | 56-Bit Lane-Skip ABI + Custom LLVM + OS | `12.5%` data (~1% healthy for PTEs/text) | ~10–35% heap-heavy code | Full LLVM + OS rebuild | Stock x86-64 PC |
| **3** | 7-in-8 Cache-Line Repacking IMC / CXL FPGA | **`12.500%` exact** (~20% w/ RS-ECC) | ~0–12% bandwidth/latency | **Zero** (BIOS/OS blind) | CXL Type-3 FPGA / custom IMC |
| **4** | JEDEC `hPPR` / Server Chipkill / BGA Rework | **`0.0%`** | **`0.0%`** | **Zero** | Coreboot/UEFI, ECC, or rework |

---

## Track 0 — Hardening `ramfence_lane7` on Real Kernels & Hardware

*Goal: promote `kmod/ramfence_lane7.c` from unit-verified packing core to battle-tested daily-driver swap/block recovery.*

- [ ] **Real-kernel compile & DKMS matrix:** Compile-check and load `ramfence_lane7.ko` via DKMS on
      Ubuntu 24.04 (6.8 HWE), Debian 12/13 (6.1/6.12), Fedora (6.11–6.14), and mainline 6.17–6.18.
- [ ] **Fault-injection kernel test harness:** Add a module parameter `selftest_corrupt_lane=1` that
      writes `0xFF`/random noise into `bad_lane` immediately after every write, then run `fio`
      (`--verify=crc32c --rw=randrw`) and `stress-ng --vm` swap torture against `/dev/ramfence_lane0`.
- [ ] **Multi-rank / interleaved support:** Extend `ramfence_lane7` beyond a single contiguous
      `phys_base..phys_base+phys_size` range so it can harvest an interleaved bad rank directly
      using the platform channel/rank hash function without disabling BIOS Chipselect Interleaving.
- [ ] **Multi-core kernel throughput & optional AVX2 path:** Benchmark 1–16 core `fio` scaling on
      scalar vs `kernel_fpu_begin()` AVX2 `vpshufb` packing; keep scalar default unless AVX2 clears
      FPU save/restore overhead on real swap I/O.
- [ ] **Optional LZ4 pre-compression (`compress=lz4`):** Compress 4 KiB pages via the Linux kernel
      `crypto` / `lz4` API *before* 7-of-8 lane packing (variable-size slab slots in the bad rank),
      targeting **~150–175% effective logical capacity** from a rank with a dead chip.
- [ ] **Live sysfs telemetry:** Export `/sys/block/ramfence_lane0/lane7/{reads,writes,crc_errors,used_pages}`
      so `ramfence guard` / monitoring daemons can alert immediately if a second chip begins flipping.

---

## Track 1 — Transparent Compressed 7-of-8 Hypervisor Tier (KVM + EPT/NPT)

*Goal: zero guest OS modifications (Linux or Windows), near-0% hot working-set penalty, ~1.5 µs cold-page faults, and negative net capacity loss when paired with LZ4.*

- [ ] **Userspace `userfaultfd` proof-of-concept:** Build a standalone C prototype (`prototypes/lane7-uffd/`)
      mapping a guest/process arena in healthy RAM backed by a 7-of-8 packed cold pool, measuring
      end-to-end 4 KiB fault-in latency (target: **< 2 µs** vs ~40–80 µs for NVMe).
- [ ] **KVM `userfaultfd` / EPT-violation tiering daemon:** Wire the prototype into QEMU/KVM
      (`--object memory-backend-ram` + `UFFD_FEATURE_MINOR_HUGETLBFS` / `KVM_CAP_DIRTY_LOG_RING` +
      EPT Accessed-bit scanning) so hot guest pages stay in healthy DIMMs while cold pages demote
      asynchronously into the `memmap=`-reserved bad rank.
- [ ] **LZ4-before-lane7 packing:** Benchmark real VM workloads (kernel compile, PostgreSQL, LLM/game
      inference) comparing raw 7-of-8 (87.4% rank recovery) vs LZ4 + 7-of-8 (~150–175% effective
      capacity) at 1–8 background migration threads.
- [ ] **DMA & MMIO isolation check:** Verify VFIO/PCIe DMA buffers and guest EPT/NPT tables are
      strictly pinned in healthy host ranks and can never land in the bad-chip rank.

---

## Track 2 — "Lane-Free" Software Stack (56-Bit ABI + Custom LLVM + OS)

*Goal: prove whether stock x86-64 silicon can execute and dereference memory directly inside a dead-chip rank without paging/tiering, keeping capacity loss near 12.5%.*

- [ ] **Pin hardware-walked tables in healthy RAM:** Partition boot memory so x86-64 PML4/PDPT/PD/PT
      tables (~0.2% of RAM), IDT/GDT, kernel stacks, and DMA rings live exclusively in healthy RAM,
      while user heap frames map directly into the bad rank.
- [ ] **LLVM 56-bit / lane-avoiding pointer pass:** Prototype an LLVM IR/MIR pass that stores
      pointers in 7 healthy bytes and converts on load/store via single-instruction BMI2
      `PDEP`/`PEXT` (3 cycles), plus a healthy-RAM shadow call stack (or software `LEA`+`JMP`
      calls) so hardware `CALL`/`RET` never writes an 8-byte return address across `bad_lane`.
      - Note: when `bad_lane` ∈ `{6, 7}`, 48-bit canonical user pointers already avoid the dead lane
        with only a sign-extension mask on load.
- [ ] **LLVM struct-field & array strider:**
      - Skip `offset % 8 == bad_lane` during struct layout (12.5% padding, 0 runtime overhead).
      - Transform flat array indexing `A[i]` → `i + (i / 7)` (fast magic-multiply by `0x92492493`)
        and prototype AVX2 `vpshufb` 56-byte → 64-byte bulk vector loads/stores for numeric loops.
- [ ] **Executable `.text` inside the bad rank (experimental stress test):**
      - Baseline: keep `.text` in healthy RAM (<1% of total RAM) for 0% instruction-fetch overhead.
      - Comically-overhauled variant: write an LLVM MC / custom assembler pass that aligns x86-64
        instructions so byte `bad_lane` of every 8-byte window ALWAYS lands on the `<disp8>` byte of
        the 4-byte architectural NOP **`0F 1F 40 <disp8>`** (`nop DWORD PTR [rax + disp8]`, valid
        for all 256 garbage values `0x00..0xFF`) or `A8 <imm8>` (`test al, imm8`) when flags are
        dead. Validate by randomizing `bad_lane` on every instruction-cache fill under QEMU/KVM and
        measuring real code-size and IPC overhead.

---

## Track 3 — Hardware-Transparent 7-in-8 Cache-Line Repacking (CXL Type-3 FPGA / Custom IMC)

*Goal: 100% OS-, BIOS-, Windows-, Linux-, and DMA-transparent recovery at exact `87.500%` capacity (or ~80% with inline Reed-Solomon ECC).*

- [ ] **Cycle-accurate Verilator / LiteDRAM RTL prototype:** Implement the exact **`7 × 64 B == 8 × 56 B == 448 B`**
      cache-line repacking shim between a standard 64-byte AXI/CXL cache-line master and a DDR4 PHY
      with one masked x8 DQ byte lane (`bad_lane`).
      - Verify 0 wasted bytes (`448 / 512 = 87.500%` exact usable capacity).
      - Model a 64 KiB SRAM burst-coalescing & read-modify-write buffer to quantify sequential
        bandwidth (target: ~87.5% peak) and random-read tail latency (target: +1 burst ≈ +2 ns).
- [ ] **Inline Reed-Solomon ECC mode (`10 beats × 7 B = 70 B`):** Prototype a 10-beat paired-burst
      mode storing `64 B` payload + `6 B` RS-ECC (~80% capacity) so a bad-chip DIMM gains full
      real-time error correction against a *second* degrading chip.
- [ ] **CXL Type-3 FPGA hardware bring-up:** Port the verified RTL onto an off-the-shelf CXL Type-3
      FPGA dev board with a DDR4 SODIMM/UDIMM slot, plug in a genuinely dead-chip stick, and verify
      unmodified Linux & Windows boot and pass `memtest86+` across 87.5% of the stick.
- [ ] **Active DIMM interposer feasibility study:** Evaluate signal-integrity, DDR4 timing budget
      (`tCK`, `tAA`), and power envelope for an active re-timing interposer vs CXL Type-3 expander
      (documenting why CXL Type-3 is dramatically easier electrically than an inline DDR4 slot shim).

---

## Track 4 — True 0% Loss Silicon & Board-Level Fixes

*Goal: recover 100% capacity and 100% speed when the hardware supports physical or on-die repair.*

- [ ] **JEDEC `hPPR` (Hard Post-Package Repair) prototype:** Document and prototype invoking JEDEC
      `MR4` `hPPR` eFuse row remapping during pre-OS memory training (coreboot / openSIL / UEFI DXE
      helper) using `ramfence topology` bank-group / bank / row coordinates for localized row
      damage inside a single IC (**0% capacity loss, permanent across OSes/motherboards**).
- [ ] **Server ECC Chipkill / SDDC attribution:** Extend `ramfence triage` and `ramfence topology`
      to parse Linux EDAC / AMD MCA / Intel IMH corrected-error counters for 72-bit ECC and DDR5
      x4 SDDC systems, reporting when a chip is already transparently masked in hardware vs nearing
      double-device failure.
- [ ] **BGA hot-air chip replacement guide:** Add a concise hardware repair appendix mapping
      `ramfence` byte lanes (`D0..D7`) to physical PCB chip silkscreen positions on common 8-chip
      single-rank and 16-chip dual-rank UDIMMs for donor-IC BGA rework.

---

## Track 5 — Scanner & Cross-Platform Expansion

- [ ] **Real-hardware validation matrix:** Collect anonymized `ramfence topology` + `ramfence scan`
      traces on Intel 12th–14th Gen DDR4/DDR5, AMD Zen 2/3/4/5 (single- & dual-rank, asymmetric
      channels, DOCP/EXPO on/off) to verify every IMC bit-mask formula against physical sticks.
- [ ] **DDR5 sub-channel & on-die ECC decoder:** Add DDR5 32-bit sub-channel (`Ch A0/A1`, `Ch B0/B1`)
      byte-lane attribution (`phys & 3` vs DDR4 `phys & 7`) to `src/ramfence/topology/`.
- [ ] **Windows companion tooling:** Prototype a Windows triage + fencing helper reading WHEA Event
      Logs (`Event ID 18/19/47`), generating `bcdedit /set {badmemory} badmemorylist` 4 KiB PFN
      exclusions, and warning about Windows' lack of automatic row-window coalescing.
