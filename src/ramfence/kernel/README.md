# Optional Linux 6.17–7.0 Kernel Patch (`dram-gate-buddy.patch`)

## When Do You Need This?

**Almost never for localized bad rows.** If `ramfence classify` reports `LOCALIZED_ROW_DAMAGE`,
use stock Linux `memmap=` + `memtest=4` (`ramfence apply`). That excludes bad rows from e820
before the kernel boots, with **0.0% slowdown** and no custom kernel.

You only need a rank-level exclusion when a single DDR4 DRAM chip / rank has scattered faults
across gigabytes (`WHOLE_CHIP_OR_RANK`):

1. **Preferred — True 100% Rank Quarantine on a Stock Kernel (no compile):**
   Disable **Chipselect Interleaving** in BIOS (keep **Channel Interleaving** Enabled to retain
   full dual-channel bandwidth), then run `ramfence plan --gate-rank <ADDR>`. `ramfence` emits
   1–2 coarse `memmap=` ranges that remove the entire rank from e820 **before** memblock
   allocates — excluding both userland and kernel structures (`vmemmap`, page tables, percpu).

2. **Alternative — Keep Fine-Grained Chipselect Interleaving Enabled (`dram-gate-buddy.patch`):**
   Fine-grained (32 KB / 64 KB) Chipselect Interleaving creates up to 262,144 disjoint stripes
   across 32 GB, which cannot fit in e820 `memmap=`. `dram-gate-buddy.patch` adds:

   ```text
   dram_gate=mask=<hex>,val=<hex>[,intlv=<bit>,hole=<hex>,min=<hex>]
   ```

   in `mm/memblock.c` (`__free_memory_core`) and `mm/mm_init.c` (`dram_gate_reserve_pfn` +
   `deferred_free_pages`). Matching pages are marked `PG_reserved` on both early and deferred
   paths and never released to the buddy allocator, with **0.0% runtime overhead**.

### Important Coverage Limitations (NOT a 100% Hardware Rank Quarantine)

Because `dram_gate=` filters only the memblock-to-buddy handoff rather than e820:
- Early `memblock_alloc*()` allocations made before `memblock_free_all()` can still sit on the
  gated rank (including the `struct page` vmemmap array, early page tables, percpu areas,
  kernel image, and initrd).
- Pages freed later via `memblock_free_late()` / `free_reserved_area()` (such as freed initrd
  and `free_initmem`) enter the buddy allocator ungated.

For true 100% hardware rank quarantine including kernel structures, use Option 1 above (disable
BIOS Chipselect Interleaving + stock `memmap=`) or replace the faulty DIMM.

## Verification

Tested with `patch -p1 --dry-run --fuzz=0` against upstream `torvalds/linux`
(`include/linux/memblock.h`, `mm/memblock.c`, `mm/mm_init.c`) and validated via standalone C
harnesses checking `PG_reserved`, `totalram_pages`, and `managed_pages` across both early and
deferred page-init paths.
