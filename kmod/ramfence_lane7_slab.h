/* SPDX-License-Identifier: Dual MIT/GPL */
/*
 * ramfence_lane7_slab.h — Shared 15-class compressed 7/8th-lane slab store.
 *
 * Works identically in Linux kernel mode (__KERNEL__) and userspace C11 harnesses.
 *
 * Safety & architectural invariants:
 *   1. ZERO metadata in the bad-chip DRAM rank: the logical page table, region
 *      descriptors, free bitmaps, and free-region stack all live in healthy RAM.
 *   2. ZERO reads from `bad_lane`: every slot is an exact multiple of 16 physical
 *      bytes (constant `offset & 7` lane alignment) packed 7-of-8 with an inline
 *      6-byte trailer (4 B CRC32C over the uncompressed 4 KiB page + 2 B magic 0xA55A).
 *   3. ZERO external fragmentation: 256 KiB physical regions are dynamically bound to
 *      15 fine-grained size classes (256 B .. 4,688 B) and recycled immediately when
 *      their `used_count` drops to 0.
 *   4. Allocate-before-free overwrites: if physical backing fills up (-ENOSPC),
 *      existing pages remain completely intact and uncorrupted.
 *   5. Deadlock-free locking: `page_locks` NEVER nest with `class_locks`; only
 *      `class_locks[c]` -> `free_lock` nests (strict 2-level hierarchy). Compression,
 *      decompression, CRC32C, and 7-of-8 write packing run completely unlocked.
 */
#ifndef RAMFENCE_LANE7_SLAB_H
#define RAMFENCE_LANE7_SLAB_H

#include "ramfence_lane7_core.h"

#ifdef __KERNEL__
#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/spinlock.h>
#include <linux/vmalloc.h>
#else
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#endif

#define LANE7_SLAB_REGION_BYTES   262144U  /* 256 KiB per physical slab region */
#define LANE7_SLAB_NUM_CLASSES    15U
#define LANE7_SLAB_RAW_CLASS      14U
#define LANE7_SLAB_TRAILER_BYTES  6U       /* 4 B CRC32C + 2 B magic */
#define LANE7_SLAB_MAX_COMP_BYTES 3578U    /* Class 13 max payload (4096*7/8 - 6) */
#define LANE7_SLAB_MAX_SLOTS      1024U    /* 262144 / 256 = 1024 exact */
#define LANE7_SLAB_BM_WORDS       16U      /* 16 * 64 = 1024 bits */
#define LANE7_SLAB_PAGE_BUCKETS   1024U
#define LANE7_SLAB_MAX_REGIONS    ((1U << 20) - 1U) /* 20-bit region index -> 256 GiB phys */

/* Page table entry states (bits [1:0]) */
#define LANE7_PTE_EMPTY 0ULL
#define LANE7_PTE_ZERO  1ULL
#define LANE7_PTE_LZ4   2ULL
#define LANE7_PTE_RAW   3ULL

/*
 * 64-bit page table entry bit layout (stored in healthy RAM):
 *   [1:0]   state       (2 bits: EMPTY/ZERO/LZ4/RAW)
 *   [5:2]   class_id    (4 bits: 0..14)
 *   [18:6]  payload_len (13 bits: 0..4096)
 *   [38:19] region_idx  (20 bits: 0..1,048,574)
 *   [48:39] slot_idx    (10 bits: 0..1023)
 */
static inline uint64_t lane7_pte_make(uint64_t state, unsigned int class_id,
                                      unsigned int payload_len, uint32_t region_idx,
                                      unsigned int slot_idx)
{
    return (state & 0x3ULL)
         | (((uint64_t)(class_id & 0xFU)) << 2)
         | (((uint64_t)(payload_len & 0x1FFFU)) << 6)
         | (((uint64_t)(region_idx & 0xFFFFFU)) << 19)
         | (((uint64_t)(slot_idx & 0x3FFU)) << 39);
}

static inline unsigned int lane7_pte_state(uint64_t pte)
{
    return (unsigned int)(pte & 0x3ULL);
}

static inline unsigned int lane7_pte_class(uint64_t pte)
{
    return (unsigned int)((pte >> 2) & 0xFU);
}

static inline unsigned int lane7_pte_len(uint64_t pte)
{
    return (unsigned int)((pte >> 6) & 0x1FFFU);
}

static inline uint32_t lane7_pte_region(uint64_t pte)
{
    return (uint32_t)((pte >> 19) & 0xFFFFFU);
}

static inline unsigned int lane7_pte_slot(uint64_t pte)
{
    return (unsigned int)((pte >> 39) & 0x3FFU);
}

static const uint16_t lane7_class_phys_bytes[LANE7_SLAB_NUM_CLASSES] = {
    256U, 384U, 512U, 640U, 768U, 1024U, 1280U, 1536U,
    1792U, 2048U, 2560U, 3072U, 3584U, 4096U, 4688U,
};

static inline uint16_t lane7_class_healthy_bytes(unsigned int cls)
{
    return (uint16_t)((lane7_class_phys_bytes[cls] / 8U) * 7U);
}

static inline uint16_t lane7_class_max_payload(unsigned int cls)
{
    return (uint16_t)(lane7_class_healthy_bytes(cls) - LANE7_SLAB_TRAILER_BYTES);
}

static inline uint16_t lane7_class_slots_per_region(unsigned int cls)
{
    return (uint16_t)(LANE7_SLAB_REGION_BYTES / lane7_class_phys_bytes[cls]);
}

static inline unsigned int lane7_slab_pick_class(size_t comp_len)
{
    unsigned int c;

    for (c = 0; c < LANE7_SLAB_RAW_CLASS; c++) {
        if (comp_len <= lane7_class_max_payload(c))
            return c;
    }
    return LANE7_SLAB_RAW_CLASS;
}

/* Pluggable LZ4 codec callbacks (userspace mini_lz4 or kernel <linux/lz4.h>). */
typedef int (*lane7_compress_fn)(const uint8_t *src, uint8_t *dst, int src_len,
                                 int dst_cap, void *workmem);
typedef int (*lane7_decompress_fn)(const uint8_t *src, uint8_t *dst, int comp_len,
                                   int dst_cap);

#ifdef __KERNEL__
typedef spinlock_t lane7_lock_t;
static inline void lane7_lock_init(lane7_lock_t *l) { spin_lock_init(l); }
static inline void lane7_lock(lane7_lock_t *l) { spin_lock(l); }
static inline void lane7_unlock(lane7_lock_t *l) { spin_unlock(l); }
static inline void lane7_lock_destroy(lane7_lock_t *l) { (void)l; }

typedef atomic64_t lane7_stat_t;
static inline void lane7_stat_set(lane7_stat_t *s, int64_t v) { atomic64_set(s, v); }
static inline int64_t lane7_stat_read(const lane7_stat_t *s) { return atomic64_read(s); }
static inline void lane7_stat_add(lane7_stat_t *s, int64_t d) { atomic64_add(d, s); }

static inline void *lane7_zalloc_big(size_t sz) { return vzalloc(sz); }
static inline void lane7_free_big(void *p) { vfree(p); }
#else
typedef pthread_mutex_t lane7_lock_t;
static inline void lane7_lock_init(lane7_lock_t *l) { (void)pthread_mutex_init(l, NULL); }
static inline void lane7_lock(lane7_lock_t *l) { (void)pthread_mutex_lock(l); }
static inline void lane7_unlock(lane7_lock_t *l) { (void)pthread_mutex_unlock(l); }
static inline void lane7_lock_destroy(lane7_lock_t *l) { (void)pthread_mutex_destroy(l); }

typedef _Atomic int64_t lane7_stat_t;
static inline void lane7_stat_set(lane7_stat_t *s, int64_t v) { atomic_store_explicit(s, v, memory_order_relaxed); }
static inline int64_t lane7_stat_read(const lane7_stat_t *s) { return atomic_load_explicit(s, memory_order_relaxed); }
static inline void lane7_stat_add(lane7_stat_t *s, int64_t d) { (void)atomic_fetch_add_explicit(s, d, memory_order_relaxed); }

static inline void *lane7_zalloc_big(size_t sz) { return calloc(1, sz); }
static inline void lane7_free_big(void *p) { free(p); }
#endif

struct lane7_region {
    int32_t prev_partial;
    int32_t next_partial;
    uint16_t used_count;
    uint8_t class_id;
    uint8_t in_partial;
    uint64_t free_bm[LANE7_SLAB_BM_WORDS]; /* bit=1 means FREE, bit=0 means ALLOCATED */
};

struct lane7_slab {
    uint8_t *phys_base;
    uint64_t phys_size;
    uint64_t num_logical_pages;
    uint32_t num_regions;
    unsigned int bad_lane;

    lane7_compress_fn compress_fn;
    lane7_decompress_fn decompress_fn;

    /* Healthy-RAM metadata */
    uint64_t *page_table;
    struct lane7_region *regions;
    uint32_t *free_stack;
    uint32_t free_top;

    int32_t partial_head[LANE7_SLAB_NUM_CLASSES];
    lane7_lock_t class_locks[LANE7_SLAB_NUM_CLASSES];
    lane7_lock_t free_lock;
    lane7_lock_t page_locks[LANE7_SLAB_PAGE_BUCKETS];

    /* Live telemetry */
    lane7_stat_t used_pages;
    lane7_stat_t zero_pages;
    lane7_stat_t compressed_pages;
    lane7_stat_t raw_pages;
    lane7_stat_t phys_used_bytes;
    lane7_stat_t reads;
    lane7_stat_t writes;
    lane7_stat_t crc_errors;
    lane7_stat_t pool_full_errors;
};

static inline uint64_t lane7_slab_logical_pages(uint64_t phys_size, unsigned int logical_ratio_pct)
{
    /* Compute (phys_size * logical_ratio_pct / 100) / 4096 without 64-bit overflow. */
    uint64_t phys_pages = phys_size / (uint64_t)LANE7_LOGICAL_PAGE;
    return (phys_pages * (uint64_t)logical_ratio_pct) / 100ULL;
}

static inline int lane7_slab_init(struct lane7_slab *slab, uint8_t *phys_base, uint64_t phys_size,
                                  uint64_t num_logical_pages, unsigned int bad_lane,
                                  lane7_compress_fn comp_fn, lane7_decompress_fn decomp_fn)
{
    uint64_t n_reg;
    uint32_t r;
    unsigned int i;

    if (!slab || !phys_base || !comp_fn || !decomp_fn || bad_lane > 7U)
        return -EINVAL;
    if (phys_size < (uint64_t)LANE7_SLAB_REGION_BYTES || num_logical_pages == 0ULL)
        return -EINVAL;

    n_reg = phys_size / (uint64_t)LANE7_SLAB_REGION_BYTES;
    if (n_reg > (uint64_t)LANE7_SLAB_MAX_REGIONS)
        n_reg = (uint64_t)LANE7_SLAB_MAX_REGIONS;

    memset(slab, 0, sizeof(*slab));
    slab->phys_base = phys_base;
    slab->phys_size = phys_size;
    slab->num_logical_pages = num_logical_pages;
    slab->num_regions = (uint32_t)n_reg;
    slab->bad_lane = bad_lane;
    slab->compress_fn = comp_fn;
    slab->decompress_fn = decomp_fn;

    slab->page_table = (uint64_t *)lane7_zalloc_big((size_t)num_logical_pages * sizeof(uint64_t));
    slab->regions = (struct lane7_region *)lane7_zalloc_big((size_t)slab->num_regions * sizeof(struct lane7_region));
    slab->free_stack = (uint32_t *)lane7_zalloc_big((size_t)slab->num_regions * sizeof(uint32_t));
    if (!slab->page_table || !slab->regions || !slab->free_stack) {
        lane7_free_big(slab->page_table);
        lane7_free_big(slab->regions);
        lane7_free_big(slab->free_stack);
        memset(slab, 0, sizeof(*slab));
        return -ENOMEM;
    }

    for (r = 0; r < slab->num_regions; r++) {
        slab->regions[r].prev_partial = -1;
        slab->regions[r].next_partial = -1;
        slab->regions[r].class_id = 0xFFU;
        slab->free_stack[r] = slab->num_regions - 1U - r; /* pop region 0 first */
    }
    slab->free_top = slab->num_regions;

    lane7_lock_init(&slab->free_lock);
    for (i = 0; i < LANE7_SLAB_NUM_CLASSES; i++) {
        slab->partial_head[i] = -1;
        lane7_lock_init(&slab->class_locks[i]);
    }
    for (i = 0; i < LANE7_SLAB_PAGE_BUCKETS; i++)
        lane7_lock_init(&slab->page_locks[i]);

    lane7_stat_set(&slab->used_pages, 0);
    lane7_stat_set(&slab->zero_pages, 0);
    lane7_stat_set(&slab->compressed_pages, 0);
    lane7_stat_set(&slab->raw_pages, 0);
    lane7_stat_set(&slab->phys_used_bytes, 0);
    lane7_stat_set(&slab->reads, 0);
    lane7_stat_set(&slab->writes, 0);
    lane7_stat_set(&slab->crc_errors, 0);
    lane7_stat_set(&slab->pool_full_errors, 0);
    return 0;
}

static inline void lane7_slab_destroy(struct lane7_slab *slab)
{
    unsigned int i;

    if (!slab)
        return;
    for (i = 0; i < LANE7_SLAB_PAGE_BUCKETS; i++)
        lane7_lock_destroy(&slab->page_locks[i]);
    for (i = 0; i < LANE7_SLAB_NUM_CLASSES; i++)
        lane7_lock_destroy(&slab->class_locks[i]);
    lane7_lock_destroy(&slab->free_lock);

    lane7_free_big(slab->page_table);
    lane7_free_big(slab->regions);
    lane7_free_big(slab->free_stack);
    memset(slab, 0, sizeof(*slab));
}

/* Caller must hold slab->class_locks[cls]. */
static inline void lane7_slab_partial_push(struct lane7_slab *slab, unsigned int cls, uint32_t ridx)
{
    struct lane7_region *reg = &slab->regions[ridx];
    int32_t head = slab->partial_head[cls];

    reg->prev_partial = -1;
    reg->next_partial = head;
    if (head >= 0)
        slab->regions[head].prev_partial = (int32_t)ridx;
    slab->partial_head[cls] = (int32_t)ridx;
    reg->in_partial = 1U;
}

/* Caller must hold slab->class_locks[cls]. */
static inline void lane7_slab_partial_remove(struct lane7_slab *slab, unsigned int cls, uint32_t ridx)
{
    struct lane7_region *reg = &slab->regions[ridx];

    if (!reg->in_partial)
        return;
    if (reg->prev_partial >= 0)
        slab->regions[reg->prev_partial].next_partial = reg->next_partial;
    else
        slab->partial_head[cls] = reg->next_partial;
    if (reg->next_partial >= 0)
        slab->regions[reg->next_partial].prev_partial = reg->prev_partial;
    reg->prev_partial = -1;
    reg->next_partial = -1;
    reg->in_partial = 0U;
}

static inline void lane7_region_init_bm(struct lane7_region *reg, uint16_t n_slots)
{
    unsigned int full_w = n_slots / 64U;
    unsigned int rem = n_slots % 64U;
    unsigned int w;

    for (w = 0; w < full_w; w++)
        reg->free_bm[w] = ~0ULL;
    if (full_w < LANE7_SLAB_BM_WORDS) {
        reg->free_bm[full_w] = (rem > 0U) ? ((1ULL << rem) - 1ULL) : 0ULL;
        for (w = full_w + 1U; w < LANE7_SLAB_BM_WORDS; w++)
            reg->free_bm[w] = 0ULL;
    }
}

static inline int lane7_slab_alloc_slot(struct lane7_slab *slab, unsigned int cls,
                                        uint32_t *out_ridx, unsigned int *out_slot)
{
    uint16_t max_slots = lane7_class_slots_per_region(cls);
    int32_t ridx;
    struct lane7_region *reg;
    unsigned int w;

    lane7_lock(&slab->class_locks[cls]);
    ridx = slab->partial_head[cls];
    if (ridx < 0) {
        uint32_t fresh;

        lane7_lock(&slab->free_lock);
        if (slab->free_top == 0U) {
            lane7_unlock(&slab->free_lock);
            lane7_unlock(&slab->class_locks[cls]);
            return -ENOSPC;
        }
        fresh = slab->free_stack[--slab->free_top];
        lane7_unlock(&slab->free_lock);

        reg = &slab->regions[fresh];
        reg->class_id = (uint8_t)cls;
        reg->used_count = 0U;
        reg->in_partial = 0U;
        lane7_region_init_bm(reg, max_slots);
        lane7_slab_partial_push(slab, cls, fresh);
        ridx = (int32_t)fresh;
    }

    reg = &slab->regions[ridx];
    for (w = 0; w < LANE7_SLAB_BM_WORDS; w++) {
        uint64_t mask = reg->free_bm[w];
        if (mask != 0ULL) {
            unsigned int bit = (unsigned int)__builtin_ctzll(mask);
            unsigned int slot = w * 64U + bit;

            reg->free_bm[w] &= ~(1ULL << bit);
            reg->used_count++;
            if (reg->used_count >= max_slots)
                lane7_slab_partial_remove(slab, cls, (uint32_t)ridx);
            lane7_unlock(&slab->class_locks[cls]);

            *out_ridx = (uint32_t)ridx;
            *out_slot = slot;
            lane7_stat_add(&slab->phys_used_bytes, (int64_t)lane7_class_phys_bytes[cls]);
            return 0;
        }
    }

    /* Unreachable if partial_head invariant holds. */
    lane7_unlock(&slab->class_locks[cls]);
    return -EIO;
}

static inline void lane7_slab_free_slot(struct lane7_slab *slab, unsigned int cls,
                                        uint32_t ridx, unsigned int slot)
{
    uint16_t max_slots = lane7_class_slots_per_region(cls);
    struct lane7_region *reg = &slab->regions[ridx];
    unsigned int w = slot / 64U;
    unsigned int bit = slot % 64U;

    lane7_lock(&slab->class_locks[cls]);
    reg->free_bm[w] |= (1ULL << bit);
    reg->used_count--;
    if (reg->used_count == 0U) {
        lane7_slab_partial_remove(slab, cls, ridx);
        reg->class_id = 0xFFU;
        lane7_lock(&slab->free_lock);
        slab->free_stack[slab->free_top++] = ridx;
        lane7_unlock(&slab->free_lock);
    } else if (reg->used_count == (uint16_t)(max_slots - 1U) && !reg->in_partial) {
        lane7_slab_partial_push(slab, cls, ridx);
    }
    lane7_unlock(&slab->class_locks[cls]);
    lane7_stat_add(&slab->phys_used_bytes, -(int64_t)lane7_class_phys_bytes[cls]);
}

static inline uint8_t *lane7_slab_slot_ptr(const struct lane7_slab *slab, unsigned int cls,
                                           uint32_t ridx, unsigned int slot)
{
    return slab->phys_base
         + (uint64_t)ridx * (uint64_t)LANE7_SLAB_REGION_BYTES
         + (uint64_t)slot * (uint64_t)lane7_class_phys_bytes[cls];
}

static inline void lane7_slab_account_delta(struct lane7_slab *slab, unsigned int old_st,
                                            unsigned int new_st)
{
    if (old_st == LANE7_PTE_EMPTY && new_st != LANE7_PTE_EMPTY)
        lane7_stat_add(&slab->used_pages, 1);
    else if (old_st != LANE7_PTE_EMPTY && new_st == LANE7_PTE_EMPTY)
        lane7_stat_add(&slab->used_pages, -1);

    if (old_st == LANE7_PTE_ZERO)
        lane7_stat_add(&slab->zero_pages, -1);
    else if (old_st == LANE7_PTE_LZ4)
        lane7_stat_add(&slab->compressed_pages, -1);
    else if (old_st == LANE7_PTE_RAW)
        lane7_stat_add(&slab->raw_pages, -1);

    if (new_st == LANE7_PTE_ZERO)
        lane7_stat_add(&slab->zero_pages, 1);
    else if (new_st == LANE7_PTE_LZ4)
        lane7_stat_add(&slab->compressed_pages, 1);
    else if (new_st == LANE7_PTE_RAW)
        lane7_stat_add(&slab->raw_pages, 1);
}

static inline void lane7_slab_release_pte_slot(struct lane7_slab *slab, uint64_t pte)
{
    unsigned int st = lane7_pte_state(pte);

    if (st == LANE7_PTE_LZ4 || st == LANE7_PTE_RAW)
        lane7_slab_free_slot(slab, lane7_pte_class(pte), lane7_pte_region(pte), lane7_pte_slot(pte));
}

/*
 * Write one 4 KiB logical page into the compressed 7/8th-lane slab.
 *
 * Caller provides per-CPU/thread scratch:
 *   - `stage`: at least LANE7_HEALTHY_BYTES (4,102 B) in healthy RAM
 *   - `workmem`: codec scratch buffer (e.g. LZ4_MEM_COMPRESS) in healthy RAM
 *
 * Returns 0 on success, -ENOSPC if physical backing is full (prior page untouched),
 * or -EINVAL on out-of-range page_idx.
 */
static inline int lane7_slab_write_page(struct lane7_slab *slab, uint64_t page_idx,
                                        const uint8_t *src4k, uint8_t *stage, void *workmem,
                                        bool corrupt_bad_lane)
{
    uint64_t new_pte;
    uint64_t old_pte;
    unsigned int bucket;

    if (page_idx >= slab->num_logical_pages)
        return -EINVAL;

    bucket = (unsigned int)(page_idx & (LANE7_SLAB_PAGE_BUCKETS - 1U));

    if (lane7_is_zero_page(src4k)) {
        new_pte = lane7_pte_make(LANE7_PTE_ZERO, 0U, 0U, 0U, 0U);
        lane7_lock(&slab->page_locks[bucket]);
        old_pte = slab->page_table[page_idx];
        slab->page_table[page_idx] = new_pte;
        lane7_unlock(&slab->page_locks[bucket]);

        lane7_slab_account_delta(slab, lane7_pte_state(old_pte), LANE7_PTE_ZERO);
        lane7_slab_release_pte_slot(slab, old_pte);
        lane7_stat_add(&slab->writes, 1);
        return 0;
    }

    {
        int comp_sz = slab->compress_fn(src4k, stage, (int)LANE7_LOGICAL_PAGE,
                                        (int)LANE7_SLAB_MAX_COMP_BYTES, workmem);
        unsigned int new_state;
        unsigned int cls;
        size_t payload_len;
        uint32_t ridx = 0;
        unsigned int slot = 0;
        uint8_t *phys_dst;
        int rc;

        if (comp_sz > 0 && (size_t)comp_sz <= LANE7_SLAB_MAX_COMP_BYTES) {
            uint32_t crc;

            new_state = (unsigned int)LANE7_PTE_LZ4;
            payload_len = (size_t)comp_sz;
            cls = lane7_slab_pick_class(payload_len);
            crc = lane7_crc32c(stage, payload_len);
            /* Append 4 B CRC32C (over compressed stream) + 2 B magic in `stage`. */
            stage[payload_len + 0U] = (uint8_t)(crc & 0xFFU);
            stage[payload_len + 1U] = (uint8_t)((crc >> 8) & 0xFFU);
            stage[payload_len + 2U] = (uint8_t)((crc >> 16) & 0xFFU);
            stage[payload_len + 3U] = (uint8_t)((crc >> 24) & 0xFFU);
            stage[payload_len + 4U] = (uint8_t)(LANE7_MAGIC & 0xFFU);
            stage[payload_len + 5U] = (uint8_t)((LANE7_MAGIC >> 8) & 0xFFU);
        } else {
            new_state = (unsigned int)LANE7_PTE_RAW;
            payload_len = LANE7_LOGICAL_PAGE;
            cls = LANE7_SLAB_RAW_CLASS;
        }

        /* Allocate-before-free: on -ENOSPC, the existing page remains completely intact. */
        rc = lane7_slab_alloc_slot(slab, cls, &ridx, &slot);
        if (rc != 0) {
            if (rc == -ENOSPC)
                lane7_stat_add(&slab->pool_full_errors, 1);
            return rc;
        }

        phys_dst = lane7_slab_slot_ptr(slab, cls, ridx, slot);
        if (new_state == LANE7_PTE_RAW) {
            lane7_write_page_scalar(phys_dst, src4k, slab->bad_lane);
            if (corrupt_bad_lane)
                lane7_corrupt_bad_lane_slot(phys_dst, slab->bad_lane, (uint8_t)page_idx);
        } else {
            size_t total_healthy = payload_len + LANE7_SLAB_TRAILER_BYTES;
            lane7_pack_bytes_scalar(phys_dst, stage, total_healthy, slab->bad_lane);
            if (corrupt_bad_lane)
                lane7_corrupt_bad_lane_bytes(phys_dst, lane7_class_phys_bytes[cls],
                                             slab->bad_lane, (uint8_t)page_idx);
        }

        new_pte = lane7_pte_make(new_state, cls, (unsigned int)payload_len, ridx, slot);

        lane7_lock(&slab->page_locks[bucket]);
        old_pte = slab->page_table[page_idx];
        slab->page_table[page_idx] = new_pte;
        lane7_unlock(&slab->page_locks[bucket]);

        lane7_slab_account_delta(slab, lane7_pte_state(old_pte), new_state);
        lane7_slab_release_pte_slot(slab, old_pte);
        lane7_stat_add(&slab->writes, 1);
        return 0;
    }
}

/*
 * Read one 4 KiB logical page from the compressed 7/8th-lane slab.
 *
 * Caller provides per-CPU/thread `stage` buffer (>= LANE7_HEALTHY_BYTES in healthy RAM).
 * Returns 0 on success, -EIO on magic/decompression/CRC32C error, or -EINVAL on bad index.
 */
static inline int lane7_slab_read_page(struct lane7_slab *slab, uint64_t page_idx,
                                       uint8_t *dst4k, uint8_t *stage, bool verify_crc)
{
    unsigned int bucket;
    uint64_t pte;
    unsigned int st;
    unsigned int cls;
    size_t payload_len;
    const uint8_t *phys_src;

    if (page_idx >= slab->num_logical_pages)
        return -EINVAL;

    lane7_stat_add(&slab->reads, 1);
    bucket = (unsigned int)(page_idx & (LANE7_SLAB_PAGE_BUCKETS - 1U));

    lane7_lock(&slab->page_locks[bucket]);
    pte = slab->page_table[page_idx];
    st = lane7_pte_state(pte);
    if (st == LANE7_PTE_EMPTY || st == LANE7_PTE_ZERO) {
        lane7_unlock(&slab->page_locks[bucket]);
        memset(dst4k, 0, LANE7_LOGICAL_PAGE);
        return 0;
    }

    cls = lane7_pte_class(pte);
    payload_len = lane7_pte_len(pte);
    phys_src = lane7_slab_slot_ptr(slab, cls, lane7_pte_region(pte), lane7_pte_slot(pte));

    if (st == LANE7_PTE_RAW) {
        bool ok = lane7_read_page_scalar(dst4k, phys_src, slab->bad_lane, verify_crc);
        lane7_unlock(&slab->page_locks[bucket]);
        if (!ok) {
            lane7_stat_add(&slab->crc_errors, 1);
            return -EIO;
        }
        return 0;
    }

    /* Copy compressed healthy bytes + 6 B trailer out of the slot while holding page_lock. */
    lane7_unpack_bytes_scalar(stage, phys_src, payload_len + LANE7_SLAB_TRAILER_BYTES, slab->bad_lane);
    lane7_unlock(&slab->page_locks[bucket]);

    /* Verify magic + CRC32C on the compressed stream BEFORE invoking LZ4 decompress. */
    {
        uint32_t stored_crc = (uint32_t)stage[payload_len + 0U]
                            | ((uint32_t)stage[payload_len + 1U] << 8)
                            | ((uint32_t)stage[payload_len + 2U] << 16)
                            | ((uint32_t)stage[payload_len + 3U] << 24);
        uint16_t magic = (uint16_t)stage[payload_len + 4U]
                       | ((uint16_t)stage[payload_len + 5U] << 8);
        int decomp_sz;

        if (verify_crc && (magic != LANE7_MAGIC || lane7_crc32c(stage, payload_len) != stored_crc)) {
            lane7_stat_add(&slab->crc_errors, 1);
            return -EIO;
        }
        decomp_sz = slab->decompress_fn(stage, dst4k, (int)payload_len, (int)LANE7_LOGICAL_PAGE);
        if (decomp_sz != (int)LANE7_LOGICAL_PAGE) {
            lane7_stat_add(&slab->crc_errors, 1);
            return -EIO;
        }
    }
    return 0;
}

static inline void lane7_slab_discard_page(struct lane7_slab *slab, uint64_t page_idx)
{
    unsigned int bucket;
    uint64_t old_pte;

    if (page_idx >= slab->num_logical_pages)
        return;
    bucket = (unsigned int)(page_idx & (LANE7_SLAB_PAGE_BUCKETS - 1U));

    lane7_lock(&slab->page_locks[bucket]);
    old_pte = slab->page_table[page_idx];
    slab->page_table[page_idx] = LANE7_PTE_EMPTY;
    lane7_unlock(&slab->page_locks[bucket]);

    lane7_slab_account_delta(slab, lane7_pte_state(old_pte), LANE7_PTE_EMPTY);
    lane7_slab_release_pte_slot(slab, old_pte);
}

#endif /* RAMFENCE_LANE7_SLAB_H */
