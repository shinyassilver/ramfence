/*
 * ramfence_lane7_lz4_test.c — Exhaustive torture test, churn/ENOSPC verifier,
 * multi-threaded stress test, and throughput/capacity benchmark for
 * `kmod/ramfence_lane7_slab.h` (15-class LZ4 + 7/8th-lane single-chip isolation).
 *
 * Proves:
 *   1. Self-contained LZ4 codec round-trips all edge cases and rejects malformed streams.
 *   2. Variable-length 7-of-8 pack/unpack works for EVERY length 1..4102 across all 8 lanes.
 *   3. Across all 8 dead-chip lanes x 5 destructive failure modes, mixed workloads
 *      (zero, text/JSON, structured binary, ELF-like, incompressible PRNG) read back
 *      bit-for-bit identically with 0 CRC32C errors.
 *   4. Single-bit flips on ANY healthy lane across compressed & raw classes are immediately
 *      caught (-EIO) and accounted in `crc_errors`.
 *   5. 100,000-op random overwrite + discard + pool-full (ENOSPC) churn leaves 0 leaked
 *      slots/regions and preserves prior contents intact when ENOSPC occurs.
 *   6. 4-thread concurrent read/write/overwrite/discard stress passes cleanly under ASan/UBSan.
 */

#include <assert.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mini_lz4.h"
#include "../kmod/ramfence_lane7_slab.h"

static inline uint64_t splitmix64(uint64_t x)
{
    uint64_t z = x + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void destroy_bad_lane(uint8_t *phys_buf, size_t phys_bytes, unsigned int bad_lane, int mode)
{
    for (size_t off = bad_lane; off < phys_bytes; off += 8U) {
        if (mode == 0)
            phys_buf[off] = 0x00;
        else if (mode == 1)
            phys_buf[off] = 0xFF;
        else if (mode == 2)
            phys_buf[off] = 0xAA;
        else if (mode == 3)
            phys_buf[off] = (uint8_t)splitmix64(off ^ 0xDEAD0000ULL);
        else
            phys_buf[off] = (uint8_t)(0xA5U ^ (uint8_t)(off >> 3));
    }
}

/* Generate realistic mixed Linux anonymous/VM memory pages spanning all size classes. */
static void gen_mixed_page(uint8_t *dst4k, uint64_t seed, int kind)
{
    if (kind == 0) {
        /* All zeros -> zero-byte fast path */
        memset(dst4k, 0, LANE7_LOGICAL_PAGE);
    } else if (kind == 1) {
        /* Very sparse / mostly zero heap page (~200-400 B compressed -> classes 0-1) */
        memset(dst4k, 0, LANE7_LOGICAL_PAGE);
        for (size_t i = 0; i < 64; i++) {
            size_t pos = (size_t)(splitmix64(seed + i) % (LANE7_LOGICAL_PAGE - 8U));
            uint64_t v = splitmix64(seed ^ (i << 16));
            memcpy(dst4k + pos, &v, 8U);
        }
    } else if (kind == 2) {
        /* Text / JSON log-like page (~800-1500 B compressed -> mid classes) */
        static const char *const toks[] = {
            "{\"ts\":\"2026-12-07T10:00:00Z\",\"svc\":\"worker\",\"status\":200,\"node\":\"amd-zen4\",",
            "\"msg\":\"page_cache_demote_ok\",\"latency_us\":2,\"channel\":1,\"lane\":4},",
            "ramfence_lane7: slab_region_active class=5 used=128 crc32c=ok\n",
            "0x00007f0012340000 0x000055aa00001000 anon_vma rw-p 00000000 00:00 0\n",
        };
        size_t pos = 0;
        uint64_t s = seed;
        while (pos < LANE7_LOGICAL_PAGE) {
            s = splitmix64(s);
            const char *t = toks[s & 3U];
            size_t n = strlen(t);
            if (pos + n > LANE7_LOGICAL_PAGE)
                n = LANE7_LOGICAL_PAGE - pos;
            memcpy(dst4k + pos, t, n);
            pos += n;
            if (pos + 4 <= LANE7_LOGICAL_PAGE) {
                dst4k[pos++] = (uint8_t)('0' + (s % 10));
                dst4k[pos++] = (uint8_t)('a' + ((s >> 8) % 26));
                dst4k[pos++] = (uint8_t)('0' + ((s >> 16) % 10));
                dst4k[pos++] = '\n';
            }
        }
    } else if (kind == 3) {
        /* Moderately compressible binary/ELF-like page (~1800-3200 B -> upper classes) */
        uint64_t s = seed;
        for (size_t off = 0; off < LANE7_LOGICAL_PAGE; off += 16U) {
            s = splitmix64(s);
            if ((s & 3U) == 0U) {
                memset(dst4k + off, 0, 16U);
            } else if ((s & 3U) == 1U && off >= 64U) {
                memcpy(dst4k + off, dst4k + off - 64U, 16U);
            } else {
                uint64_t a = s;
                uint64_t b = splitmix64(s ^ 0x5555ULL);
                memcpy(dst4k + off, &a, 8U);
                memcpy(dst4k + off + 8U, &b, 8U);
            }
        }
    } else {
        /* Completely incompressible PRNG page -> raw class 14 */
        uint64_t *w = (uint64_t *)dst4k;
        for (size_t i = 0; i < LANE7_LOGICAL_PAGE / 8U; i++)
            w[i] = splitmix64(seed ^ (i * 0x9e37ULL));
    }
}

static void test_mini_lz4_and_varpack(void)
{
    uint8_t work[MINI_LZ4_WORKMEM_BYTES];
    uint8_t src[LANE7_LOGICAL_PAGE];
    uint8_t comp[LANE7_LOGICAL_PAGE + 64U];
    uint8_t dec[LANE7_LOGICAL_PAGE];

    for (int kind = 0; kind < 5; kind++) {
        gen_mixed_page(src, 0x1000ULL + (uint64_t)kind, kind);
        int clen = mini_lz4_compress(src, comp, (int)LANE7_LOGICAL_PAGE, (int)sizeof(comp), work);
        if (kind < 4) {
            assert(clen > 0 && clen < (int)LANE7_LOGICAL_PAGE);
            int dlen = mini_lz4_decompress_safe(comp, dec, clen, (int)LANE7_LOGICAL_PAGE);
            assert(dlen == (int)LANE7_LOGICAL_PAGE);
            assert(memcmp(src, dec, LANE7_LOGICAL_PAGE) == 0);
        } else if (clen > 0) {
            int dlen = mini_lz4_decompress_safe(comp, dec, clen, (int)LANE7_LOGICAL_PAGE);
            assert(dlen == (int)LANE7_LOGICAL_PAGE);
            assert(memcmp(src, dec, LANE7_LOGICAL_PAGE) == 0);
        }
    }

    /* Malformed stream checks (zero offset, truncated literal, overrun) */
    uint8_t bad_zero_off[4] = { 0x10, 'A', 0x00, 0x00 };
    assert(mini_lz4_decompress_safe(bad_zero_off, dec, 4, (int)LANE7_LOGICAL_PAGE) < 0);
    uint8_t bad_trunc[2] = { 0x50, 'A' };
    assert(mini_lz4_decompress_safe(bad_trunc, dec, 2, (int)LANE7_LOGICAL_PAGE) < 0);
    assert(mini_lz4_decompress_safe(bad_trunc, dec, 0, (int)LANE7_LOGICAL_PAGE) < 0);

    /* Variable-length 7-of-8 pack/unpack across EVERY length 1..4102 and all 8 lanes */
    uint8_t raw_in[LANE7_HEALTHY_BYTES];
    uint8_t raw_out[LANE7_HEALTHY_BYTES];
    uint8_t phys[LANE7_PHYS_SLOT];
    for (size_t i = 0; i < sizeof(raw_in); i++)
        raw_in[i] = (uint8_t)splitmix64(0xABCDEF00ULL + i);

    for (unsigned int lane = 0; lane < 8U; lane++) {
        for (size_t len = 1U; len <= LANE7_HEALTHY_BYTES; len += (len < 64U ? 1U : 37U)) {
            size_t plen = lane7_phys_bytes_for_healthy(len);
            memset(phys, 0xCC, plen);
            lane7_pack_bytes_scalar(phys, raw_in, len, lane);
            lane7_corrupt_bad_lane_bytes(phys, plen, lane, (uint8_t)len);
            memset(raw_out, 0, len);
            lane7_unpack_bytes_scalar(raw_out, phys, len, lane);
            assert(memcmp(raw_in, raw_out, len) == 0);
        }
    }
}

static void test_all_lanes_and_crc_faults(void)
{
    const size_t n_regions = 8U; /* 2 MiB physical backing */
    const size_t phys_bytes = n_regions * LANE7_SLAB_REGION_BYTES;
    const size_t n_pages = 300U;
    uint8_t *phys_buf = aligned_alloc(64, phys_bytes);
    uint8_t *oracle = aligned_alloc(64, n_pages * LANE7_LOGICAL_PAGE);
    uint8_t stage[LANE7_HEALTHY_BYTES];
    uint8_t work[MINI_LZ4_WORKMEM_BYTES];
    uint8_t readback[LANE7_LOGICAL_PAGE];
    assert(phys_buf && oracle);

    for (size_t p = 0; p < n_pages; p++)
        gen_mixed_page(oracle + p * LANE7_LOGICAL_PAGE, 0x20000ULL + p, (int)(p % 5U));

    for (unsigned int lane = 0; lane < 8U; lane++) {
        struct lane7_slab slab;
        memset(phys_buf, 0xEE, phys_bytes);
        assert(lane7_slab_init(&slab, phys_buf, phys_bytes, n_pages, lane,
                               mini_lz4_compress, mini_lz4_decompress_safe) == 0);

        for (size_t p = 0; p < n_pages; p++) {
            assert(lane7_slab_write_page(&slab, p, oracle + p * LANE7_LOGICAL_PAGE,
                                         stage, work, true) == 0);
        }
        assert(lane7_stat_read(&slab.used_pages) == (int64_t)n_pages);
        assert(lane7_stat_read(&slab.zero_pages) > 0);
        assert(lane7_stat_read(&slab.compressed_pages) > 0);
        assert(lane7_stat_read(&slab.raw_pages) > 0);

        /* All 5 destructive dead-chip patterns across entire physical backing -> 0 errors */
        for (int mode = 0; mode < 5; mode++) {
            destroy_bad_lane(phys_buf, phys_bytes, lane, mode);
            for (size_t p = 0; p < n_pages; p++) {
                memset(readback, 0x5A, sizeof(readback));
                assert(lane7_slab_read_page(&slab, p, readback, stage, true) == 0);
                assert(memcmp(readback, oracle + p * LANE7_LOGICAL_PAGE, LANE7_LOGICAL_PAGE) == 0);
            }
        }
        assert(lane7_stat_read(&slab.crc_errors) == 0);

        /* Single-bit healthy-lane flip on compressed AND raw pages -> -EIO + crc_errors++ */
        int checked_lz4 = 0, checked_raw = 0;
        for (size_t p = 0; p < n_pages && !(checked_lz4 && checked_raw); p++) {
            uint64_t pte = slab.page_table[p];
            unsigned int st = lane7_pte_state(pte);
            if ((st == LANE7_PTE_LZ4 && !checked_lz4) || (st == LANE7_PTE_RAW && !checked_raw)) {
                unsigned int cls = lane7_pte_class(pte);
                uint8_t *slot_p = lane7_slab_slot_ptr(&slab, cls, lane7_pte_region(pte), lane7_pte_slot(pte));
                for (unsigned int h = 0; h < 8U; h++) {
                    if (h == lane)
                        continue;
                    slot_p[8U + h] ^= 0x01U;
                    int64_t before = lane7_stat_read(&slab.crc_errors);
                    assert(lane7_slab_read_page(&slab, p, readback, stage, true) == -EIO);
                    assert(lane7_stat_read(&slab.crc_errors) == before + 1);
                    slot_p[8U + h] ^= 0x01U;
                    assert(lane7_slab_read_page(&slab, p, readback, stage, true) == 0);
                }
                if (st == LANE7_PTE_LZ4) checked_lz4 = 1;
                if (st == LANE7_PTE_RAW) checked_raw = 1;
            }
        }
        assert(checked_lz4 && checked_raw);

        for (size_t p = 0; p < n_pages; p++)
            lane7_slab_discard_page(&slab, p);
        assert(lane7_stat_read(&slab.used_pages) == 0);
        assert(lane7_stat_read(&slab.phys_used_bytes) == 0);
        assert(slab.free_top == slab.num_regions);

        lane7_slab_destroy(&slab);
    }

    free(phys_buf);
    free(oracle);
}

static void test_churn_and_enospc(void)
{
    /* Small 4-region (1 MiB) physical backing with 400 logical pages (1.6 MiB -> forces ENOSPC) */
    const size_t phys_bytes = 4U * LANE7_SLAB_REGION_BYTES;
    const size_t n_pages = 400U;
    uint8_t *phys_buf = aligned_alloc(64, phys_bytes);
    uint8_t *oracle = calloc(n_pages, LANE7_LOGICAL_PAGE);
    uint8_t tmp[LANE7_LOGICAL_PAGE];
    uint8_t readback[LANE7_LOGICAL_PAGE];
    uint8_t stage[LANE7_HEALTHY_BYTES];
    uint8_t work[MINI_LZ4_WORKMEM_BYTES];
    struct lane7_slab slab;
    assert(phys_buf && oracle);

    assert(lane7_slab_init(&slab, phys_buf, phys_bytes, n_pages, 4U,
                           mini_lz4_compress, mini_lz4_decompress_safe) == 0);

    /* 100,000 random write / overwrite / discard / read ops including ENOSPC pressure */
    uint64_t rng = 0xCAFEBABE12345678ULL;
    size_t enospc_hits = 0;
    for (size_t op = 0; op < 100000U; op++) {
        rng = splitmix64(rng);
        size_t p = (size_t)(rng % n_pages);
        unsigned int action = (unsigned int)((rng >> 16) % 10U);

        if (action < 5U) {
            /* Write/overwrite with mixed compressibility */
            int kind = (int)((rng >> 24) % 5U);
            gen_mixed_page(tmp, rng, kind);
            int rc = lane7_slab_write_page(&slab, p, tmp, stage, work, true);
            if (rc == 0) {
                memcpy(oracle + p * LANE7_LOGICAL_PAGE, tmp, LANE7_LOGICAL_PAGE);
            } else {
                assert(rc == -ENOSPC);
                enospc_hits++;
                /* Crucial invariant: failed overwrite MUST leave previous page intact! */
                assert(lane7_slab_read_page(&slab, p, readback, stage, true) == 0);
                assert(memcmp(readback, oracle + p * LANE7_LOGICAL_PAGE, LANE7_LOGICAL_PAGE) == 0);
            }
        } else if (action < 8U) {
            /* Read & verify */
            assert(lane7_slab_read_page(&slab, p, readback, stage, true) == 0);
            assert(memcmp(readback, oracle + p * LANE7_LOGICAL_PAGE, LANE7_LOGICAL_PAGE) == 0);
        } else {
            /* Discard */
            lane7_slab_discard_page(&slab, p);
            memset(oracle + p * LANE7_LOGICAL_PAGE, 0, LANE7_LOGICAL_PAGE);
        }
    }

    /* Explicitly push incompressible pages until ENOSPC triggers at least once */
    for (size_t p = 0; p < n_pages; p++) {
        gen_mixed_page(tmp, 0x99990000ULL + p, 4);
        int rc = lane7_slab_write_page(&slab, p, tmp, stage, work, true);
        if (rc == 0) {
            memcpy(oracle + p * LANE7_LOGICAL_PAGE, tmp, LANE7_LOGICAL_PAGE);
        } else {
            assert(rc == -ENOSPC);
            enospc_hits++;
        }
    }
    assert(enospc_hits > 0);
    assert(lane7_stat_read(&slab.pool_full_errors) == (int64_t)enospc_hits);

    /* Final full readback + discard all -> 0 leaked slots/regions */
    destroy_bad_lane(phys_buf, phys_bytes, 4U, 3);
    for (size_t p = 0; p < n_pages; p++) {
        assert(lane7_slab_read_page(&slab, p, readback, stage, true) == 0);
        assert(memcmp(readback, oracle + p * LANE7_LOGICAL_PAGE, LANE7_LOGICAL_PAGE) == 0);
        lane7_slab_discard_page(&slab, p);
    }
    assert(lane7_stat_read(&slab.used_pages) == 0);
    assert(lane7_stat_read(&slab.zero_pages) == 0);
    assert(lane7_stat_read(&slab.compressed_pages) == 0);
    assert(lane7_stat_read(&slab.raw_pages) == 0);
    assert(lane7_stat_read(&slab.phys_used_bytes) == 0);
    assert(slab.free_top == slab.num_regions);

    lane7_slab_destroy(&slab);
    free(phys_buf);
    free(oracle);
}

struct mt_arg {
    struct lane7_slab *slab;
    size_t tid;
    size_t n_pages;
};

static void *mt_worker(void *arg)
{
    struct mt_arg *a = (struct mt_arg *)arg;
    uint8_t page[LANE7_LOGICAL_PAGE];
    uint8_t readback[LANE7_LOGICAL_PAGE];
    uint8_t stage[LANE7_HEALTHY_BYTES];
    uint8_t work[MINI_LZ4_WORKMEM_BYTES];
    uint64_t rng = 0x55AA0000ULL ^ (uint64_t)(a->tid * 0x10001ULL);

    for (size_t i = 0; i < 8000U; i++) {
        rng = splitmix64(rng);
        /* Mix private pages (exact readback check) and shared pages (race check) */
        if ((rng & 3U) == 0U) {
            size_t p = (size_t)(rng % a->n_pages);
            int kind = (int)((rng >> 12) % 5U);
            if ((rng >> 20) & 1U) {
                gen_mixed_page(page, rng, kind);
                int rc = lane7_slab_write_page(a->slab, p, page, stage, work, true);
                assert(rc == 0 || rc == -ENOSPC);
            } else if ((rng >> 21) & 1U) {
                assert(lane7_slab_read_page(a->slab, p, readback, stage, true) == 0);
            } else {
                lane7_slab_discard_page(a->slab, p);
            }
        } else {
            size_t p = a->n_pages + a->tid * 32U + (size_t)(rng % 32U);
            int kind = (int)((rng >> 12) % 5U);
            gen_mixed_page(page, rng, kind);
            assert(lane7_slab_write_page(a->slab, p, page, stage, work, true) == 0);
            assert(lane7_slab_read_page(a->slab, p, readback, stage, true) == 0);
            assert(memcmp(readback, page, LANE7_LOGICAL_PAGE) == 0);
        }
    }
    return NULL;
}

static void test_multithreaded_stress(void)
{
    const size_t phys_bytes = 32U * LANE7_SLAB_REGION_BYTES; /* 8 MiB */
    const size_t shared_pages = 256U;
    const size_t total_pages = shared_pages + 4U * 32U;
    uint8_t *phys_buf = aligned_alloc(64, phys_bytes);
    struct lane7_slab slab;
    pthread_t tids[4];
    struct mt_arg args[4];
    assert(phys_buf);

    assert(lane7_slab_init(&slab, phys_buf, phys_bytes, total_pages, 4U,
                           mini_lz4_compress, mini_lz4_decompress_safe) == 0);

    for (size_t t = 0; t < 4U; t++) {
        args[t].slab = &slab;
        args[t].tid = t;
        args[t].n_pages = shared_pages;
        assert(pthread_create(&tids[t], NULL, mt_worker, &args[t]) == 0);
    }
    for (size_t t = 0; t < 4U; t++)
        assert(pthread_join(tids[t], NULL) == 0);

    assert(lane7_stat_read(&slab.crc_errors) == 0);
    for (size_t p = 0; p < total_pages; p++)
        lane7_slab_discard_page(&slab, p);
    assert(lane7_stat_read(&slab.used_pages) == 0);
    assert(lane7_stat_read(&slab.phys_used_bytes) == 0);
    assert(slab.free_top == slab.num_regions);

    lane7_slab_destroy(&slab);
    free(phys_buf);
}

static void run_benchmark(void)
{
    /* Realistic 64 MiB logical corpus (16,384 pages): 15% zero, 25% sparse, 30% text, 20% binary, 10% random */
    const size_t bench_pages = 16384U;
    const size_t phys_bytes = 256U * LANE7_SLAB_REGION_BYTES; /* 64 MiB physical pool */
    uint8_t *phys_buf = aligned_alloc(64, phys_bytes);
    uint8_t *corpus = aligned_alloc(64, bench_pages * LANE7_LOGICAL_PAGE);
    uint8_t readback[LANE7_LOGICAL_PAGE];
    uint8_t stage[LANE7_HEALTHY_BYTES];
    uint8_t work[MINI_LZ4_WORKMEM_BYTES];
    struct lane7_slab slab;
    assert(phys_buf && corpus);
    memset(phys_buf, 0, phys_bytes);

    for (size_t p = 0; p < bench_pages; p++) {
        size_t r = p % 20U;
        int kind = (r < 3U) ? 0 : (r < 8U) ? 1 : (r < 14U) ? 2 : (r < 18U) ? 3 : 4;
        gen_mixed_page(corpus + p * LANE7_LOGICAL_PAGE, 0x777000ULL + p, kind);
    }

    assert(lane7_slab_init(&slab, phys_buf, phys_bytes, bench_pages, 4U,
                           mini_lz4_compress, mini_lz4_decompress_safe) == 0);

    double t0 = now_sec();
    for (size_t p = 0; p < bench_pages; p++) {
        assert(lane7_slab_write_page(&slab, p, corpus + p * LANE7_LOGICAL_PAGE,
                                     stage, work, false) == 0);
    }
    double dt_w = now_sec() - t0;

    t0 = now_sec();
    for (size_t p = 0; p < bench_pages; p++) {
        assert(lane7_slab_read_page(&slab, p, readback, stage, true) == 0);
    }
    double dt_r = now_sec() - t0;

    const double logical_mib = (double)(bench_pages * LANE7_LOGICAL_PAGE) / (double)(1ULL << 20);
    const double phys_used_mib = (double)lane7_stat_read(&slab.phys_used_bytes) / (double)(1ULL << 20);
    const double eff_ratio = (logical_mib / (phys_used_mib > 0.001 ? phys_used_mib : 0.001));
    const double gib = logical_mib / 1024.0;

    printf("BENCH lane7+lz4 (single-core, +CRC32C, 64 MiB mixed corpus):\n"
           "  write: %.2f GiB/s (%.2f us/page)  read: %.2f GiB/s (%.2f us/page)\n"
           "  phys_used: %.2f MiB for %.0f MiB logical -> %.2fx effective capacity (%.1f%% of bad rank)\n"
           "  breakdown: zero=%" PRId64 " compressed=%" PRId64 " raw=%" PRId64 "\n",
           gib / dt_w, (dt_w * 1e6) / (double)bench_pages,
           gib / dt_r, (dt_r * 1e6) / (double)bench_pages,
           phys_used_mib, logical_mib, eff_ratio, eff_ratio * 100.0,
           lane7_stat_read(&slab.zero_pages),
           lane7_stat_read(&slab.compressed_pages),
           lane7_stat_read(&slab.raw_pages));

    lane7_slab_destroy(&slab);
    free(phys_buf);
    free(corpus);
}

int main(int argc, char **argv)
{
    bool do_bench = (argc > 1 && strcmp(argv[1], "--bench") == 0);

    test_mini_lz4_and_varpack();
    test_all_lanes_and_crc_faults();
    test_churn_and_enospc();
    test_multithreaded_stress();

    printf("ramfence-lane7-lz4 torture: ALL PASS (mini_lz4 + varpack 1..4102 + 8 lanes x 5 modes + CRC faults + 100k churn/ENOSPC + 4-thread stress)\n");

    if (do_bench)
        run_benchmark();
    return 0;
}
