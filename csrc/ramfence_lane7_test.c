/*
 * ramfence_lane7_test.c — Exhaustive fault-injection torture test & GB/s benchmark
 * for kmod/ramfence_lane7_core.h (7/8th-lane single-chip DRAM isolation).
 *
 * Proves:
 *   1. For EVERY bad_lane in 0..7, destroying 100% of that byte lane across the entire
 *      physical backing buffer (0x00, 0xFF, 0xAA, and random PRNG garbage) causes ZERO
 *      bit errors and ZERO CRC32C errors on readback.
 *   2. Flipping 1 single bit on ANY of the 7 healthy lanes immediately triggers CRC32C
 *      detection (`false` -> -EIO in the kernel driver).
 *   3. Scalar and AVX2 (`vpshufb`) implementations produce bit-for-bit identical physical
 *      slots and unpacked pages across all 8 lanes.
 *   4. Measures real single-core write (pack+CRC32C) and read (unpack+CRC32C) GB/s.
 */

#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../kmod/ramfence_lane7_core.h"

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

static void fill_page_random(uint8_t *buf, uint64_t seed)
{
    uint64_t *w = (uint64_t *)buf;
    for (size_t i = 0; i < LANE7_LOGICAL_PAGE / 8; i++)
        w[i] = splitmix64(seed ^ i);
}

static void destroy_bad_lane(uint8_t *phys_buf, size_t phys_bytes, unsigned int bad_lane, int mode)
{
    for (size_t off = bad_lane; off < phys_bytes; off += 8) {
        if (mode == 0)
            phys_buf[off] = 0x00;
        else if (mode == 1)
            phys_buf[off] = 0xFF;
        else if (mode == 2)
            phys_buf[off] = 0xAA;
        else
            phys_buf[off] = (uint8_t)splitmix64(off ^ 0xDEAD0000ULL);
    }
}

int main(int argc, char **argv)
{
    bool run_bench = (argc > 1 && strcmp(argv[1], "--bench") == 0);
    const size_t test_pages = 64;
    const size_t phys_bytes = test_pages * LANE7_PHYS_SLOT;

    uint8_t *phys_scalar = aligned_alloc(64, phys_bytes);
    uint8_t *phys_avx2 = aligned_alloc(64, phys_bytes);
    uint8_t *orig_pages = aligned_alloc(64, test_pages * LANE7_LOGICAL_PAGE);
    uint8_t *readback = aligned_alloc(64, LANE7_LOGICAL_PAGE);
    assert(phys_scalar && phys_avx2 && orig_pages && readback);

    for (size_t p = 0; p < test_pages; p++)
        fill_page_random(orig_pages + p * LANE7_LOGICAL_PAGE, 0xCAFE0000ULL + p);

#ifdef __AVX2__
    bool have_avx2 = __builtin_cpu_supports("avx2") != 0;
#else
    bool have_avx2 = false;
#endif

    assert(lane7_crc32c_sw((const uint8_t *)LANE7_CRC32C_CHECK_STR, 9) == LANE7_CRC32C_CHECK_VAL);
    assert(lane7_crc32c((const uint8_t *)LANE7_CRC32C_CHECK_STR, 9) == LANE7_CRC32C_CHECK_VAL);

    /* 1. Exhaustive torture across ALL 8 byte lanes (0..7) and 5 destructive chip failure modes */
    for (unsigned int lane = 0; lane < 8; lane++) {
        memset(phys_scalar, 0xCC, phys_bytes);
        memset(phys_avx2, 0xCC, phys_bytes);

        for (size_t p = 0; p < test_pages; p++) {
            lane7_write_page_scalar(phys_scalar + p * LANE7_PHYS_SLOT,
                                    orig_pages + p * LANE7_LOGICAL_PAGE, lane);
#ifdef __AVX2__
            if (have_avx2) {
                lane7_write_page_avx2(phys_avx2 + p * LANE7_PHYS_SLOT,
                                      orig_pages + p * LANE7_LOGICAL_PAGE, lane);
                assert(memcmp(phys_scalar + p * LANE7_PHYS_SLOT,
                              phys_avx2 + p * LANE7_PHYS_SLOT,
                              LANE7_PHYS_SLOT) == 0);
            }
#endif
        }

        /* Completely destroy byte `lane` across ALL 300,032 physical bytes in 5 distinct patterns! */
        for (int mode = 0; mode < 5; mode++) {
            if (mode < 4) {
                destroy_bad_lane(phys_scalar, phys_bytes, lane, mode);
            } else {
                for (size_t p = 0; p < test_pages; p++)
                    lane7_corrupt_bad_lane_slot(phys_scalar + p * LANE7_PHYS_SLOT, lane, (uint8_t)p);
            }
            for (size_t p = 0; p < test_pages; p++) {
                memset(readback, 0, LANE7_LOGICAL_PAGE);
                bool ok = lane7_read_page_scalar(readback, phys_scalar + p * LANE7_PHYS_SLOT, lane, true);
                assert(ok);
                assert(memcmp(readback, orig_pages + p * LANE7_LOGICAL_PAGE, LANE7_LOGICAL_PAGE) == 0);
#ifdef __AVX2__
                if (have_avx2) {
                    memset(readback, 0, LANE7_LOGICAL_PAGE);
                    bool ok2 = lane7_read_page_avx2(readback, phys_scalar + p * LANE7_PHYS_SLOT, lane, true);
                    assert(ok2);
                    assert(memcmp(readback, orig_pages + p * LANE7_LOGICAL_PAGE, LANE7_LOGICAL_PAGE) == 0);
                }
#endif
            }
        }

        /* 2. Flip 1 bit on EVERY healthy lane (j != lane) -> CRC32C MUST detect and reject! */
        for (unsigned int healthy = 0; healthy < 8; healthy++) {
            if (healthy == lane)
                continue;
            size_t flip_off = 8 * 100 + healthy;
            phys_scalar[flip_off] ^= 0x01;
            bool ok = lane7_read_page_scalar(readback, phys_scalar, lane, true);
            assert(!ok);
#ifdef __AVX2__
            if (have_avx2) {
                bool ok2 = lane7_read_page_avx2(readback, phys_scalar, lane, true);
                assert(!ok2);
            }
#endif
            phys_scalar[flip_off] ^= 0x01;  /* restore */
            assert(lane7_read_page_scalar(readback, phys_scalar, lane, true));
        }
    }

    printf("ramfence-lane7 torture: ALL PASS (RFC 3720 CRC32C + all 8 lanes x 5 dead-chip destruction modes + 56 healthy-lane CRC32C checks, avx2=%s)\n",
           have_avx2 ? "yes" : "no");

    /* 3. Optional real throughput benchmark (64 MiB logical payload = 16,384 pages) */
    if (run_bench) {
        const size_t bench_pages = 16384; /* 64 MiB logical = 73.25 MiB physical */
        uint8_t *bp = aligned_alloc(64, bench_pages * LANE7_PHYS_SLOT);
        uint8_t *src = aligned_alloc(64, LANE7_LOGICAL_PAGE);
        uint8_t *dst = aligned_alloc(64, LANE7_LOGICAL_PAGE);
        assert(bp && src && dst);
        memset(bp, 0, bench_pages * LANE7_PHYS_SLOT); /* pre-fault backing RAM before timing */
        fill_page_random(src, 0x12345678ULL);
        const double gib = (double)(bench_pages * LANE7_LOGICAL_PAGE) / (double)(1ULL << 30);

        double t0 = now_sec();
        for (size_t p = 0; p < bench_pages; p++)
            lane7_write_page_scalar(bp + p * LANE7_PHYS_SLOT, src, 4);
        double dt_sw = now_sec() - t0;

        t0 = now_sec();
        for (size_t p = 0; p < bench_pages; p++)
            assert(lane7_read_page_scalar(dst, bp + p * LANE7_PHYS_SLOT, 4, true));
        double dt_sr = now_sec() - t0;

        printf("BENCH scalar (single-core, +CRC32C): write=%.2f GiB/s  read=%.2f GiB/s\n",
               gib / dt_sw, gib / dt_sr);

#ifdef __AVX2__
        if (have_avx2) {
            t0 = now_sec();
            for (size_t p = 0; p < bench_pages; p++)
                lane7_write_page_avx2(bp + p * LANE7_PHYS_SLOT, src, 4);
            double dt_aw = now_sec() - t0;

            t0 = now_sec();
            for (size_t p = 0; p < bench_pages; p++)
                assert(lane7_read_page_avx2(dst, bp + p * LANE7_PHYS_SLOT, 4, true));
            double dt_ar = now_sec() - t0;

            printf("BENCH avx2   (single-core, +CRC32C): write=%.2f GiB/s  read=%.2f GiB/s\n",
                   gib / dt_aw, gib / dt_ar);
        }
#endif
        free(bp);
        free(src);
        free(dst);
    }

    free(phys_scalar);
    free(phys_avx2);
    free(orig_pages);
    free(readback);
    return 0;
}
