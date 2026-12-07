/*
 * ramfence_lane7_core.h — Shared 7/8th-lane single-chip-isolating page packer/unpacker.
 *
 * Isolates ONE completely dead DDR4 x8 DRAM chip (`bad_lane` in 0..7) on a reserved
 * physical rank while recovering 87.37% of the rank's capacity from the 7 healthy chips
 * WITH inline per-page CRC32C integrity verification and ZERO cross-page write races.
 *
 * Exact physical-to-logical slot math (zero internal waste):
 *   - 586 physical 8-byte words = 4,688 physical bytes (exact 16-byte aligned!)
 *   - Skipping 1 dead byte lane per 8-byte word yields:
 *       586 * 7 = 4,102 healthy bytes per slot:
 *         [0 .. 4095]    : 4,096-byte logical block (Linux PAGE_SIZE)
 *         [4096 .. 4099] : uint32_t CRC32C (Castagnoli) over the 4,096-byte payload
 *         [4100 .. 4101] : uint16_t magic (0xA55A)
 *   - Net usable capacity: 4096 / 4688 = 87.372% (e.g., 13.98 GiB from a 16 GiB rank).
 *   - Every 4 KiB logical page owns a disjoint 4,688-byte physical slice -> 100% lock-free
 *     across CPU cores for disjoint pages, and byte `bad_lane` is NEVER read or trusted.
 *
 * Works identically in Linux kernel mode (__KERNEL__) and userspace C11 harnesses.
 */
#ifndef RAMFENCE_LANE7_CORE_H
#define RAMFENCE_LANE7_CORE_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#include <linux/version.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#define LANE7_LOGICAL_PAGE      4096U
#define LANE7_HEALTHY_BYTES     4102U  /* 4096 payload + 4 CRC32C + 2 magic = 586 * 7 */
#define LANE7_PHYS_WORDS        586U
#define LANE7_PHYS_SLOT         4688U  /* 586 * 8 bytes (exact multiple of 16) */
#define LANE7_MAGIC             0xA55AU
#define LANE7_CRC32C_CHECK_STR  "123456789"
#define LANE7_CRC32C_CHECK_VAL  0xE3069283U

/* Portable Castagnoli CRC32C (0x82F63B78) — fallback when hardware/kernel CRC32C is absent. */
static inline uint32_t lane7_crc32c_sw(const uint8_t *buf, size_t len)
{
    uint32_t crc = 0xFFFFFFFFU;
    size_t i;

    for (i = 0; i < len; i++) {
        uint32_t c = crc ^ (uint32_t)buf[i];
        int b;
        for (b = 0; b < 8; b++)
            c = (c >> 1) ^ (0x82F63B78U & (uint32_t)(-(int32_t)(c & 1U)));
        crc = c;
    }
    return ~crc;
}

#ifdef __KERNEL__
#if IS_ENABLED(CONFIG_LIBCRC32C) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
#include <linux/crc32c.h>
/* Uses Linux's hardware-accelerated CRC32C (integer-only crc32q on x86-64, no FPU state). */
static inline uint32_t lane7_crc32c(const uint8_t *buf, size_t len)
{
    return crc32c(0xFFFFFFFFU, buf, (unsigned int)len) ^ 0xFFFFFFFFU;
}
#else
static inline uint32_t lane7_crc32c(const uint8_t *buf, size_t len)
{
    return lane7_crc32c_sw(buf, len);
}
#endif
#elif defined(__SSE4_2__) && defined(__x86_64__)
#include <nmmintrin.h>
static inline uint32_t lane7_crc32c(const uint8_t *buf, size_t len)
{
    uint32_t crc = 0xFFFFFFFFU;
    size_t i = 0;

    for (; i + 8 <= len; i += 8) {
        uint64_t w;
        memcpy(&w, buf + i, 8);
        crc = (uint32_t)_mm_crc32_u64((uint64_t)crc, w);
    }
    for (; i < len; i++)
        crc = _mm_crc32_u8(crc, buf[i]);
    return ~crc;
}
#else
static inline uint32_t lane7_crc32c(const uint8_t *buf, size_t len)
{
    return lane7_crc32c_sw(buf, len);
}
#endif

/*
 * Fault-injection helper: overwrite every byte in `bad_lane` across one 4,688-byte
 * physical slot with varying garbage to prove zero bad-chip leakage under load.
 */
static inline void lane7_corrupt_bad_lane_slot(uint8_t *phys_slot, unsigned int bad_lane,
                                               uint8_t seed)
{
    unsigned int lane = bad_lane & 7U;
    size_t w;

    for (w = 0; w < LANE7_PHYS_WORDS; w++)
        phys_slot[w * 8U + lane] = (uint8_t)(0xA5U ^ seed ^ (uint8_t)w);
}

static inline uint64_t lane7_low_mask(unsigned int bad_lane)
{
    unsigned int shift = (bad_lane & 7U) * 8U;
    return shift == 0U ? 0ULL : ((1ULL << shift) - 1ULL);
}

/*
 * Pack 7 healthy bytes (in bits [55:0] of `h`) into an 8-byte physical word
 * with byte `bad_lane` set to 0x00. Pure 3-op branchless ALU sequence.
 */
static inline uint64_t lane7_pack_word(uint64_t h56, uint64_t low_mask)
{
    uint64_t lo = h56 & low_mask;
    uint64_t hi = (h56 & ~low_mask) << 8;
    return lo | hi;
}

/*
 * Unpack 8 physical bytes `p64` into 7 healthy bytes (bits [55:0]), completely
 * discarding physical byte `bad_lane` regardless of what garbage sits in it.
 */
static inline uint64_t lane7_unpack_word(uint64_t p64, uint64_t low_mask)
{
    uint64_t lo = p64 & low_mask;
    uint64_t hi = (p64 >> 8) & ~low_mask;
    return (lo | hi) & 0x00FFFFFFFFFFFFFFULL;
}

static inline uint64_t lane7_num_pages(uint64_t phys_size)
{
    return phys_size / (uint64_t)LANE7_PHYS_SLOT;
}

/*
 * Write one 4 KiB logical page + inline CRC32C + magic into its disjoint 4,688-byte
 * physical slot, skipping `bad_lane` in every 8-byte physical word.
 */
static inline void lane7_write_page_scalar(uint8_t *phys_slot, const uint8_t *src4k,
                                           unsigned int bad_lane)
{
    uint64_t low_mask = lane7_low_mask(bad_lane);
    uint64_t *dst64 = (uint64_t *)phys_slot;
    uint32_t crc = lane7_crc32c(src4k, LANE7_LOGICAL_PAGE);
    uint8_t tail[7];
    size_t w;

    /* 584 full 7-byte chunks using 8-byte unaligned loads (583*7 + 8 = 4089 <= 4096) */
    for (w = 0; w < 584U; w++) {
        uint64_t h;
        memcpy(&h, src4k + w * 7U, 8U);
        h &= 0x00FFFFFFFFFFFFFFULL;
        dst64[w] = lane7_pack_word(h, low_mask);
    }
    /* Word 584: bytes [4088..4094] (7 bytes, safe 7-byte tail load) */
    {
        uint64_t h = 0;
        memcpy(&h, src4k + 584U * 7U, 7U);
        dst64[584] = lane7_pack_word(h, low_mask);
    }

    /* Word 585 holds: payload[4095] (1 B) + crc32c (4 B) + magic 0xA55A (2 B) = 7 B exact! */
    tail[0] = src4k[4095];
    tail[1] = (uint8_t)(crc & 0xFFU);
    tail[2] = (uint8_t)((crc >> 8) & 0xFFU);
    tail[3] = (uint8_t)((crc >> 16) & 0xFFU);
    tail[4] = (uint8_t)((crc >> 24) & 0xFFU);
    tail[5] = (uint8_t)(LANE7_MAGIC & 0xFFU);
    tail[6] = (uint8_t)((LANE7_MAGIC >> 8) & 0xFFU);
    {
        uint64_t h = 0;
        memcpy(&h, tail, 7U);
        dst64[585] = lane7_pack_word(h, low_mask);
    }
}

/*
 * Read one 4 KiB logical page from its 4,688-byte physical slot, ignoring `bad_lane`.
 * Returns true on success; false if `verify_crc` is set and magic or CRC32C mismatches.
 */
static inline bool lane7_read_page_scalar(uint8_t *dst4k, const uint8_t *phys_slot,
                                          unsigned int bad_lane, bool verify_crc)
{
    uint64_t low_mask = lane7_low_mask(bad_lane);
    const uint64_t *src64 = (const uint64_t *)phys_slot;
    uint8_t tail[7];
    uint32_t stored_crc;
    uint16_t magic;
    size_t w;

    /* 584 chunks using 8-byte unaligned stores (next iteration overwrites the 8th byte) */
    for (w = 0; w < 584U; w++) {
        uint64_t h = lane7_unpack_word(src64[w], low_mask);
        memcpy(dst4k + w * 7U, &h, 8U);
    }
    {
        uint64_t h = lane7_unpack_word(src64[584], low_mask);
        memcpy(dst4k + 584U * 7U, &h, 7U);
    }
    {
        uint64_t h = lane7_unpack_word(src64[585], low_mask);
        memcpy(tail, &h, 7U);
    }
    dst4k[4095] = tail[0];

    if (!verify_crc)
        return true;

    stored_crc = (uint32_t)tail[1]
               | ((uint32_t)tail[2] << 8)
               | ((uint32_t)tail[3] << 16)
               | ((uint32_t)tail[4] << 24);
    magic = (uint16_t)tail[5] | ((uint16_t)tail[6] << 8);
    if (magic != LANE7_MAGIC)
        return false;
    return lane7_crc32c(dst4k, LANE7_LOGICAL_PAGE) == stored_crc;
}

static inline bool lane7_is_zero_page(const uint8_t *src4k)
{
    uint64_t acc = 0;
    size_t i;

    for (i = 0; i < LANE7_LOGICAL_PAGE; i += 8U) {
        uint64_t w;
        memcpy(&w, src4k + i, 8U);
        acc |= w;
    }
    return acc == 0ULL;
}

static inline size_t lane7_phys_bytes_for_healthy(size_t healthy_bytes)
{
    return ((healthy_bytes + 6U) / 7U) * 8U;
}

/*
 * Pack `nbytes` healthy bytes from `src` into `((nbytes + 6) / 7) * 8` physical bytes
 * at 8-byte-aligned `phys_dst`, skipping `bad_lane` in every 8-byte physical word.
 */
static inline void lane7_pack_bytes_scalar(uint8_t *phys_dst, const uint8_t *src,
                                           size_t nbytes, unsigned int bad_lane)
{
    uint64_t low_mask = lane7_low_mask(bad_lane);
    uint64_t *dst64 = (uint64_t *)phys_dst;
    size_t full_words = nbytes / 7U;
    size_t rem = nbytes % 7U;
    size_t fast_words = (nbytes >= 8U) ? ((nbytes - 1U) / 7U) : 0U;
    size_t w;

    if (fast_words > full_words)
        fast_words = full_words;

    for (w = 0; w < fast_words; w++) {
        uint64_t h;
        memcpy(&h, src + w * 7U, 8U);
        h &= 0x00FFFFFFFFFFFFFFULL;
        dst64[w] = lane7_pack_word(h, low_mask);
    }
    for (; w < full_words; w++) {
        uint64_t h = 0;
        memcpy(&h, src + w * 7U, 7U);
        dst64[w] = lane7_pack_word(h, low_mask);
    }
    if (rem > 0U) {
        uint64_t h = 0;
        memcpy(&h, src + full_words * 7U, rem);
        dst64[full_words] = lane7_pack_word(h, low_mask);
    }
}

/*
 * Unpack `nbytes` healthy bytes into `dst` from `((nbytes + 6) / 7) * 8` physical bytes
 * at 8-byte-aligned `phys_src`, completely discarding `bad_lane`.
 */
static inline void lane7_unpack_bytes_scalar(uint8_t *dst, const uint8_t *phys_src,
                                             size_t nbytes, unsigned int bad_lane)
{
    uint64_t low_mask = lane7_low_mask(bad_lane);
    const uint64_t *src64 = (const uint64_t *)phys_src;
    size_t full_words = nbytes / 7U;
    size_t rem = nbytes % 7U;
    size_t fast_words = (nbytes >= 8U) ? ((nbytes - 1U) / 7U) : 0U;
    size_t w;

    if (fast_words > full_words)
        fast_words = full_words;

    for (w = 0; w < fast_words; w++) {
        uint64_t h = lane7_unpack_word(src64[w], low_mask);
        memcpy(dst + w * 7U, &h, 8U);
    }
    for (; w < full_words; w++) {
        uint64_t h = lane7_unpack_word(src64[w], low_mask);
        memcpy(dst + w * 7U, &h, 7U);
    }
    if (rem > 0U) {
        uint64_t h = lane7_unpack_word(src64[full_words], low_mask);
        memcpy(dst + full_words * 7U, &h, rem);
    }
}

static inline void lane7_corrupt_bad_lane_bytes(uint8_t *phys_buf, size_t phys_len,
                                                unsigned int bad_lane, uint8_t seed)
{
    unsigned int lane = bad_lane & 7U;
    size_t nwords = phys_len / 8U;
    size_t w;

    for (w = 0; w < nwords; w++)
        phys_buf[w * 8U + lane] = (uint8_t)(0xA5U ^ seed ^ (uint8_t)w);
}

#if !defined(__KERNEL__) && defined(__AVX2__)
#include <immintrin.h>

/*
 * Build 16-byte shuffle mask mapping 14 logical bytes (two 7-byte chunks) -> 16 physical bytes
 * (two 8-byte words), inserting 0x00 (high bit set in pshufb mask = 0x80) at `bad_lane` in both words.
 */
static inline __m256i lane7_avx2_pack_mask(unsigned int bad_lane)
{
    uint8_t m[16];
    int in_idx = 0;
    for (int p = 0; p < 8; p++) {
        m[p] = (p == (int)bad_lane) ? 0x80U : (uint8_t)(in_idx++);
    }
    for (int p = 0; p < 8; p++) {
        m[8 + p] = (p == (int)bad_lane) ? 0x80U : (uint8_t)(in_idx++);
    }
    __m128i m128 = _mm_loadu_si128((const __m128i *)m);
    return _mm256_broadcastsi128_si256(m128);
}

/*
 * Build 16-byte shuffle mask mapping 16 physical bytes (two 8-byte words) -> 14 compact healthy bytes
 * in bytes [0..13] (completely discarding byte `bad_lane` and byte `8 + bad_lane`).
 */
static inline __m256i lane7_avx2_unpack_mask(unsigned int bad_lane)
{
    uint8_t m[16];
    int out_idx = 0;
    for (int p = 0; p < 8; p++) {
        if (p != (int)bad_lane)
            m[out_idx++] = (uint8_t)p;
    }
    for (int p = 0; p < 8; p++) {
        if (p != (int)bad_lane)
            m[out_idx++] = (uint8_t)(8 + p);
    }
    m[14] = 0x80U;
    m[15] = 0x80U;
    __m128i m128 = _mm_loadu_si128((const __m128i *)m);
    return _mm256_broadcastsi128_si256(m128);
}

static inline void lane7_write_page_avx2(uint8_t *phys_slot, const uint8_t *src4k,
                                         unsigned int bad_lane)
{
    __m256i pmask = lane7_avx2_pack_mask(bad_lane);
    uint64_t low_mask = lane7_low_mask(bad_lane);
    uint64_t *dst64 = (uint64_t *)phys_slot;
    uint32_t crc = lane7_crc32c(src4k, LANE7_LOGICAL_PAGE);
    uint8_t tail[7];
    size_t w = 0;

    /* Process 4 physical words (28 logical bytes -> 32 physical bytes) per AVX2 vpshufb! */
    /* Stop at w = 580 (580*7 = 4060; 580*7 + 16 = 4076 <= 4096, safe 16-byte unaligned loads!) */
    for (; w + 4U <= 580U; w += 4U) {
        __m128i lo14 = _mm_loadu_si128((const __m128i *)(src4k + w * 7U));
        __m128i hi14 = _mm_loadu_si128((const __m128i *)(src4k + (w + 2U) * 7U));
        __m256i v = _mm256_inserti128_si256(_mm256_castsi128_si256(lo14), hi14, 1);
        __m256i packed = _mm256_shuffle_epi8(v, pmask);
        _mm256_storeu_si256((__m256i *)(phys_slot + w * 8U), packed);
    }
    for (; w < 585U; w++) {
        uint64_t h = 0;
        memcpy(&h, src4k + w * 7U, 7U);
        dst64[w] = lane7_pack_word(h, low_mask);
    }

    tail[0] = src4k[4095];
    tail[1] = (uint8_t)(crc & 0xFFU);
    tail[2] = (uint8_t)((crc >> 8) & 0xFFU);
    tail[3] = (uint8_t)((crc >> 16) & 0xFFU);
    tail[4] = (uint8_t)((crc >> 24) & 0xFFU);
    tail[5] = (uint8_t)(LANE7_MAGIC & 0xFFU);
    tail[6] = (uint8_t)((LANE7_MAGIC >> 8) & 0xFFU);
    {
        uint64_t h = 0;
        memcpy(&h, tail, 7U);
        dst64[585] = lane7_pack_word(h, low_mask);
    }
}

static inline bool lane7_read_page_avx2(uint8_t *dst4k, const uint8_t *phys_slot,
                                        unsigned int bad_lane, bool verify_crc)
{
    __m256i umask = lane7_avx2_unpack_mask(bad_lane);
    uint64_t low_mask = lane7_low_mask(bad_lane);
    const uint64_t *src64 = (const uint64_t *)phys_slot;
    uint8_t tail[7];
    uint32_t stored_crc;
    uint16_t magic;
    size_t w = 0;

    /* 4 physical words (32 B) -> 28 compact logical bytes per vpshufb! */
    for (; w + 4U <= 580U; w += 4U) {
        __m256i raw = _mm256_loadu_si256((const __m256i *)(phys_slot + w * 8U));
        __m256i unpacked = _mm256_shuffle_epi8(raw, umask);
        __m128i lo14 = _mm256_castsi256_si128(unpacked);
        __m128i hi14 = _mm256_extracti128_si256(unpacked, 1);
        /* Safe 16-byte stores (each overwrites 2 bytes that the next iteration immediately fills;
         * final iteration writes through byte 580*7 + 2 = 4062 < 4096). */
        _mm_storeu_si128((__m128i *)(dst4k + w * 7U), lo14);
        _mm_storeu_si128((__m128i *)(dst4k + (w + 2U) * 7U), hi14);
    }
    for (; w < 585U; w++) {
        uint64_t h = lane7_unpack_word(src64[w], low_mask);
        memcpy(dst4k + w * 7U, &h, 7U);
    }
    {
        uint64_t h = lane7_unpack_word(src64[585], low_mask);
        memcpy(tail, &h, 7U);
    }
    dst4k[4095] = tail[0];

    if (!verify_crc)
        return true;

    stored_crc = (uint32_t)tail[1]
               | ((uint32_t)tail[2] << 8)
               | ((uint32_t)tail[3] << 16)
               | ((uint32_t)tail[4] << 24);
    magic = (uint16_t)tail[5] | ((uint16_t)tail[6] << 8);
    if (magic != LANE7_MAGIC)
        return false;
    return lane7_crc32c(dst4k, LANE7_LOGICAL_PAGE) == stored_crc;
}
#endif /* !__KERNEL__ && __AVX2__ */

#endif /* RAMFENCE_LANE7_CORE_H */
