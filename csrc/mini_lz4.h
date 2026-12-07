/* SPDX-License-Identifier: MIT */
/*
 * mini_lz4.h — Self-contained, zero-dependency standard LZ4 raw block codec for
 * userspace C11 testing & benchmarking (wire-compatible with Linux <linux/lz4.h>).
 *
 * Implements the official LZ4 raw block specification:
 *   - mini_lz4_compress(): greedy 12-bit hash table (4096 x uint16_t = 8 KiB workmem),
 *     returns compressed length > 0 or 0 if output would exceed `dst_cap`.
 *   - mini_lz4_decompress_safe(): fully bounds-checked decoder, returns decompressed
 *     byte count >= 0 or -1 on any truncated/corrupt input.
 */
#ifndef RAMFENCE_MINI_LZ4_H
#define RAMFENCE_MINI_LZ4_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MINI_LZ4_HASH_LOG      12U
#define MINI_LZ4_HASH_SIZE     (1U << MINI_LZ4_HASH_LOG)
#define MINI_LZ4_WORKMEM_BYTES (MINI_LZ4_HASH_SIZE * sizeof(uint16_t))
#define MINI_LZ4_MINMATCH      4U
#define MINI_LZ4_LASTLITERALS  5U
#define MINI_LZ4_MFLIMIT       12U

static inline uint32_t mini_lz4_read32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4U);
    return v;
}

static inline uint32_t mini_lz4_hash4(uint32_t v)
{
    return (v * 2654435761U) >> (32U - MINI_LZ4_HASH_LOG);
}

static inline int mini_lz4_emit_len(uint8_t **op, uint8_t *oend, size_t extra)
{
    while (extra >= 255U) {
        if (*op >= oend)
            return -1;
        *(*op)++ = 255U;
        extra -= 255U;
    }
    if (*op >= oend)
        return -1;
    *(*op)++ = (uint8_t)extra;
    return 0;
}

static inline int mini_lz4_compress(const uint8_t *src, uint8_t *dst, int src_len,
                                    int dst_cap, void *workmem)
{
    uint16_t *ht = (uint16_t *)workmem;
    const uint8_t *ip = src;
    const uint8_t *anchor = src;
    const uint8_t *iend;
    const uint8_t *mflimit;
    const uint8_t *matchlimit;
    uint8_t *op = dst;
    uint8_t *oend;

    if (!src || !dst || !ht || src_len <= 0 || dst_cap <= 0 || src_len > 65535)
        return 0;

    iend = src + (size_t)src_len;
    oend = dst + (size_t)dst_cap;

    if ((size_t)src_len < MINI_LZ4_MFLIMIT)
        goto emit_last_literals;

    memset(ht, 0, MINI_LZ4_WORKMEM_BYTES);
    mflimit = iend - MINI_LZ4_MFLIMIT;
    matchlimit = iend - MINI_LZ4_LASTLITERALS;

    ht[mini_lz4_hash4(mini_lz4_read32(ip))] = 0U;
    ip++;

    while (ip <= mflimit) {
        uint32_t cur = mini_lz4_read32(ip);
        uint32_t h = mini_lz4_hash4(cur);
        uint16_t ref_pos = ht[h];
        const uint8_t *ref = src + ref_pos;
        ht[h] = (uint16_t)(ip - src);

        if (ref < ip && (size_t)(ip - ref) <= 65535U && mini_lz4_read32(ref) == cur) {
            size_t lit_len = (size_t)(ip - anchor);
            uint8_t *token;
            size_t offset = (size_t)(ip - ref);
            const uint8_t *m_ip = ip + MINI_LZ4_MINMATCH;
            const uint8_t *m_ref = ref + MINI_LZ4_MINMATCH;
            size_t match_extra;

            while (m_ip < matchlimit && *m_ip == *m_ref) {
                m_ip++;
                m_ref++;
            }
            match_extra = (size_t)(m_ip - (ip + MINI_LZ4_MINMATCH));

            if (op >= oend)
                return 0;
            token = op++;

            if (lit_len >= 15U) {
                *token = 0xF0U;
                if (mini_lz4_emit_len(&op, oend, lit_len - 15U) != 0)
                    return 0;
            } else {
                *token = (uint8_t)(lit_len << 4);
            }

            if ((size_t)(oend - op) < lit_len + 2U)
                return 0;
            if (lit_len > 0U) {
                memcpy(op, anchor, lit_len);
                op += lit_len;
            }

            /* 16-bit little-endian match offset */
            op[0] = (uint8_t)(offset & 0xFFU);
            op[1] = (uint8_t)((offset >> 8) & 0xFFU);
            op += 2;

            if (match_extra >= 15U) {
                *token |= 0x0FU;
                if (mini_lz4_emit_len(&op, oend, match_extra - 15U) != 0)
                    return 0;
            } else {
                *token |= (uint8_t)match_extra;
            }

            ip = m_ip;
            anchor = ip;
            if (ip <= mflimit)
                ht[mini_lz4_hash4(mini_lz4_read32(ip - 2))] = (uint16_t)((ip - 2) - src);
        } else {
            ip++;
        }
    }

emit_last_literals:
    {
        size_t last_lit = (size_t)(iend - anchor);
        uint8_t *token;

        if (op >= oend)
            return 0;
        token = op++;
        if (last_lit >= 15U) {
            *token = 0xF0U;
            if (mini_lz4_emit_len(&op, oend, last_lit - 15U) != 0)
                return 0;
        } else {
            *token = (uint8_t)(last_lit << 4);
        }
        if ((size_t)(oend - op) < last_lit)
            return 0;
        if (last_lit > 0U) {
            memcpy(op, anchor, last_lit);
            op += last_lit;
        }
    }
    return (int)(op - dst);
}

static inline int mini_lz4_decompress_safe(const uint8_t *src, uint8_t *dst,
                                           int comp_len, int dst_cap)
{
    const uint8_t *ip = src;
    const uint8_t *iend;
    uint8_t *op = dst;
    uint8_t *oend;

    if (!src || !dst || comp_len <= 0 || dst_cap <= 0)
        return -1;

    iend = src + (size_t)comp_len;
    oend = dst + (size_t)dst_cap;

    while (ip < iend) {
        uint8_t token = *ip++;
        size_t lit_len = (size_t)(token >> 4);
        size_t offset;
        size_t match_len;
        const uint8_t *match_src;
        size_t k;

        if (lit_len == 15U) {
            uint8_t s;
            do {
                if (ip >= iend)
                    return -1;
                s = *ip++;
                lit_len += (size_t)s;
                if (lit_len > (size_t)(oend - op))
                    return -1;
            } while (s == 255U);
        }

        if (lit_len > (size_t)(iend - ip) || lit_len > (size_t)(oend - op))
            return -1;
        if (lit_len > 0U) {
            memcpy(op, ip, lit_len);
            ip += lit_len;
            op += lit_len;
        }

        if (ip == iend)
            break; /* End of LZ4 block */

        if ((size_t)(iend - ip) < 2U)
            return -1;
        offset = (size_t)ip[0] | ((size_t)ip[1] << 8);
        ip += 2;
        if (offset == 0U || offset > (size_t)(op - dst))
            return -1;

        match_len = (size_t)(token & 0x0FU) + MINI_LZ4_MINMATCH;
        if ((token & 0x0FU) == 15U) {
            uint8_t s;
            do {
                if (ip >= iend)
                    return -1;
                s = *ip++;
                match_len += (size_t)s;
                if (match_len > (size_t)(oend - op))
                    return -1;
            } while (s == 255U);
        }

        if (match_len > (size_t)(oend - op))
            return -1;
        match_src = op - offset;
        for (k = 0; k < match_len; k++)
            op[k] = match_src[k];
        op += match_len;
    }

    return (int)(op - dst);
}

#endif /* RAMFENCE_MINI_LZ4_H */
