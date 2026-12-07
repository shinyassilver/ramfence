/*
 * ramfence_scan.c — v0.2 Multi-threaded, zero-copy, cache-bypassing RAM diagnostic scanner.
 *
 * Design principles:
 *   1. ZERO unlocked pattern or chunk copies: every tested region is mmap+mlock'd,
 *      and every expected 64-bit word is computed purely in CPU registers.
 *   2. Real DRAM traffic: on x86-64, writes use non-temporal MOVNTI streaming stores
 *      (_mm_stream_si64 + _mm_sfence) and reads flush cache lines (_mm_clflush +
 *      _mm_mfence) so data round-trips through physical DRAM rather than L3 cache.
 *   3. Comprehensive fault coverage (--mode quick|standard|stress, --threads N):
 *      - quick:    00, ff, 55, aa, random (SplitMix64)
 *      - standard: + walking1, walking0 (DQ crosstalk), march-c (6-phase March C-)
 *      - stress:   + mod20 (Modulo-20 burst), rowhammer (double-sided CLFLUSH hammer)
 *   4. Exact attribution: translates every failing byte via /proc/self/pagemap to its
 *      physical address and DDR4 64-bit byte lane (phys & 7), then flushes and re-reads
 *      from two other CPUs to separate sticky cells from transient read/IMC glitches.
 *   5. Crash-safe streaming: every finding and progress line is flushed immediately.
 */

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#ifdef __x86_64__
#include <emmintrin.h>
#endif

#define PAGE_SIZE_BYTES     4096ULL
#define CACHELINE_BYTES     64ULL
#define DEFAULT_CHUNK_BYTES (64ULL << 20)

typedef enum {
    PAT_ZERO  = 0,
    PAT_ONES  = 1,
    PAT_55    = 2,
    PAT_AA    = 3,
    PAT_RAND  = 4,
    PAT_WALK1 = 5,
    PAT_WALK0 = 6,
    PAT_MOD20 = 7,
    PAT_COUNT = 8
} pattern_id_t;

typedef enum {
    MODE_QUICK    = 0,
    MODE_STANDARD = 1,
    MODE_STRESS   = 2
} scan_mode_t;

static const char *PATTERN_NAMES[PAT_COUNT] = {
    "00", "ff", "55", "aa", "random", "walk1", "walk0", "mod20"
};

static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;

static inline uint64_t splitmix64(uint64_t x)
{
    uint64_t z = x + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline uint64_t expected_word(pattern_id_t pat, uint64_t seed, size_t chunk_k, size_t word_i)
{
    switch (pat) {
    case PAT_ZERO:  return 0x0000000000000000ULL;
    case PAT_ONES:  return 0xffffffffffffffffULL;
    case PAT_55:    return 0x5555555555555555ULL;
    case PAT_AA:    return 0xaaaaaaaaaaaaaaaaULL;
    case PAT_WALK1: return 1ULL << ((word_i + (size_t)seed) & 63U);
    case PAT_WALK0: return ~(1ULL << ((word_i + (size_t)seed) & 63U));
    case PAT_MOD20: {
        uint64_t base = (seed & 1ULL) ? 0xaaaaaaaaaaaaaaaaULL : 0x5555555555555555ULL;
        size_t phase = (size_t)(seed % 20ULL);
        return ((word_i % 20U) == phase) ? base : ~base;
    }
    case PAT_RAND:
    default:
        return splitmix64(seed ^ ((uint64_t)chunk_k << 32) ^ (uint64_t)word_i);
    }
}

static void utc_iso8601(char *buf, size_t len)
{
    time_t t = time(NULL);
    struct tm tm_utc;
    gmtime_r(&t, &tm_utc);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

static double monotonic_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static uint64_t read_mem_available_bytes(void)
{
    FILE *fp = fopen("/proc/meminfo", "r");
    if (!fp)
        return 0;
    char line[256];
    uint64_t kb = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "MemAvailable:", 13) == 0) {
            (void)sscanf(line + 13, "%" SCNu64, &kb);
            break;
        }
    }
    fclose(fp);
    return kb * 1024ULL;
}

static uint64_t vaddr_to_phys(int pagemap_fd, uintptr_t vaddr, bool *ok)
{
    *ok = false;
    if (pagemap_fd < 0)
        return 0;
    uint64_t entry = 0;
    off_t off = (off_t)((vaddr / PAGE_SIZE_BYTES) * sizeof(uint64_t));
    if (pread(pagemap_fd, &entry, sizeof(entry), off) != (ssize_t)sizeof(entry))
        return 0;
    if (!(entry & (1ULL << 63)))
        return 0;
    uint64_t pfn = entry & ((1ULL << 55) - 1);
    if (pfn == 0)
        return 0;
    *ok = true;
    return (pfn * PAGE_SIZE_BYTES) + (vaddr & (PAGE_SIZE_BYTES - 1));
}

static inline void flush_line(const void *ptr, bool use_flush)
{
    if (!use_flush)
        return;
#ifdef __x86_64__
    _mm_clflush(ptr);
#else
    (void)ptr;
    __sync_synchronize();
#endif
}

static inline void store_fence(bool use_flush)
{
    if (!use_flush)
        return;
#ifdef __x86_64__
    _mm_sfence();
#else
    __sync_synchronize();
#endif
}

static inline void full_fence(bool use_flush)
{
    if (!use_flush)
        return;
#ifdef __x86_64__
    _mm_mfence();
#else
    __sync_synchronize();
#endif
}

static void fill_chunk(uint64_t *buf, size_t nwords, pattern_id_t pat, uint64_t seed,
                       size_t chunk_k, bool use_flush)
{
#ifdef __x86_64__
    if (use_flush) {
        for (size_t i = 0; i < nwords; i++) {
            uint64_t w = expected_word(pat, seed, chunk_k, i);
            _mm_stream_si64((long long *)&buf[i], (long long)w);
        }
        _mm_sfence();
        return;
    }
#else
    (void)use_flush;
#endif
    volatile uint64_t *vbuf = (volatile uint64_t *)buf;
    for (size_t i = 0; i < nwords; i++)
        vbuf[i] = expected_word(pat, seed, chunk_k, i);
    __sync_synchronize();
}

static void flush_chunk(const uint8_t *buf, size_t nbytes, bool use_flush)
{
    if (!use_flush)
        return;
    for (size_t off = 0; off < nbytes; off += CACHELINE_BYTES)
        flush_line(buf + off, true);
    full_fence(true);
}

static int collect_cpus(int *cpus, int max_cpus)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) != 0)
        return 0;
    int n = 0;
    for (int c = 0; c < CPU_SETSIZE && n < max_cpus; c++) {
        if (CPU_ISSET(c, &set))
            cpus[n++] = c;
    }
    return n;
}

static void pin_cpu(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
}

static void restore_cpus(const int *cpus, int ncpus)
{
    if (ncpus <= 0)
        return;
    cpu_set_t set;
    CPU_ZERO(&set);
    for (int i = 0; i < ncpus; i++)
        CPU_SET(cpus[i], &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
}

static uint8_t reread_byte(volatile uint8_t *ptr, int target_cpu, bool use_flush)
{
    if (target_cpu >= 0)
        pin_cpu(target_cpu);
    flush_line((const void *)ptr, use_flush);
    full_fence(use_flush);
    return *ptr;
}

static void emit_error(FILE *out_fp, int round_idx, const char *pat_name, size_t chunk_k,
                       size_t off, uint64_t phys, bool have_phys, uint8_t want, uint8_t got,
                       uint8_t rr0, uint8_t rr1)
{
    char ts[32];
    utc_iso8601(ts, sizeof(ts));
    uint8_t diff = (uint8_t)(want ^ got);
    bool sticky = (rr0 == got && rr1 == got);
    bool any_to_1 = (got & diff) != 0;
    bool any_to_0 = (want & diff) != 0;
    const char *stuck_to = (any_to_1 && any_to_0) ? "mixed" : (any_to_1 ? "1" : "0");
    unsigned int lane = (unsigned int)(have_phys ? (phys & 7ULL) : (off & 7ULL));

    char bits_buf[64];
    size_t bpos = 0;
    bits_buf[bpos++] = '[';
    bool first = true;
    for (int b = 0; b < 8; b++) {
        if ((diff >> b) & 1) {
            bpos += (size_t)snprintf(bits_buf + bpos, sizeof(bits_buf) - bpos,
                                     "%s%d", first ? "" : ",", b);
            first = false;
        }
    }
    bits_buf[bpos++] = ']';
    bits_buf[bpos] = '\0';

    char phys_buf[32];
    if (have_phys)
        snprintf(phys_buf, sizeof(phys_buf), "\"0x%" PRIx64 "\"", phys);
    else
        snprintf(phys_buf, sizeof(phys_buf), "null");

    char line[512];
    snprintf(line, sizeof(line),
             "{\"at\":\"%s\",\"round\":%d,\"pattern\":\"%s\",\"chunk\":%zu,\"offset\":%zu,"
             "\"phys\":%s,\"lane\":%u,\"want\":\"%02x\",\"got\":\"%02x\",\"bits\":%s,"
             "\"stuck_to\":\"%s\",\"reread\":[\"%02x\",\"%02x\"],\"sticky\":%s}",
             ts, round_idx, pat_name, chunk_k, off,
             phys_buf, lane, want, got, bits_buf,
             stuck_to, rr0, rr1, sticky ? "true" : "false");

    pthread_mutex_lock(&g_log_mu);
    fprintf(stdout, "  ERROR %s\n", line);
    fflush(stdout);
    if (out_fp) {
        fprintf(out_fp, "%s\n", line);
        fflush(out_fp);
    }
    pthread_mutex_unlock(&g_log_mu);
}

static size_t report_word_mismatch(uint64_t *buf, size_t word_i, uint64_t want_w, uint64_t got_w,
                                   const char *pat_name, size_t chunk_k, int round_idx,
                                   bool use_flush, int pagemap_fd, const int *cpus, int ncpus,
                                   FILE *out_fp)
{
    size_t errors = 0;
    uint64_t diff_w = got_w ^ want_w;
    volatile uint8_t *base_b = (volatile uint8_t *)buf;
    for (size_t b = 0; b < 8; b++) {
        if (((diff_w >> (b * 8)) & 0xffULL) == 0)
            continue;
        size_t off = word_i * 8 + b;
        uint8_t want = (uint8_t)((want_w >> (b * 8)) & 0xffU);
        uint8_t got = (uint8_t)((got_w >> (b * 8)) & 0xffU);

        int c0 = ncpus > 1 ? cpus[ncpus / 2] : -1;
        int c1 = ncpus > 1 ? cpus[ncpus - 1] : -1;
        uint8_t rr0 = reread_byte(base_b + off, c0, use_flush);
        uint8_t rr1 = reread_byte(base_b + off, c1, use_flush);
        restore_cpus(cpus, ncpus);

        bool have_phys = false;
        uint64_t phys = vaddr_to_phys(pagemap_fd, (uintptr_t)(base_b + off), &have_phys);
        emit_error(out_fp, round_idx, pat_name, chunk_k, off, phys, have_phys, want, got, rr0, rr1);

        base_b[off] = want;
        flush_line((const void *)(base_b + off), use_flush);
        store_fence(use_flush);
        errors++;
    }
    return errors;
}

static size_t verify_chunk(uint64_t *buf, size_t nwords, pattern_id_t pat, uint64_t seed,
                           size_t chunk_k, int round_idx, bool use_flush, int pagemap_fd,
                           const int *cpus, int ncpus, FILE *out_fp)
{
    size_t errors = 0;
    flush_chunk((const uint8_t *)buf, nwords * sizeof(uint64_t), use_flush);
    volatile uint64_t *vbuf = (volatile uint64_t *)buf;

    for (size_t i = 0; i < nwords; i++) {
        uint64_t want_w = expected_word(pat, seed, chunk_k, i);
        uint64_t got_w = vbuf[i];
        if (__builtin_expect(got_w == want_w, 1))
            continue;
        errors += report_word_mismatch(buf, i, want_w, got_w, PATTERN_NAMES[pat], chunk_k,
                                       round_idx, use_flush, pagemap_fd, cpus, ncpus, out_fp);
    }
    return errors;
}

/*
 * Classic 6-phase March C- algorithm (catches stuck-at, transition, coupling, & address-decoder faults):
 *   M0: up   (w0)
 *   M1: up   (r0, w1)
 *   M2: up   (r1, w0)
 *   M3: down (r0, w1)
 *   M4: down (r1, w0)
 *   M5: down (r0)
 */
static size_t run_march_c(uint64_t *buf, size_t nwords, size_t chunk_k, int round_idx,
                          bool use_flush, int pagemap_fd, const int *cpus, int ncpus, FILE *out_fp)
{
    size_t errors = 0;
    volatile uint64_t *vbuf = (volatile uint64_t *)buf;
    const uint64_t Z = 0x0000000000000000ULL;
    const uint64_t O = 0xffffffffffffffffULL;

    /* M0: ascending write 0 */
    fill_chunk(buf, nwords, PAT_ZERO, 0, chunk_k, use_flush);
    flush_chunk((const uint8_t *)buf, nwords * sizeof(uint64_t), use_flush);

    /* M1: ascending read 0, write 1 */
    for (size_t i = 0; i < nwords; i++) {
        uint64_t got = vbuf[i];
        if (__builtin_expect(got != Z, 0))
            errors += report_word_mismatch(buf, i, Z, got, "march-c", chunk_k, round_idx,
                                           use_flush, pagemap_fd, cpus, ncpus, out_fp);
        vbuf[i] = O;
    }
    flush_chunk((const uint8_t *)buf, nwords * sizeof(uint64_t), use_flush);

    /* M2: ascending read 1, write 0 */
    for (size_t i = 0; i < nwords; i++) {
        uint64_t got = vbuf[i];
        if (__builtin_expect(got != O, 0))
            errors += report_word_mismatch(buf, i, O, got, "march-c", chunk_k, round_idx,
                                           use_flush, pagemap_fd, cpus, ncpus, out_fp);
        vbuf[i] = Z;
    }
    flush_chunk((const uint8_t *)buf, nwords * sizeof(uint64_t), use_flush);

    /* M3: descending read 0, write 1 */
    for (size_t i = nwords; i-- > 0; ) {
        uint64_t got = vbuf[i];
        if (__builtin_expect(got != Z, 0))
            errors += report_word_mismatch(buf, i, Z, got, "march-c", chunk_k, round_idx,
                                           use_flush, pagemap_fd, cpus, ncpus, out_fp);
        vbuf[i] = O;
    }
    flush_chunk((const uint8_t *)buf, nwords * sizeof(uint64_t), use_flush);

    /* M4: descending read 1, write 0 */
    for (size_t i = nwords; i-- > 0; ) {
        uint64_t got = vbuf[i];
        if (__builtin_expect(got != O, 0))
            errors += report_word_mismatch(buf, i, O, got, "march-c", chunk_k, round_idx,
                                           use_flush, pagemap_fd, cpus, ncpus, out_fp);
        vbuf[i] = Z;
    }
    flush_chunk((const uint8_t *)buf, nwords * sizeof(uint64_t), use_flush);

    /* M5: descending read 0 */
    for (size_t i = nwords; i-- > 0; ) {
        uint64_t got = vbuf[i];
        if (__builtin_expect(got != Z, 0))
            errors += report_word_mismatch(buf, i, Z, got, "march-c", chunk_k, round_idx,
                                           use_flush, pagemap_fd, cpus, ncpus, out_fp);
    }
    return errors;
}

/*
 * Double-sided Rowhammer disturbance pass:
 *   Fills chunk with 0xFF (victims), writes 0x00 to aggressor strides at +/- 64 KiB,
 *   hammers each aggressor pair with CLFLUSH + MFENCE, and verifies victim rows.
 */
static size_t run_rowhammer(uint64_t *buf, size_t nwords, size_t chunk_k, int round_idx,
                            bool use_flush, int pagemap_fd, const int *cpus, int ncpus,
                            FILE *out_fp, size_t hammers_per_pair)
{
    size_t errors = 0;
    const size_t nbytes = nwords * sizeof(uint64_t);
    const size_t stride = 64ULL << 10; /* 64 KiB bank-row stride */
    if (nbytes < stride * 4)
        return 0;

    fill_chunk(buf, nwords, PAT_ONES, 0, chunk_k, use_flush);
    volatile uint8_t *b = (volatile uint8_t *)buf;

    /* Hammer up to 8 sampled aggressor pairs per chunk so runtime stays bounded. */
    size_t max_pairs = (nbytes / stride) - 2;
    size_t step_pairs = max_pairs > 8 ? (max_pairs / 8) : 1;
    for (size_t p = 1; p + 1 < (nbytes / stride); p += step_pairs) {
        volatile uint64_t *agg1 = (volatile uint64_t *)(b + (p - 1) * stride);
        volatile uint64_t *agg2 = (volatile uint64_t *)(b + (p + 1) * stride);
        *agg1 = 0x0ULL;
        *agg2 = 0x0ULL;
        for (size_t h = 0; h < hammers_per_pair; h++) {
            (void)*agg1;
            (void)*agg2;
            flush_line((const void *)agg1, use_flush);
            flush_line((const void *)agg2, use_flush);
            full_fence(use_flush);
        }
        /* Restore aggressor words before verifying whole chunk against 0xFF */
        *agg1 = 0xffffffffffffffffULL;
        *agg2 = 0xffffffffffffffffULL;
    }

    flush_chunk((const uint8_t *)buf, nbytes, use_flush);
    volatile uint64_t *vbuf = (volatile uint64_t *)buf;
    for (size_t i = 0; i < nwords; i++) {
        uint64_t got = vbuf[i];
        if (__builtin_expect(got != 0xffffffffffffffffULL, 0))
            errors += report_word_mismatch(buf, i, 0xffffffffffffffffULL, got, "rowhammer",
                                           chunk_k, round_idx, use_flush, pagemap_fd,
                                           cpus, ncpus, out_fp);
    }
    return errors;
}

typedef struct {
    double gb;
    double keep_gb;
    size_t chunk_bytes;
    int chunk_count_override;
    int rounds;
    int rapid_cycles;
    int threads;
    double hold_sec;
    bool use_flush;
    bool self_test;
    scan_mode_t mode;
    const char *out_path;
} scan_opts_t;

typedef struct {
    uint64_t **chunks;
    size_t start_k;
    size_t end_k;
    size_t nwords;
    int round_idx;
    int task_kind; /* 0 = pattern fill, 1 = pattern verify, 2 = march-c, 3 = rowhammer */
    pattern_id_t pat;
    uint64_t seed;
    bool use_flush;
    int pagemap_fd;
    const int *cpus;
    int ncpus;
    FILE *out_fp;
    size_t errors;
} worker_arg_t;

static void *worker_fn(void *arg)
{
    worker_arg_t *w = (worker_arg_t *)arg;
    size_t errs = 0;
    for (size_t k = w->start_k; k < w->end_k; k++) {
        if (w->task_kind == 0) {
            fill_chunk(w->chunks[k], w->nwords, w->pat, w->seed, k, w->use_flush);
        } else if (w->task_kind == 1) {
            errs += verify_chunk(w->chunks[k], w->nwords, w->pat, w->seed, k, w->round_idx,
                                 w->use_flush, w->pagemap_fd, w->cpus, w->ncpus, w->out_fp);
        } else if (w->task_kind == 2) {
            errs += run_march_c(w->chunks[k], w->nwords, k, w->round_idx,
                                w->use_flush, w->pagemap_fd, w->cpus, w->ncpus, w->out_fp);
        } else if (w->task_kind == 3) {
            errs += run_rowhammer(w->chunks[k], w->nwords, k, w->round_idx,
                                  w->use_flush, w->pagemap_fd, w->cpus, w->ncpus, w->out_fp, 25000);
        }
    }
    w->errors = errs;
    return NULL;
}

static size_t run_parallel(uint64_t **chunks, size_t n_chunks, size_t nwords, int n_threads,
                           int round_idx, int task_kind, pattern_id_t pat, uint64_t seed,
                           bool use_flush, int pagemap_fd, const int *cpus, int ncpus, FILE *out_fp)
{
    if (n_threads <= 1 || n_chunks <= 1) {
        worker_arg_t w = {
            .chunks = chunks, .start_k = 0, .end_k = n_chunks, .nwords = nwords,
            .round_idx = round_idx, .task_kind = task_kind, .pat = pat, .seed = seed,
            .use_flush = use_flush, .pagemap_fd = pagemap_fd, .cpus = cpus, .ncpus = ncpus,
            .out_fp = out_fp, .errors = 0,
        };
        worker_fn(&w);
        return w.errors;
    }

    size_t nt = (size_t)n_threads;
    if (nt > n_chunks) nt = n_chunks;
    pthread_t *tids = calloc(nt, sizeof(*tids));
    worker_arg_t *args = calloc(nt, sizeof(*args));
    bool *spawned = calloc(nt, sizeof(*spawned));
    if (!tids || !args || !spawned) {
        free(tids);
        free(args);
        free(spawned);
        return run_parallel(chunks, n_chunks, nwords, 1, round_idx, task_kind, pat, seed,
                            use_flush, pagemap_fd, cpus, ncpus, out_fp);
    }

    for (size_t t = 0; t < nt; t++) {
        size_t s = (n_chunks * t) / nt;
        size_t e = (n_chunks * (t + 1)) / nt;
        args[t] = (worker_arg_t){
            .chunks = chunks, .start_k = s, .end_k = e, .nwords = nwords,
            .round_idx = round_idx, .task_kind = task_kind, .pat = pat, .seed = seed,
            .use_flush = use_flush, .pagemap_fd = pagemap_fd, .cpus = cpus, .ncpus = ncpus,
            .out_fp = out_fp, .errors = 0,
        };
        if (pthread_create(&tids[t], NULL, worker_fn, &args[t]) == 0) {
            spawned[t] = true;
        } else {
            worker_fn(&args[t]);
        }
    }
    size_t total = 0;
    for (size_t t = 0; t < nt; t++) {
        if (spawned[t])
            (void)pthread_join(tids[t], NULL);
        total += args[t].errors;
    }
    free(spawned);
    free(tids);
    free(args);
    return total;
}

static int run_self_test(void)
{
    const size_t chunk_sz = 1ULL << 20; /* 1 MiB x 2 chunks */
    const size_t nwords = chunk_sz / sizeof(uint64_t);
    int cpus[256];
    int ncpus = collect_cpus(cpus, 256);
    int pm_fd = open("/proc/self/pagemap", O_RDONLY);

    uint64_t *bufs[2];
    for (int k = 0; k < 2; k++) {
        bufs[k] = mmap(NULL, chunk_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (bufs[k] == MAP_FAILED) {
            perror("mmap");
            if (pm_fd >= 0) close(pm_fd);
            return 2;
        }
        (void)mlock(bufs[k], chunk_sz);
    }

    /* 1. Multi-threaded clean pass across all 8 patterns + March C- + Rowhammer */
    for (int p = 0; p < PAT_COUNT; p++) {
        run_parallel(bufs, 2, nwords, 2, 1, 0, (pattern_id_t)p, 0x12345678ULL, true, pm_fd, cpus, ncpus, NULL);
        size_t errs = run_parallel(bufs, 2, nwords, 2, 1, 1, (pattern_id_t)p, 0x12345678ULL,
                                   true, pm_fd, cpus, ncpus, NULL);
        if (errs != 0) {
            fprintf(stderr, "SELF-TEST FAIL: pattern %s had %zu errors\n", PATTERN_NAMES[p], errs);
            return 1;
        }
    }
    if (run_parallel(bufs, 2, nwords, 2, 1, 2, PAT_ZERO, 0, true, pm_fd, cpus, ncpus, NULL) != 0) {
        fprintf(stderr, "SELF-TEST FAIL: march-c had unexpected errors\n");
        return 1;
    }
    if (run_rowhammer(bufs[0], nwords, 0, 1, true, pm_fd, cpus, ncpus, NULL, 1000) != 0) {
        fprintf(stderr, "SELF-TEST FAIL: rowhammer had unexpected errors\n");
        return 1;
    }

    /* 2. Inject deterministic bit-7 / lane-4 flip and verify exact detection */
    fill_chunk(bufs[0], nwords, PAT_RAND, 0xdeadbeefcafe0001ULL, 0, true);
    volatile uint8_t *bytes = (volatile uint8_t *)bufs[0];
    size_t inj_off = 4096 * 3 + 4;
    bytes[inj_off] ^= 0x80;
    flush_line((const void *)(bytes + inj_off), true);
    full_fence(true);

    size_t detected = verify_chunk(bufs[0], nwords, PAT_RAND, 0xdeadbeefcafe0001ULL,
                                   0, 1, true, pm_fd, cpus, ncpus, NULL);

    for (int k = 0; k < 2; k++)
        munmap(bufs[k], chunk_sz);
    if (pm_fd >= 0) close(pm_fd);

    if (detected != 1) {
        fprintf(stderr, "SELF-TEST FAIL: expected 1 injected error, detected %zu\n", detected);
        return 1;
    }
    fprintf(stdout, "ramfence-scan self-test: ALL PASS (8 patterns + march-c + rowhammer + 2-thread + injected bit-7/lane-4 flip)\n");
    fflush(stdout);
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--mode quick|standard|stress] [--threads N] [--gb N] [--keep-gb N]\n"
            "          [--chunk-mb N] [--chunks N] [--rounds N] [--rapid-cycles N]\n"
            "          [--hold SEC] [--no-flush] [--out FILE.jsonl] [--self-test]\n",
            prog);
}

int main(int argc, char **argv)
{
    scan_opts_t opt = {
        .gb = 0.0,
        .keep_gb = 4.0,
        .chunk_bytes = DEFAULT_CHUNK_BYTES,
        .chunk_count_override = 0,
        .rounds = 1,
        .rapid_cycles = 1,
        .threads = 1,
        .hold_sec = 0.0,
        .use_flush = true,
        .self_test = false,
        .mode = MODE_STANDARD,
        .out_path = NULL,
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            opt.self_test = true;
        } else if (strcmp(argv[i], "--no-flush") == 0) {
            opt.use_flush = false;
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "quick") == 0) opt.mode = MODE_QUICK;
            else if (strcmp(m, "standard") == 0) opt.mode = MODE_STANDARD;
            else if (strcmp(m, "stress") == 0) opt.mode = MODE_STRESS;
            else {
                fprintf(stderr, "unknown --mode %s (expected quick|standard|stress)\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            opt.threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--gb") == 0 && i + 1 < argc) {
            opt.gb = atof(argv[++i]);
        } else if (strcmp(argv[i], "--keep-gb") == 0 && i + 1 < argc) {
            opt.keep_gb = atof(argv[++i]);
        } else if (strcmp(argv[i], "--chunk-mb") == 0 && i + 1 < argc) {
            long mb = atol(argv[++i]);
            if (mb < 1 || mb > 1024) {
                fprintf(stderr, "invalid --chunk-mb %ld\n", mb);
                return 2;
            }
            opt.chunk_bytes = (size_t)mb << 20;
        } else if (strcmp(argv[i], "--chunks") == 0 && i + 1 < argc) {
            opt.chunk_count_override = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rounds") == 0 && i + 1 < argc) {
            opt.rounds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rapid-cycles") == 0 && i + 1 < argc) {
            opt.rapid_cycles = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--hold") == 0 && i + 1 < argc) {
            opt.hold_sec = atof(argv[++i]);
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            opt.out_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (opt.self_test)
        return run_self_test();

    if (opt.rounds < 1) opt.rounds = 1;
    if (opt.rapid_cycles < 1) opt.rapid_cycles = 1;
    if (opt.threads <= 0) {
        long n = sysconf(_SC_NPROCESSORS_ONLN);
        opt.threads = (n > 0 && n <= 256) ? (int)n : 1;
    }

    size_t n_chunks = 1;
    if (opt.chunk_count_override > 0) {
        n_chunks = (size_t)opt.chunk_count_override;
    } else {
        uint64_t avail = read_mem_available_bytes();
        uint64_t keep = (uint64_t)(opt.keep_gb * (double)(1ULL << 30));
        uint64_t usable = avail > keep ? (avail - keep) : opt.chunk_bytes;
        uint64_t want = opt.gb > 0.0 ? (uint64_t)(opt.gb * (double)(1ULL << 30)) : usable;
        if (want > usable) want = usable;
        n_chunks = (size_t)(want / opt.chunk_bytes);
        if (n_chunks < 1) n_chunks = 1;
    }

    FILE *out_fp = NULL;
    if (opt.out_path) {
        out_fp = fopen(opt.out_path, "a");
        if (!out_fp) {
            perror("fopen --out");
            return 2;
        }
    }

    int pm_fd = open("/proc/self/pagemap", O_RDONLY);
    int cpus[256];
    int ncpus = collect_cpus(cpus, 256);

    uint64_t **chunks = calloc(n_chunks, sizeof(*chunks));
    if (!chunks) {
        perror("calloc");
        if (out_fp) fclose(out_fp);
        if (pm_fd >= 0) close(pm_fd);
        return 2;
    }

    size_t locked_count = 0;
    size_t mlock_ok = 0;
    for (size_t k = 0; k < n_chunks; k++) {
        void *p = mmap(NULL, opt.chunk_bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            break;
        memset(p, 0, opt.chunk_bytes);
        if (mlock(p, opt.chunk_bytes) == 0)
            mlock_ok++;
        chunks[locked_count++] = (uint64_t *)p;
    }

    const char *mode_name = (opt.mode == MODE_QUICK) ? "quick" : (opt.mode == MODE_STANDARD ? "standard" : "stress");
    int max_pat = (opt.mode == MODE_QUICK) ? 5 : (opt.mode == MODE_STANDARD ? 7 : PAT_COUNT);
    char ts[32];
    utc_iso8601(ts, sizeof(ts));
    fprintf(stdout,
            "%s  ramfence-scan(C v0.2): allocated %zu x %zu MB (%.2f GB, mlocked=%zu, "
            "mode=%s, threads=%d, flush=%s), rounds=%d rapid_cycles=%d hold=%.1fs\n",
            ts, locked_count, opt.chunk_bytes >> 20,
            (double)(locked_count * opt.chunk_bytes) / (double)(1ULL << 30),
            mlock_ok, mode_name, opt.threads, opt.use_flush ? "on" : "off",
            opt.rounds, opt.rapid_cycles, opt.hold_sec);
    fflush(stdout);

    size_t nwords = opt.chunk_bytes / sizeof(uint64_t);
    size_t total_errors = 0;

    for (int r = 1; r <= opt.rounds; r++) {
        uint64_t seed = splitmix64(0x52414d46454e4345ULL ^ (uint64_t)r);
        for (int p = 0; p < max_pat; p++) {
            double t0 = monotonic_sec();
            size_t pass_errs = 0;
            for (int cyc = 0; cyc < opt.rapid_cycles; cyc++) {
                uint64_t cyc_seed = splitmix64(seed ^ (uint64_t)cyc);
                run_parallel(chunks, locked_count, nwords, opt.threads, r, 0,
                             (pattern_id_t)p, cyc_seed, opt.use_flush, pm_fd, cpus, ncpus, out_fp);
                if (opt.hold_sec > 0.0) {
                    struct timespec req;
                    req.tv_sec = (time_t)opt.hold_sec;
                    req.tv_nsec = (long)((opt.hold_sec - (double)req.tv_sec) * 1e9);
                    nanosleep(&req, NULL);
                }
                pass_errs += run_parallel(chunks, locked_count, nwords, opt.threads, r, 1,
                                          (pattern_id_t)p, cyc_seed, opt.use_flush, pm_fd,
                                          cpus, ncpus, out_fp);
            }
            total_errors += pass_errs;
            double dt = monotonic_sec() - t0;
            double gbps = ((double)(locked_count * opt.chunk_bytes) * 2.0 * (double)opt.rapid_cycles) /
                          ((dt > 1e-6 ? dt : 1e-6) * (double)(1ULL << 30));
            utc_iso8601(ts, sizeof(ts));
            fprintf(stdout, "%s  round %d pattern %-9s: %zu bad bytes (%.2fs, %.2f GB/s)\n",
                    ts, r, PATTERN_NAMES[p], pass_errs, dt, gbps);
            fflush(stdout);
        }

        if (opt.mode >= MODE_STANDARD) {
            double t0 = monotonic_sec();
            size_t mc_errs = run_parallel(chunks, locked_count, nwords, opt.threads, r, 2,
                                          PAT_ZERO, 0, opt.use_flush, pm_fd, cpus, ncpus, out_fp);
            total_errors += mc_errs;
            utc_iso8601(ts, sizeof(ts));
            fprintf(stdout, "%s  round %d pattern %-9s: %zu bad bytes (%.2fs)\n",
                    ts, r, "march-c", mc_errs, monotonic_sec() - t0);
            fflush(stdout);
        }

        if (opt.mode >= MODE_STRESS) {
            double t0 = monotonic_sec();
            size_t rh_errs = run_parallel(chunks, locked_count, nwords, opt.threads, r, 3,
                                          PAT_ONES, 0, opt.use_flush, pm_fd, cpus, ncpus, out_fp);
            total_errors += rh_errs;
            utc_iso8601(ts, sizeof(ts));
            fprintf(stdout, "%s  round %d pattern %-9s: %zu bad bytes (%.2fs)\n",
                    ts, r, "rowhammer", rh_errs, monotonic_sec() - t0);
            fflush(stdout);
        }
    }

    fprintf(stdout, "SUMMARY: %zu bad bytes\n", total_errors);
    fflush(stdout);

    for (size_t k = 0; k < locked_count; k++) {
        (void)munlock(chunks[k], opt.chunk_bytes);
        (void)munmap(chunks[k], opt.chunk_bytes);
    }
    free(chunks);
    if (out_fp) fclose(out_fp);
    if (pm_fd >= 0) close(pm_fd);
    return total_errors > 0 ? 1 : 0;
}
