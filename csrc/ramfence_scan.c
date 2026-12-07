/*
 * ramfence_scan.c — Zero-copy, cache-bypassing physical RAM diagnostic scanner.
 *
 * Design principles (lessons from real non-ECC DDR4 debugging):
 *   1. ZERO unlocked pattern or chunk copies: every tested region is mmap+mlock'd,
 *      and every expected 64-bit word is computed purely in CPU registers (SplitMix64
 *      or constant patterns), eliminating reference-copy false positives entirely.
 *   2. Real DRAM traffic: on x86-64, writes use non-temporal MOVNTI streaming stores
 *      (_mm_stream_si64 + _mm_sfence) and reads flush cache lines (_mm_clflush +
 *      _mm_mfence) so data actually round-trips through physical DRAM rather than L3.
 *   3. Exact attribution: translates every failing byte via /proc/self/pagemap to its
 *      physical address and DDR4 64-bit byte lane (phys & 7), then flushes and re-reads
 *      from two other CPUs (sched_setaffinity) to separate sticky cells from transient
 *      read/IMC glitches.
 *   4. Crash-safe streaming: every finding and progress line is flushed immediately.
 */

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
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

#define PAGE_SIZE_BYTES 4096ULL
#define CACHELINE_BYTES 64ULL
#define DEFAULT_CHUNK_BYTES (64ULL << 20)

typedef enum {
    PAT_ZERO = 0,
    PAT_ONES = 1,
    PAT_55   = 2,
    PAT_AA   = 3,
    PAT_RAND = 4,
    PAT_COUNT = 5
} pattern_id_t;

static const char *PATTERN_NAMES[PAT_COUNT] = {
    "00", "ff", "55", "aa", "random"
};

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
    case PAT_ZERO: return 0x0000000000000000ULL;
    case PAT_ONES: return 0xffffffffffffffffULL;
    case PAT_55:   return 0x5555555555555555ULL;
    case PAT_AA:   return 0xaaaaaaaaaaaaaaaaULL;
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

typedef struct {
    double gb;
    double keep_gb;
    size_t chunk_bytes;
    int chunk_count_override;
    int rounds;
    int rapid_cycles;
    double hold_sec;
    bool use_flush;
    bool self_test;
    const char *out_path;
} scan_opts_t;

static void emit_error(FILE *out_fp, int round_idx, pattern_id_t pat, size_t chunk_k,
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
             ts, round_idx, PATTERN_NAMES[pat], chunk_k, off,
             phys_buf, lane, want, got, bits_buf,
             stuck_to, rr0, rr1, sticky ? "true" : "false");

    fprintf(stdout, "  ERROR %s\n", line);
    fflush(stdout);
    if (out_fp) {
        fprintf(out_fp, "%s\n", line);
        fflush(out_fp);
    }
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

        /* Re-verify byte by byte directly from locked chunk memory. */
        uint64_t diff_w = got_w ^ want_w;
        volatile uint8_t *base_b = (volatile uint8_t *)buf;
        for (size_t b = 0; b < 8; b++) {
            if (((diff_w >> (b * 8)) & 0xffULL) == 0)
                continue;
            size_t off = i * 8 + b;
            uint8_t want = (uint8_t)((want_w >> (b * 8)) & 0xffU);
            uint8_t got = (uint8_t)((got_w >> (b * 8)) & 0xffU);

            int c0 = ncpus > 1 ? cpus[ncpus / 2] : -1;
            int c1 = ncpus > 1 ? cpus[ncpus - 1] : -1;
            uint8_t rr0 = reread_byte(base_b + off, c0, use_flush);
            uint8_t rr1 = reread_byte(base_b + off, c1, use_flush);
            restore_cpus(cpus, ncpus);

            bool have_phys = false;
            uint64_t phys = vaddr_to_phys(pagemap_fd, (uintptr_t)(base_b + off), &have_phys);
            emit_error(out_fp, round_idx, pat, chunk_k, off, phys, have_phys, want, got, rr0, rr1);

            /* Restore expected byte so subsequent cycles see fresh transitions. */
            base_b[off] = want;
            flush_line((const void *)(base_b + off), use_flush);
            store_fence(use_flush);
            errors++;
        }
    }
    return errors;
}

static int run_self_test(void)
{
    const size_t chunk_sz = 2ULL << 20;
    const size_t nwords = chunk_sz / sizeof(uint64_t);
    int cpus[256];
    int ncpus = collect_cpus(cpus, 256);
    int pm_fd = open("/proc/self/pagemap", O_RDONLY);

    uint64_t *buf = mmap(NULL, chunk_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        perror("mmap");
        if (pm_fd >= 0) close(pm_fd);
        return 2;
    }
    (void)mlock(buf, chunk_sz);

    /* 1. Clean run across all 5 patterns with cache-bypassing flush enabled. */
    for (int p = 0; p < PAT_COUNT; p++) {
        fill_chunk(buf, nwords, (pattern_id_t)p, 0x123456789abcdef0ULL, 0, true);
        size_t errs = verify_chunk(buf, nwords, (pattern_id_t)p, 0x123456789abcdef0ULL,
                                   0, 1, true, pm_fd, cpus, ncpus, NULL);
        if (errs != 0) {
            fprintf(stderr, "SELF-TEST FAIL: clean pass pattern %s had %zu errors\n",
                    PATTERN_NAMES[p], errs);
            munmap(buf, chunk_sz);
            if (pm_fd >= 0) close(pm_fd);
            return 1;
        }
    }

    /* 2. Inject a deterministic single-bit flip at byte lane 4, bit 7 (Spot 1 signature). */
    fill_chunk(buf, nwords, PAT_RAND, 0xdeadbeefcafe0001ULL, 0, true);
    volatile uint8_t *bytes = (volatile uint8_t *)buf;
    size_t inj_off = 4096 * 3 + 4; /* byte lane 4 */
    bytes[inj_off] ^= 0x80;        /* flip bit 7 */
    flush_line((const void *)(bytes + inj_off), true);
    full_fence(true);

    size_t detected = verify_chunk(buf, nwords, PAT_RAND, 0xdeadbeefcafe0001ULL,
                                   0, 1, true, pm_fd, cpus, ncpus, NULL);
    munmap(buf, chunk_sz);
    if (pm_fd >= 0) close(pm_fd);

    if (detected != 1) {
        fprintf(stderr, "SELF-TEST FAIL: expected 1 injected error, detected %zu\n", detected);
        return 1;
    }
    fprintf(stdout, "ramfence-scan self-test: ALL PASS (5 patterns clean + 1 injected bit-7/lane-4 flip detected)\n");
    fflush(stdout);
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--gb N] [--keep-gb N] [--chunk-mb N] [--chunks N]\n"
            "          [--rounds N] [--rapid-cycles N] [--hold SEC] [--no-flush]\n"
            "          [--out FILE.jsonl] [--self-test]\n",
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
        .hold_sec = 0.0,
        .use_flush = true,
        .self_test = false,
        .out_path = NULL,
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            opt.self_test = true;
        } else if (strcmp(argv[i], "--no-flush") == 0) {
            opt.use_flush = false;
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
        /* Touch pages before mlock so allocations fail gracefully if RAM is tight. */
        memset(p, 0, opt.chunk_bytes);
        if (mlock(p, opt.chunk_bytes) == 0)
            mlock_ok++;
        chunks[locked_count++] = (uint64_t *)p;
    }

    char ts[32];
    utc_iso8601(ts, sizeof(ts));
    fprintf(stdout,
            "%s  ramfence-scan(C): allocated %zu x %zu MB (%.2f GB, mlocked=%zu, flush=%s), "
            "rounds=%d rapid_cycles=%d hold=%.1fs\n",
            ts, locked_count, opt.chunk_bytes >> 20,
            (double)(locked_count * opt.chunk_bytes) / (double)(1ULL << 30),
            mlock_ok, opt.use_flush ? "on" : "off",
            opt.rounds, opt.rapid_cycles, opt.hold_sec);
    fflush(stdout);

    size_t nwords = opt.chunk_bytes / sizeof(uint64_t);
    size_t total_errors = 0;

    for (int r = 1; r <= opt.rounds; r++) {
        uint64_t seed = splitmix64(0x52414d46454e4345ULL ^ (uint64_t)r);
        for (int p = 0; p < PAT_COUNT; p++) {
            double t0 = monotonic_sec();
            size_t pass_errs = 0;
            for (int cyc = 0; cyc < opt.rapid_cycles; cyc++) {
                uint64_t cyc_seed = splitmix64(seed ^ (uint64_t)cyc);
                for (size_t k = 0; k < locked_count; k++)
                    fill_chunk(chunks[k], nwords, (pattern_id_t)p, cyc_seed, k, opt.use_flush);
                if (opt.hold_sec > 0.0) {
                    struct timespec req;
                    req.tv_sec = (time_t)opt.hold_sec;
                    req.tv_nsec = (long)((opt.hold_sec - (double)req.tv_sec) * 1e9);
                    nanosleep(&req, NULL);
                }
                for (size_t k = 0; k < locked_count; k++) {
                    pass_errs += verify_chunk(chunks[k], nwords, (pattern_id_t)p, cyc_seed,
                                              k, r, opt.use_flush, pm_fd, cpus, ncpus, out_fp);
                }
            }
            total_errors += pass_errs;
            double dt = monotonic_sec() - t0;
            double gbps = ((double)(locked_count * opt.chunk_bytes) * 2.0 * (double)opt.rapid_cycles) /
                          ((dt > 1e-6 ? dt : 1e-6) * (double)(1ULL << 30));
            utc_iso8601(ts, sizeof(ts));
            fprintf(stdout, "%s  round %d pattern %-6s: %zu bad bytes (%.2fs, %.2f GB/s)\n",
                    ts, r, PATTERN_NAMES[p], pass_errs, dt, gbps);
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
