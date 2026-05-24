/**
 * benchmark.c — Performance benchmark for ToxiFilter
 *
 * Measures:
 *   1. Compile time
 *   2. Scan throughput (short messages, long text)
 *   3. Memory usage at various wordlist sizes
 *   4. Deobfuscation overhead
 *
 * Build:
 *   gcc -O2 -I../include ../src/toxifilter.c ../src/ac.c \
 *       ../src/normalize.c ../src/heuristics.c benchmark.c \
 *       -o benchmark
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include "toxifilter.h"

/* ── Timer helpers ──────────────────────────────────────────────────────── */
static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

/* ── Bench: compile time + memory ───────────────────────────────────────── */
static void bench_compile(void)
{
    printf("\n[1] Compile Time & Memory\n");
    printf("    %-12s  %-14s  %-12s\n", "Patterns", "Compile (ms)", "Memory (KB)");
    printf("    %-12s  %-14s  %-12s\n", "--------", "------------", "-----------");

    /* Generate synthetic word list */
    static const char *TEMPLATES[] = {
        "word%d", "test%d", "pattern%d", "bad%d", "toxic%d", NULL
    };

    int sizes[] = {50, 200, 500, 1000, 5000, 0};

    for (int si = 0; sizes[si]; si++) {
        int target = sizes[si];

        TF_Detector *det = tf_create(TF_FLAG_ALL);
        tf_load_builtin(det);

        char buf[32];
        int added = (int)tf_pattern_count(det); /* from builtin */
        int gen = 0;
        while (added < target) {
            int g = gen++; snprintf(buf, sizeof(buf), TEMPLATES[g % 5], g);
            tf_load_word(det, buf, TF_CAT_BADWORD, 5);
            added++;
        }

        double t0 = now_ms();
        tf_compile(det);
        double t1 = now_ms();

        size_t pcount = tf_pattern_count(det);
        size_t mem    = tf_memory_usage(det);

        printf("    %-12zu  %-14.3f  %-12.1f\n",
               pcount, t1 - t0, (double)mem / 1024.0);

        tf_destroy(det);
    }
}

/* ── Bench: scan throughput ──────────────────────────────────────────────── */
static void bench_scan(TF_Detector *det, const char *label,
                        const char *text, int iterations)
{
    TF_Result r;
    double t0 = now_us();
    int total_matches = 0;

    for (int i = 0; i < iterations; i++) {
        total_matches += tf_scan(det, text, &r);
    }

    double t1 = now_us();
    double elapsed_us = t1 - t0;
    double per_scan   = elapsed_us / iterations;
    size_t text_len   = strlen(text);
    double throughput = (text_len * (double)iterations) / (elapsed_us / 1e6) / 1e6; /* MB/s */

    printf("    %-30s  %6d iters  %7.2f µs/scan  %6.1f MB/s  matches=%d\n",
           label, iterations, per_scan, throughput, total_matches);
}

static void bench_scanning(void)
{
    printf("\n[2] Scan Throughput\n");
    printf("    %-30s  %6s       %-14s  %-10s\n",
           "Test", "Iters", "µs/scan", "Throughput");
    printf("    %s\n", "------------------------------------------------------------"
                       "---------------------");

    TF_Detector *det = tf_create(TF_FLAG_ALL);
    tf_load_builtin(det);
    tf_load_file(det, "wordlists/extended.txt");
    tf_compile(det);

    /* Short clean message (typical chat) */
    bench_scan(det, "short clean (32 chars)",
               "Halo, apa kabar hari ini?",
               100000);

    /* Short toxic message */
    bench_scan(det, "short toxic (28 chars)",
               "Dasar anjing goblok bangsat!",
               100000);

    /* Obfuscated */
    bench_scan(det, "obfuscated leet (25 chars)",
               "d4s4r 4nj1ng b4b1 l0!",
               100000);

    /* Medium message with URL */
    bench_scan(det, "URL phishing (120 chars)",
               "Klik link ini untuk hadiah gratis: https://secure-verify.bank.tk/login?ref=user123&token=abc",
               50000);

    /* Long paragraph */
    static const char LONG_TEXT[] =
        "Selamat datang di forum diskusi kami. Di sini kita bisa berbagi informasi "
        "dan pengetahuan secara bebas. Mohon jaga etika dan sopan santun dalam "
        "berkomentar. Hindari penggunaan kata-kata kasar, ujaran kebencian, dan "
        "konten yang tidak pantas. Pelanggaran akan dikenakan sanksi berupa "
        "pemblokiran akun. Mari kita jaga kebersamaan dan saling menghormati "
        "satu sama lain demi forum yang sehat dan bermanfaat bagi semua anggota.";

    bench_scan(det, "long clean paragraph (450b)",
               LONG_TEXT, 20000);

    /* Repeat spam */
    bench_scan(det, "repeat spam",
               "hahahahahahahahahahahaha GOOOOOL!!!!!!!!!!!!!!",
               100000);

    tf_destroy(det);
}

/* ── Bench: deobfuscation overhead ──────────────────────────────────────── */
static void bench_deobfusc(void)
{
    printf("\n[3] Deobfuscation Overhead\n");

    TF_Detector *det_no  = tf_create(TF_FLAG_NORMALIZE);
    TF_Detector *det_yes = tf_create(TF_FLAG_ALL);

    tf_load_builtin(det_no);
    tf_load_builtin(det_yes);
    tf_compile(det_no);
    tf_compile(det_yes);

    const char *text = "d4s4r 4nj1ng k3p4r4t b4j1ng4n t0l0l g0bl0k";
    int iter = 100000;
    TF_Result r;

    double t0 = now_us();
    for (int i = 0; i < iter; i++) tf_scan(det_no, text, &r);
    double t1 = now_us();

    double t2 = now_us();
    for (int i = 0; i < iter; i++) tf_scan(det_yes, text, &r);
    double t3 = now_us();

    printf("    Without deobfusc : %.2f µs/scan\n", (t1-t0)/iter);
    printf("    With    deobfusc : %.2f µs/scan  (overhead: %.2f µs)\n",
           (t3-t2)/iter, (t3-t2)/iter - (t1-t0)/iter);

    tf_destroy(det_no);
    tf_destroy(det_yes);
}

/* ── Main ───────────────────────────────────────────────────────────────── */
int main(void)
{
    printf("╔═══════════════════════════════════════╗\n");
    printf("║   ToxiFilter Benchmark Suite          ║\n");
    printf("╚═══════════════════════════════════════╝\n");

    bench_compile();
    bench_scanning();
    bench_deobfusc();

    printf("\n[4] System Info\n");
    printf("    sizeof(AC_Node)    = %zu bytes\n", sizeof(struct { int c[128]; int f,o; char t; }));
    printf("    TF_MAX_NODES       = %d\n", 16384);
    printf("    TF_ALPHABET_SIZE   = %d\n", 128);

    printf("\nBenchmark complete.\n");
    return 0;
}
