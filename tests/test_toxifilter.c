/**
 * test_toxifilter.c — Unit tests
 *
 * Build:
 *   gcc -O0 -g -I../include ../src/toxifilter.c ../src/ac.c \
 *       ../src/normalize.c ../src/heuristics.c test_toxifilter.c \
 *       -o test_toxifilter
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "toxifilter.h"

/* ── Minimal test framework ─────────────────────────────────────────────── */
static int g_pass = 0, g_fail = 0;

#define EXPECT(cond, msg) do {                          \
    if (cond) { g_pass++;                               \
        printf("  [PASS] %s\n", msg); }                 \
    else      { g_fail++;                               \
        printf("  [FAIL] %s  (line %d)\n", msg, __LINE__); } \
} while(0)

#define SECTION(name) printf("\n=== %s ===\n", name)

/* ── Shared detector ────────────────────────────────────────────────────── */
static TF_Detector *make_detector(void)
{
    TF_Detector *d = tf_create(TF_FLAG_ALL);
    tf_load_builtin(d);
    tf_load_file(d, "wordlists/extended.txt");
    tf_compile(d);
    return d;
}

/* ── Tests ──────────────────────────────────────────────────────────────── */

static void test_clean(TF_Detector *det)
{
    SECTION("Clean inputs");
    TF_Result r;

    EXPECT(tf_scan(det, "Selamat pagi dunia!", &r) == 0, "Greeting is clean");
    EXPECT(r.score == 0.0f, "Score is 0 for clean");

    EXPECT(tf_scan(det, "Hari ini cuaca sangat cerah", &r) == 0, "Weather text is clean");
    EXPECT(tf_scan(det, "Hello world", &r) == 0, "English greeting clean");
    EXPECT(tf_scan(det, "", &r) == 0, "Empty string is clean");
    EXPECT(tf_scan(det, "   ", &r) == 0, "Whitespace is clean");
}

static void test_badwords(TF_Detector *det)
{
    SECTION("Direct badwords");
    TF_Result r;

    EXPECT(tf_scan(det, "Dasar anjing!", &r) == 1, "anjing detected");
    EXPECT(r.categories & TF_CAT_BADWORD, "Category=BADWORD");

    EXPECT(tf_scan(det, "kamu itu babi", &r) == 1, "babi detected");
    EXPECT(tf_scan(det, "tolol banget sih", &r) == 1, "tolol detected");
    EXPECT(tf_scan(det, "bangsat kamu", &r) == 1, "bangsat detected");
    EXPECT(tf_scan(det, "goblok abis", &r) == 1, "goblok detected");
    EXPECT(tf_scan(det, "shit happens", &r) == 1, "English shit detected");
    EXPECT(tf_scan(det, "what the fuck", &r) == 1, "fuck detected");
}

static void test_obfuscated(TF_Detector *det)
{
    SECTION("Leet-speak / obfuscated");
    TF_Result r;

    EXPECT(tf_scan(det, "4nj1ng betul", &r) == 1, "4nj1ng → anjing");
    EXPECT(r.categories & TF_CAT_OBFUSCATED, "Obfuscated flag set");

    EXPECT(tf_scan(det, "b4b1 kamu", &r) == 1, "b4b1 → babi");
    EXPECT(tf_scan(det, "t0l0l", &r) == 1, "t0l0l → tolol");
    EXPECT(tf_scan(det, "g0bl0k", &r) == 1, "g0bl0k → goblok");
    EXPECT(tf_scan(det, "5h1t", &r) == 1, "5h1t → shit");
    EXPECT(tf_scan(det, "f*ck y0u", &r) == 1, "f*ck → fuck (wildcard)");

    /* Ensure clean leet doesn't trigger */
    EXPECT(tf_scan(det, "l33t coder pr0", &r) == 0, "Benign l33t stays clean");
}

static void test_repeat_spam(TF_Detector *det)
{
    SECTION("Repeat-character spam");
    TF_Result r;

    EXPECT(tf_scan(det, "hahahahahahahaha", &r) == 1, "Repeated ha detected");
    EXPECT(r.categories & TF_CAT_REPEAT_SPAM, "Category=REPEAT_SPAM");

    EXPECT(tf_scan(det, "!!!!!!!!!!!!!", &r) == 1, "Repeated ! detected");
    EXPECT(tf_scan(det, "aaaaaaaa", &r) == 1, "Repeated a detected");

    /* Short repeats should NOT flag */
    EXPECT(tf_scan(det, "haha", &r) == 0, "haha (4 chars) is OK");
    EXPECT(tf_scan(det, "!!!", &r) == 0, "3 bangs is OK");
}

static void test_links(TF_Detector *det)
{
    SECTION("Link / phishing detection");
    TF_Result r;

    /* Suspicious TLD */
    tf_scan(det, "kunjungi http://promo.gratis.tk/hadiah", &r);
    EXPECT(r.categories & TF_CAT_PHISHING, "Suspicious TLD .tk flagged");

    /* IP-based URL */
    tf_scan(det, "download di http://192.168.10.1/payload.exe", &r);
    EXPECT(r.categories & TF_CAT_PHISHING, "IP-based URL flagged");

    /* Login keyword */
    tf_scan(det, "silakan login di https://secure-login.site/verify", &r);
    EXPECT(r.categories & TF_CAT_PHISHING, "Login URL flagged");

    /* Normal URL (might still get scored, that's OK) */
    int plain = tf_scan(det, "Cek berita di https://kompas.com/artikel", &r);
    printf("  [INFO] Normal URL (.com) toxic=%d score=%.2f (expected low)\n",
           plain, r.score);
}

static void test_promo_spam(TF_Detector *det)
{
    SECTION("Promotional spam");
    TF_Result r;

    const char *spam = "GRATIS! Diskon 90% flash sale hari ini, klik sekarang! "
                       "Bonus cashback voucher eksklusif! Daftar sekarang!";
    EXPECT(tf_scan(det, spam, &r) == 1, "Heavy promo spam detected");
    EXPECT(r.categories & TF_CAT_SPAM_PROMO, "Category=SPAM_PROMO");
    EXPECT(r.score >= 0.30f, "Score is at least MEDIUM");

    /* Single promo word should NOT flag (below threshold) */
    EXPECT(tf_scan(det, "Ada promo hari ini", &r) == 0 ||
           r.score < 0.20f,
           "Single promo word = low risk");
}

static void test_threats(TF_Detector *det)
{
    SECTION("Threats");
    TF_Result r;

    EXPECT(tf_scan(det, "Aku akan bunuh kamu", &r) == 1, "bunuh detected");
    EXPECT(r.categories & TF_CAT_THREAT, "Category=THREAT");

    EXPECT(tf_scan(det, "bacok kamu nanti malam", &r) == 1, "bacok detected");
    EXPECT(tf_scan(det, "kill yourself loser", &r) == 1, "kys detected");
}

static void test_score_accumulation(TF_Detector *det)
{
    SECTION("Score accumulation");
    TF_Result r;

    tf_scan(det, "tolol", &r);
    float s1 = r.score;

    tf_scan(det, "tolol bodoh bego idiot gila", &r);
    float s2 = r.score;

    printf("  [INFO] Single low-weight word score=%.2f, five low-weight words score=%.2f\n", s1, s2);
    EXPECT(s2 > s1, "More matches → higher score");
    EXPECT(r.score <= 1.0f, "Score never exceeds 1.0");
}

static void test_utf8(TF_Detector *det)
{
    SECTION("UTF-8 handling");
    TF_Result r;

    /* Indonesian text with diacritics */
    EXPECT(tf_scan(det, "Ïni téxÿ biàsà", &r) == 0, "Accented Latin stays clean");

    /* Cyrillic lookalike (confusable) */
    tf_scan(det, "аnjing pakai cyrillic а", &r);
    printf("  [INFO] Cyrillic confusable score=%.2f cat=%u\n",
           r.score, r.categories);

    /* Zero-width spaces */
    EXPECT(tf_scan(det, "an\xE2\x80\x8Bjing", &r) == 1,
           "ZWS-split anjing still detected");
}

static void test_memory_stats(TF_Detector *det)
{
    SECTION("Memory & Stats");
    size_t patterns = tf_pattern_count(det);
    size_t mem      = tf_memory_usage(det);
    printf("  [INFO] Patterns: %zu\n", patterns);
    printf("  [INFO] Memory  : %zu bytes  (%.1f KB)\n", mem, mem/1024.0);
    EXPECT(patterns > 50,  "Loaded >50 patterns");
    EXPECT(mem < 2*1024*1024, "Memory under 2 MB");
}

/* ── Main ───────────────────────────────────────────────────────────────── */
int main(void)
{
    printf("╔═══════════════════════════════════════╗\n");
    printf("║   ToxiFilter Unit Tests               ║\n");
    printf("╚═══════════════════════════════════════╝\n");

    TF_Detector *det = make_detector();
    if (!det) { fprintf(stderr, "Failed to create detector\n"); return 1; }

    test_clean(det);
    test_badwords(det);
    test_obfuscated(det);
    test_repeat_spam(det);
    test_links(det);
    test_promo_spam(det);
    test_threats(det);
    test_score_accumulation(det);
    test_utf8(det);
    test_memory_stats(det);

    tf_destroy(det);

    printf("\n══════════════════════════════════════════\n");
    printf("  PASSED: %d   FAILED: %d\n", g_pass, g_fail);
    printf("══════════════════════════════════════════\n");

    return (g_fail > 0) ? 1 : 0;
}
