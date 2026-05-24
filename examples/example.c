/**
 * example.c — ToxiFilter usage demonstration
 *
 * Build:
 *   gcc -O2 -I../include ../src/toxifilter.c ../src/ac.c \
 *       ../src/normalize.c ../src/heuristics.c example.c \
 *       -o example
 */

#include <stdio.h>
#include <stdint.h>
#include "toxifilter.h"

/* ── Print a scan result ─────────────────────────────────────────────────── */
static void print_result(const char *input, const TF_Result *r)
{
    printf("\n  Input   : \"%.80s\"\n", input);
    printf("  Score   : %.2f  (%s)\n", r->score, tf_severity_label(r->score));
    printf("  Matches : %u\n", r->match_count);

    if (r->categories) {
        printf("  Categories:");
        if (r->categories & TF_CAT_BADWORD)     printf(" BADWORD");
        if (r->categories & TF_CAT_HATE)        printf(" HATE");
        if (r->categories & TF_CAT_THREAT)      printf(" THREAT");
        if (r->categories & TF_CAT_SPAM_PROMO)  printf(" PROMO_SPAM");
        if (r->categories & TF_CAT_PHISHING)    printf(" PHISHING");
        if (r->categories & TF_CAT_REPEAT_SPAM) printf(" REPEAT_SPAM");
        if (r->categories & TF_CAT_OBFUSCATED)  printf(" OBFUSCATED");
        if (r->categories & TF_CAT_NSFW)        printf(" NSFW");
        printf("\n");
    } else {
        printf("  Categories: (none — CLEAN)\n");
    }

    if (r->match_start >= 0) {
        printf("  First match @ byte %d, len %d  [%s]\n",
               r->match_start, r->match_len,
               tf_category_name(r->match_category));
    }
}

int main(void)
{
    printf("=== ToxiFilter Example ===\n");

    /* ── Create detector with all features enabled ── */
    TF_Detector *det = tf_create(TF_FLAG_ALL);
    if (!det) { fprintf(stderr, "Out of memory\n"); return 1; }

    /* Load built-in wordlist */
    int n = tf_load_builtin(det);
    printf("[+] Loaded %d built-in patterns\n", n);

    /* Optionally load extended wordlist from file */
    int fn = tf_load_file(det, "wordlists/extended.txt");
    if (fn > 0) printf("[+] Loaded %d patterns from file\n", fn);

    /* Add custom word */
    tf_load_word(det, "hack sistem", TF_CAT_THREAT|TF_CAT_PHISHING, 9);

    /* Compile — builds Aho-Corasick failure links */
    if (tf_compile(det) != TF_OK) {
        fprintf(stderr, "Compile failed\n");
        tf_destroy(det);
        return 1;
    }

    printf("[+] Compiled. Patterns: %zu  Memory: %zu bytes\n",
           tf_pattern_count(det), tf_memory_usage(det));

    /* ── Test cases ─────────────────────────────────────────────────────── */
    const char *tests[] = {
        /* 1. Clean */
        "Selamat pagi, apa kabar?",

        /* 2. Direct profanity */
        "Dasar anjing kamu!",

        /* 3. Leet-speak obfuscation */
        "d4s4r 4nj1ng b4b1 lo!",

        /* 4. Masked with symbols */
        "kamu itu b*b* beneran",

        /* 5. Promotional spam */
        "GRATIS! Diskon 90% flash sale hari ini, klik link sekarang! Bonus cashback voucher!",

        /* 6. Phishing link */
        "Verifikasi akun kamu di https://secure-login.bank-xyz.tk/verify sekarang juga!",

        /* 7. Repeat spam */
        "hahahahahahahahaha goblokkkkkkkkkkkkkk!!!!!!!!!!!!",

        /* 8. Threat */
        "Aku akan bunuh kamu kalau ketemu",

        /* 9. English profanity */
        "What the fuck is wrong with you, you stupid asshole!",

        /* 10. Mixed obfuscated */
        "5h1t th15 1s f*ck3d up",

        /* 11. Suspicious IP-based URL */
        "Download now at http://192.168.1.100/malware.exe for free prizes",

        /* 12. Subtle threat */
        "Hati-hati, aku tau rumah kamu dan akan bacok kamu malam ini",

        NULL
    };

    TF_Result result;
    for (int i = 0; tests[i]; i++) {
        printf("\n--- Test %d ---", i + 1);
        int toxic = tf_scan(det, tests[i], &result);
        print_result(tests[i], &result);
        (void)toxic;
    }

    printf("\n=== Done ===\n");

    tf_destroy(det);
    return 0;
}
