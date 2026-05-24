/**
 * ToxiFilter - Ultra-Lightweight C Content Moderation Library
 * ============================================================
 * Version: 1.0.0
 *
 * Features:
 *  - Aho-Corasick multi-pattern matching (O(n) scan)
 *  - Trie-based wordlist with normalized deobfuscation
 *  - Leet-speak / masked word detection (b4b1, anj*ng)
 *  - Promotional spam detection
 *  - Suspicious link / phishing URL detection
 *  - Repeated-character spam detection
 *  - UTF-8 aware (basic plane)
 *  - Zero external dependencies
 *  - Thread-safe (read-only after init)
 *
 * Memory: ~8-40 KB base + ~50 bytes/pattern
 */

#ifndef TOXIFILTER_H
#define TOXIFILTER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>

/* ── Version ────────────────────────────────────────────────────────────── */
#define TOXIFILTER_VERSION_MAJOR 1
#define TOXIFILTER_VERSION_MINOR 0
#define TOXIFILTER_VERSION_PATCH 0

/* ── Category Flags (bitmask) ───────────────────────────────────────────── */
#define TF_CAT_NONE         0x00000000
#define TF_CAT_BADWORD      0x00000001   /* General profanity / swear words  */
#define TF_CAT_HATE         0x00000002   /* Hate speech / slurs              */
#define TF_CAT_THREAT       0x00000004   /* Threats / violence               */
#define TF_CAT_SPAM_PROMO   0x00000008   /* Promotional spam                 */
#define TF_CAT_PHISHING     0x00000010   /* Phishing / suspicious links      */
#define TF_CAT_REPEAT_SPAM  0x00000020   /* Repeated-character spam          */
#define TF_CAT_OBFUSCATED   0x00000040   /* Leet-speak / masked words        */
#define TF_CAT_NSFW         0x00000080   /* Adult / explicit content         */
#define TF_CAT_CUSTOM       0x00000100   /* User-defined category            */

/* ── Scan Result ────────────────────────────────────────────────────────── */
typedef struct {
    uint32_t  categories;       /* Bitmask of matched categories            */
    float     score;            /* Toxicity score [0.0 .. 1.0]              */
    uint32_t  match_count;      /* Number of individual matches             */
    uint32_t  flags;            /* Reserved / internal                      */

    /* First-match details (most severe) */
    int       match_start;      /* Byte offset of first match (-1 = none)   */
    int       match_len;        /* Byte length of first match               */
    uint32_t  match_category;   /* Category of first match                  */
} TF_Result;

/* ── Config Flags ───────────────────────────────────────────────────────── */
#define TF_FLAG_NORMALIZE       0x01  /* Lowercase + strip accents           */
#define TF_FLAG_DEOBFUSCATE     0x02  /* Map leet-speak before matching      */
#define TF_FLAG_DETECT_REPEAT   0x04  /* Flag aaaaaaa / !!!!! spam           */
#define TF_FLAG_DETECT_LINKS    0x08  /* Scan for URLs / phishing patterns   */
#define TF_FLAG_DETECT_PROMO    0x10  /* Promotional keyword detection       */
#define TF_FLAG_ALL             0xFF  /* Enable everything                   */

/* ── Opaque Handle ──────────────────────────────────────────────────────── */
typedef struct TF_Detector TF_Detector;

/* ── Lifecycle ──────────────────────────────────────────────────────────── */

/**
 * tf_create() — Allocate a new detector instance.
 * @flags:  Combination of TF_FLAG_* constants.
 * Returns: Pointer to detector, or NULL on allocation failure.
 */
TF_Detector *tf_create(uint32_t flags);

/**
 * tf_destroy() — Free all resources held by the detector.
 */
void tf_destroy(TF_Detector *det);

/* ── Word-list Loading ──────────────────────────────────────────────────── */

/**
 * tf_load_word() — Add a single pattern to the detector.
 * @det:      Detector handle.
 * @word:     UTF-8 pattern string (NULL-terminated).
 * @category: One of TF_CAT_* flags for this word.
 * @weight:   Severity weight [1..10]; affects score accumulation.
 * Returns:   0 on success, -1 on error.
 *
 * May be called multiple times. Call tf_compile() after all words are loaded.
 */
int tf_load_word(TF_Detector *det,
                 const char  *word,
                 uint32_t     category,
                 uint8_t      weight);

/**
 * tf_load_file() — Load words from a plain-text wordlist file.
 * Format per line:  <word>[TAB<category_id>][TAB<weight>]
 * Lines starting with '#' are comments.
 * Returns: Number of words loaded, or -1 on I/O error.
 */
int tf_load_file(TF_Detector *det, const char *path);

/**
 * tf_load_builtin() — Load the compiled-in default Indonesian/English list.
 * Returns: Number of words loaded.
 */
int tf_load_builtin(TF_Detector *det);

/**
 * tf_compile() — Build Aho-Corasick failure links after loading words.
 * MUST be called before tf_scan(). Thread-safe after this point.
 * Returns: 0 on success, -1 on error.
 */
int tf_compile(TF_Detector *det);

/* ── Scanning ───────────────────────────────────────────────────────────── */

/**
 * tf_scan() — Scan a UTF-8 string for toxic content.
 * @det:    Compiled detector.
 * @text:   Input string (NULL-terminated, UTF-8).
 * @result: Output struct; populated on return.
 * Returns: 1 if any match found, 0 if clean.
 *
 * Thread-safe: multiple threads may call tf_scan() concurrently on the
 * same compiled detector without synchronisation.
 */
int tf_scan(const TF_Detector *det,
            const char        *text,
            TF_Result         *result);

/**
 * tf_scan_n() — Scan at most `len` bytes (for non-terminated buffers).
 */
int tf_scan_n(const TF_Detector *det,
              const char        *text,
              size_t             len,
              TF_Result         *result);

/* ── Utilities ──────────────────────────────────────────────────────────── */

/** Human-readable category name. */
const char *tf_category_name(uint32_t category_flag);

/** Severity label from score. */
const char *tf_severity_label(float score);

/** Reset a TF_Result to zero. */
void tf_result_clear(TF_Result *r);

/** Stats: number of patterns loaded. */
size_t tf_pattern_count(const TF_Detector *det);

/** Stats: estimated memory usage in bytes. */
size_t tf_memory_usage(const TF_Detector *det);

/* ── Error Codes ────────────────────────────────────────────────────────── */
#define TF_OK           0
#define TF_ERR_NOMEM   -1
#define TF_ERR_INVAL   -2
#define TF_ERR_IO      -3
#define TF_ERR_COMPILE -4

#ifdef __cplusplus
}
#endif
#endif /* TOXIFILTER_H */
