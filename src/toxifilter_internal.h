/**
 * toxifilter_internal.h — Internal data structures (not public API)
 */
#ifndef TOXIFILTER_INTERNAL_H
#define TOXIFILTER_INTERNAL_H

#define _POSIX_C_SOURCE 200809L
#include "toxifilter.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

/* ── Tunables ───────────────────────────────────────────────────────────── */
#define TF_MAX_PATTERN_LEN   128   /* Max bytes in a single pattern          */
#define TF_ALPHABET_SIZE     128   /* ASCII subset (high bytes folded)       */
#define TF_QUEUE_INIT_CAP    512   /* BFS queue initial capacity for AC build*/
#define TF_MAX_NODES         16384 /* Hard limit on Aho-Corasick nodes       */

/* Repeat-spam: flag if same char repeats >= this many times consecutively  */
#define TF_REPEAT_THRESH     5

/* Score weights per category severity */
#define TF_WEIGHT_BASE       0.07f
#define TF_WEIGHT_MAX        1.00f

/* ── Aho-Corasick Node ──────────────────────────────────────────────────── */
typedef struct AC_Node {
    int32_t  children[TF_ALPHABET_SIZE]; /* -1 = no child                   */
    int32_t  fail;                       /* Failure link                     */
    int32_t  output;                     /* Index into output list, -1=none  */
    uint8_t  is_terminal;
} AC_Node;

/* ── Pattern Output ─────────────────────────────────────────────────────── */
typedef struct {
    uint32_t category;
    uint8_t  weight;        /* 1..10 */
    int32_t  next_output;   /* Linked list of overlapping outputs            */
    uint16_t pat_len;
} TF_Output;

/* ── Detector (opaque) ──────────────────────────────────────────────────── */
struct TF_Detector {
    /* Aho-Corasick automaton */
    AC_Node    *nodes;
    size_t      node_count;
    size_t      node_cap;

    /* Output table */
    TF_Output  *outputs;
    size_t      output_count;
    size_t      output_cap;

    /* Config */
    uint32_t    flags;

    /* Build-phase: raw pattern buffer (freed after compile) */
    char      **raw_patterns;
    uint32_t   *raw_categories;
    uint8_t    *raw_weights;
    size_t      raw_count;
    size_t      raw_cap;

    uint8_t     compiled;
};

/* ── Internal helpers ───────────────────────────────────────────────────── */
int   tf_ac_init(TF_Detector *det);
int   tf_ac_insert(TF_Detector *det, const char *pat, size_t len,
                   uint32_t cat, uint8_t weight);
int   tf_ac_build(TF_Detector *det);
int   tf_ac_search(const TF_Detector *det,
                   const char *text, size_t len,
                   TF_Result *res);

/* Normalization: writes into dst (must be >= src_len+1 bytes) */
size_t tf_normalize(const char *src, size_t src_len,
                    char *dst, size_t dst_cap);

/* Deobfuscation: leet-speak + wildcard expansion */
size_t tf_deobfuscate(const char *src, size_t src_len,
                      char *dst, size_t dst_cap);

/* Heuristic checkers */
int   tf_check_repeat_spam(const char *text, size_t len, TF_Result *res);
int   tf_check_links(const char *text, size_t len, TF_Result *res);
int   tf_check_promo(const char *text, size_t len, TF_Result *res);

/* Score accumulation */
void  tf_accum_score(TF_Result *res, uint8_t weight, uint32_t cat);

#endif /* TOXIFILTER_INTERNAL_H */
