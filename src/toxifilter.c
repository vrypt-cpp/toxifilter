/**
 * toxifilter.c — Public API implementation
 */

#include "toxifilter_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ── Lifecycle ──────────────────────────────────────────────────────────── */

TF_Detector *tf_create(uint32_t flags)
{
    TF_Detector *det = calloc(1, sizeof(TF_Detector));
    if (!det) return NULL;

    det->flags    = flags;
    det->compiled = 0;

    /* Raw pattern staging */
    det->raw_cap      = 64;
    det->raw_count    = 0;
    det->raw_patterns = malloc(det->raw_cap * sizeof(char *));
    det->raw_categories = malloc(det->raw_cap * sizeof(uint32_t));
    det->raw_weights  = malloc(det->raw_cap * sizeof(uint8_t));

    if (!det->raw_patterns || !det->raw_categories || !det->raw_weights) {
        tf_destroy(det);
        return NULL;
    }

    if (tf_ac_init(det) != TF_OK) {
        tf_destroy(det);
        return NULL;
    }
    return det;
}

void tf_destroy(TF_Detector *det)
{
    if (!det) return;
    if (det->nodes)   free(det->nodes);
    if (det->outputs) free(det->outputs);
    if (det->raw_patterns) {
        for (size_t i = 0; i < det->raw_count; i++)
            free(det->raw_patterns[i]);
        free(det->raw_patterns);
    }
    free(det->raw_categories);
    free(det->raw_weights);
    free(det);
}

/* ── Word loading ───────────────────────────────────────────────────────── */

int tf_load_word(TF_Detector *det,
                 const char  *word,
                 uint32_t     category,
                 uint8_t      weight)
{
    if (!det || !word || det->compiled) return TF_ERR_INVAL;
    if (weight < 1)  weight = 1;
    if (weight > 10) weight = 10;

    /* Grow staging arrays */
    if (det->raw_count >= det->raw_cap) {
        size_t nc = det->raw_cap * 2;
        char    **np = realloc(det->raw_patterns,   nc * sizeof(char *));
        uint32_t *nc2= realloc(det->raw_categories, nc * sizeof(uint32_t));
        uint8_t  *nw = realloc(det->raw_weights,    nc * sizeof(uint8_t));
        if (!np || !nc2 || !nw) return TF_ERR_NOMEM;
        det->raw_patterns   = np;
        det->raw_categories = nc2;
        det->raw_weights    = nw;
        det->raw_cap        = nc;
    }

    det->raw_patterns[det->raw_count]   = strdup(word);
    det->raw_categories[det->raw_count] = category;
    det->raw_weights[det->raw_count]    = weight;
    if (!det->raw_patterns[det->raw_count]) return TF_ERR_NOMEM;
    det->raw_count++;
    return TF_OK;
}

int tf_load_file(TF_Detector *det, const char *path)
{
    if (!det || !path) return TF_ERR_INVAL;

    FILE *f = fopen(path, "r");
    if (!f) return TF_ERR_IO;

    char   line[256];
    int    count = 0;

    while (fgets(line, sizeof(line), f)) {
        /* Strip newline */
        size_t l = strlen(line);
        while (l > 0 && (line[l-1]=='\n'||line[l-1]=='\r')) line[--l] = 0;
        if (l == 0 || line[0] == '#') continue;

        /* Parse: word [TAB category_id] [TAB weight] */
        char    word[128]  = {0};
        uint32_t cat       = TF_CAT_BADWORD;
        uint8_t  wt        = 5;

        char *tab1 = strchr(line, '\t');
        if (tab1) {
            size_t wlen = (size_t)(tab1 - line);
            if (wlen >= sizeof(word)) wlen = sizeof(word)-1;
            memcpy(word, line, wlen); word[wlen] = 0;
            char *tab2 = strchr(tab1+1, '\t');
            cat = (uint32_t)strtoul(tab1+1, NULL, 10);
            if (tab2) wt = (uint8_t)strtoul(tab2+1, NULL, 10);
        } else {
            strncpy(word, line, sizeof(word)-1);
        }

        if (tf_load_word(det, word, cat, wt) == TF_OK) count++;
    }
    fclose(f);
    return count;
}

/* ── Built-in wordlist ──────────────────────────────────────────────────── */

/* Embedded minimal wordlist (Indonesian + English essentials) */
static const struct { const char *w; uint32_t cat; uint8_t wt; }
BUILTIN_WORDS[] = {
    /* ── Indonesian profanity / insults ─── */
    {"anjing",      TF_CAT_BADWORD, 7},
    {"anj",         TF_CAT_BADWORD|TF_CAT_OBFUSCATED, 5},
    {"babi",        TF_CAT_BADWORD, 7},
    {"bangsat",     TF_CAT_BADWORD, 8},
    {"bajingan",    TF_CAT_BADWORD, 8},
    {"kampret",     TF_CAT_BADWORD, 6},
    {"keparat",     TF_CAT_BADWORD, 6},
    {"kontol",      TF_CAT_BADWORD|TF_CAT_NSFW, 9},
    {"memek",       TF_CAT_BADWORD|TF_CAT_NSFW, 9},
    {"pepek",       TF_CAT_BADWORD|TF_CAT_NSFW, 9},
    {"jembut",      TF_CAT_BADWORD|TF_CAT_NSFW, 8},
    {"ngentot",     TF_CAT_BADWORD|TF_CAT_NSFW, 10},
    {"ngewe",       TF_CAT_BADWORD|TF_CAT_NSFW, 9},
    {"tolol",       TF_CAT_BADWORD, 5},
    {"goblok",      TF_CAT_BADWORD, 5},
    {"goblog",      TF_CAT_BADWORD, 5},
    {"idiot",       TF_CAT_BADWORD, 4},
    {"bodoh",       TF_CAT_BADWORD, 3},
    {"bego",        TF_CAT_BADWORD, 4},
    {"sialan",      TF_CAT_BADWORD, 6},
    {"setan",       TF_CAT_BADWORD, 5},
    {"iblis",       TF_CAT_BADWORD, 5},
    {"monyet",      TF_CAT_BADWORD, 5},
    {"kurang ajar", TF_CAT_BADWORD, 7},
    {"mampus",      TF_CAT_BADWORD, 7},
    {"brengsek",    TF_CAT_BADWORD, 7},
    {"celeng",      TF_CAT_BADWORD, 6},
    {"tai",         TF_CAT_BADWORD, 5},
    {"taik",        TF_CAT_BADWORD, 5},
    {"asu",         TF_CAT_BADWORD, 7},
    {"cuki",        TF_CAT_BADWORD, 7},
    {"jancuk",      TF_CAT_BADWORD, 8},
    {"dancuk",      TF_CAT_BADWORD, 8},
    {"jangkrik",    TF_CAT_BADWORD, 4},
    {"lonte",       TF_CAT_BADWORD|TF_CAT_HATE, 8},
    {"sundal",      TF_CAT_BADWORD|TF_CAT_HATE, 8},
    {"pelacur",     TF_CAT_BADWORD|TF_CAT_HATE, 8},
    {"jalang",      TF_CAT_BADWORD|TF_CAT_HATE, 8},

    /* ── Hate speech / ethnicity ─── */
    {"inlander",    TF_CAT_HATE, 8},
    {"kafir",       TF_CAT_HATE, 6},
    {"penghianat",  TF_CAT_HATE, 6},
    {"teroris",     TF_CAT_THREAT, 8},
    {"radikal",     TF_CAT_THREAT, 5},

    /* ── Threats ─── */
    {"bunuh",       TF_CAT_THREAT, 7},
    {"bacok",       TF_CAT_THREAT, 8},
    {"habisi",      TF_CAT_THREAT, 7},
    {"gebuk",       TF_CAT_THREAT, 6},
    {"tusuk",       TF_CAT_THREAT, 7},
    {"tembak",      TF_CAT_THREAT, 7},
    {"bakar",       TF_CAT_THREAT, 5},
    {"ledakkan",    TF_CAT_THREAT, 8},
    {"bom",         TF_CAT_THREAT, 6},

    /* ── English profanity ─── */
    {"fuck",        TF_CAT_BADWORD, 8},
    {"shit",        TF_CAT_BADWORD, 7},
    {"bitch",       TF_CAT_BADWORD, 7},
    {"asshole",     TF_CAT_BADWORD, 7},
    {"bastard",     TF_CAT_BADWORD, 6},
    {"cunt",        TF_CAT_BADWORD|TF_CAT_NSFW, 9},
    {"damn",        TF_CAT_BADWORD, 3},
    {"idiot",       TF_CAT_BADWORD, 4},
    {"moron",       TF_CAT_BADWORD, 5},
    {"retard",      TF_CAT_BADWORD, 6},
    {"nigger",      TF_CAT_HATE, 10},
    {"faggot",      TF_CAT_HATE, 9},
    {"whore",       TF_CAT_BADWORD|TF_CAT_HATE, 8},
    {"slut",        TF_CAT_BADWORD|TF_CAT_HATE, 8},
    {"kill yourself",TF_CAT_THREAT, 10},
    {"kys",         TF_CAT_THREAT, 8},

    /* ── Masked consonant skeletons (match after * removal) ─── */
    {"fck",         TF_CAT_BADWORD|TF_CAT_OBFUSCATED, 8},
    {"sht",         TF_CAT_BADWORD|TF_CAT_OBFUSCATED, 7},
    {"btch",        TF_CAT_BADWORD|TF_CAT_OBFUSCATED, 7},
    {"cnt",         TF_CAT_BADWORD|TF_CAT_OBFUSCATED|TF_CAT_NSFW, 9},
    {"njng",        TF_CAT_BADWORD|TF_CAT_OBFUSCATED, 7},
    {"bb",          TF_CAT_BADWORD|TF_CAT_OBFUSCATED, 5},
    {"bngst",       TF_CAT_BADWORD|TF_CAT_OBFUSCATED, 8},
    {"die",         TF_CAT_THREAT, 3},

    {NULL, 0, 0}
};

int tf_load_builtin(TF_Detector *det)
{
    int count = 0;
    for (int i = 0; BUILTIN_WORDS[i].w; i++) {
        if (tf_load_word(det, BUILTIN_WORDS[i].w,
                         BUILTIN_WORDS[i].cat,
                         BUILTIN_WORDS[i].wt) == TF_OK)
            count++;
    }
    return count;
}

/* ── Compile ────────────────────────────────────────────────────────────── */

int tf_compile(TF_Detector *det)
{
    if (!det || det->compiled) return TF_ERR_INVAL;

    /* Normalized scratchpad */
    char norm[TF_MAX_PATTERN_LEN * 2];
    char deob[TF_MAX_PATTERN_LEN * 2];

    for (size_t i = 0; i < det->raw_count; i++) {
        const char *raw = det->raw_patterns[i];
        size_t rlen     = strlen(raw);
        uint32_t cat    = det->raw_categories[i];
        uint8_t  wt     = det->raw_weights[i];

        /* Insert normalized form */
        size_t nlen = tf_normalize(raw, rlen, norm, sizeof(norm));
        if (nlen > 0)
            tf_ac_insert(det, norm, nlen, cat, wt);

        /* If deobfuscate flag: also insert leet-stripped form */
        if (det->flags & TF_FLAG_DEOBFUSCATE) {
            size_t dlen = tf_deobfuscate(norm, nlen, deob, sizeof(deob));
            if (dlen > 0 && dlen != nlen)  /* avoid duplicate */
                tf_ac_insert(det, deob, dlen,
                             cat | TF_CAT_OBFUSCATED, wt);
        }

        /* Free staging memory as we go */
        free(det->raw_patterns[i]);
        det->raw_patterns[i] = NULL;
    }

    /* Free staging arrays */
    free(det->raw_patterns);   det->raw_patterns   = NULL;
    free(det->raw_categories); det->raw_categories = NULL;
    free(det->raw_weights);    det->raw_weights    = NULL;
    det->raw_count = 0;

    return tf_ac_build(det);
}

/* ── Scan ───────────────────────────────────────────────────────────────── */

int tf_scan_n(const TF_Detector *det,
              const char        *text,
              size_t             len,
              TF_Result         *result)
{
    if (!det || !text || !result) return 0;
    tf_result_clear(result);

    if (len == 0) return 0;

    int found = 0;

    /* Scratch buffers on stack — keep small for embedded targets */
    char norm[4096];
    char deob[4096];

    size_t use_len = (len < sizeof(norm)-1) ? len : sizeof(norm)-2;

    /* Normalize input */
    size_t nlen = tf_normalize(text, use_len, norm, sizeof(norm));

    /* AC scan on normalized text */
    if (det->compiled)
        found |= tf_ac_search(det, norm, nlen, result);

    /* Deobfuscated scan */
    if (det->flags & TF_FLAG_DEOBFUSCATE) {
        size_t dlen = tf_deobfuscate(norm, nlen, deob, sizeof(deob));
        if (dlen > 0)
            found |= tf_ac_search(det, deob, dlen, result);
    }

    /* Heuristic: repeat-spam */
    if (det->flags & TF_FLAG_DETECT_REPEAT)
        found |= tf_check_repeat_spam(text, len, result);

    /* Heuristic: links */
    if (det->flags & TF_FLAG_DETECT_LINKS)
        found |= tf_check_links(text, len, result);

    /* Heuristic: promo spam */
    if (det->flags & TF_FLAG_DETECT_PROMO)
        found |= tf_check_promo(norm, nlen, result);

    return found;
}

int tf_scan(const TF_Detector *det,
            const char        *text,
            TF_Result         *result)
{
    if (!text) return 0;
    return tf_scan_n(det, text, strlen(text), result);
}

/* ── Utilities ──────────────────────────────────────────────────────────── */

void tf_result_clear(TF_Result *r)
{
    if (!r) return;
    r->categories    = TF_CAT_NONE;
    r->score         = 0.0f;
    r->match_count   = 0;
    r->flags         = 0;
    r->match_start   = -1;
    r->match_len     = 0;
    r->match_category= 0;
}

const char *tf_category_name(uint32_t cat)
{
    if (cat & TF_CAT_HATE)        return "hate_speech";
    if (cat & TF_CAT_THREAT)      return "threat";
    if (cat & TF_CAT_PHISHING)    return "phishing";
    if (cat & TF_CAT_SPAM_PROMO)  return "promo_spam";
    if (cat & TF_CAT_REPEAT_SPAM) return "repeat_spam";
    if (cat & TF_CAT_NSFW)        return "nsfw";
    if (cat & TF_CAT_OBFUSCATED)  return "obfuscated";
    if (cat & TF_CAT_BADWORD)     return "badword";
    if (cat & TF_CAT_CUSTOM)      return "custom";
    return "clean";
}

const char *tf_severity_label(float score)
{
    if (score >= 0.80f) return "CRITICAL";
    if (score >= 0.55f) return "HIGH";
    if (score >= 0.30f) return "MEDIUM";
    if (score >  0.00f) return "LOW";
    return "CLEAN";
}

size_t tf_pattern_count(const TF_Detector *det)
{
    if (!det) return 0;
    return det->output_count;
}

size_t tf_memory_usage(const TF_Detector *det)
{
    if (!det) return 0;
    return sizeof(TF_Detector)
         + det->node_cap  * sizeof(AC_Node)
         + det->output_cap * sizeof(TF_Output)
         + det->raw_cap   * sizeof(char *)
         + det->raw_cap   * (sizeof(uint32_t) + sizeof(uint8_t));
}
