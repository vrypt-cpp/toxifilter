/**
 * heuristics.c — Pattern-free detectors using finite automata / heuristics
 *
 * 1. Repeat-spam:  "aaaaaaaa", "!!!!!!!", "hahahahaha" → TF_CAT_REPEAT_SPAM
 * 2. Link scanner: http/https/ftp + suspicious TLD/keywords → TF_CAT_PHISHING
 * 3. Promo spam:   "free", "promo", "diskon", "klik sekarang" clusters
 */

#include "toxifilter_internal.h"
#include <string.h>
#include <ctype.h>

/* ── Score accumulation helper ──────────────────────────────────────────── */
void tf_accum_score(TF_Result *res, uint8_t weight, uint32_t cat)
{
    /* Each match contributes weight/10, capped at 1.0 */
    float contribution = (float)weight * TF_WEIGHT_BASE;
    res->score += contribution;
    if (res->score > TF_WEIGHT_MAX) res->score = TF_WEIGHT_MAX;
    res->categories |= cat;
}

/* ── 1. Repeat-spam detector ────────────────────────────────────────────── */
int tf_check_repeat_spam(const char *text, size_t len, TF_Result *res)
{
    if (len == 0) return 0;

    int found = 0;
    size_t i = 0;
    /* Single-char repeat: aaaaaaa, !!!!!! */
    while (i < len) {
        unsigned char c = (unsigned char)text[i];
        if (c > 0x20 && c < 0x80) {
            size_t run = 1;
            while (i + run < len &&
                   (unsigned char)text[i + run] == c)
                run++;

            if (run >= TF_REPEAT_THRESH) {
                found = 1;
                tf_accum_score(res, 3 + (uint8_t)(run > 10 ? 2 : 0),
                               TF_CAT_REPEAT_SPAM);
                if (res->match_start == -1) {
                    res->match_start    = (int)i;
                    res->match_len      = (int)run;
                    res->match_category = TF_CAT_REPEAT_SPAM;
                }
                res->match_count++;
                i += run;
                continue;
            }
        }
        i++;
    }

    /* Bigram repeat: hahahaha, lololol (bigram repeating >= 4 times = 8+ chars) */
    if (len >= 8) {
        for (size_t bi = 0; bi + 4 < len; bi++) {
            unsigned char b0 = (unsigned char)text[bi];
            unsigned char b1 = (unsigned char)text[bi+1];
            if (b0 <= 0x20 || b1 <= 0x20) continue;
            size_t reps = 1;
            size_t pos  = bi + 2;
            while (pos + 1 < len &&
                   (unsigned char)text[pos]   == b0 &&
                   (unsigned char)text[pos+1] == b1) {
                reps++; pos += 2;
            }
            if (reps >= 4) {
                found = 1;
                tf_accum_score(res, 3, TF_CAT_REPEAT_SPAM);
                if (res->match_start == -1) {
                    res->match_start    = (int)bi;
                    res->match_len      = (int)(reps * 2);
                    res->match_category = TF_CAT_REPEAT_SPAM;
                }
                res->match_count++;
                bi = pos;
            }
        }
    }

    return found;
}

/* ── 2. Link / phishing detector ─────────────────────────────────────────── */

/* Suspicious patterns that appear in phishing URLs */
static const char *SUSPICIOUS_URL_KWORDS[] = {
    "login",  "signin", "verify", "secure", "account",
    "update", "confirm", "banking", "password", "paypal",
    "tokopedia", "shopee", "gojek", "ovo", "dana",
    NULL
};

/* Suspicious TLDs (common in phishing campaigns) */
static const char *SUSPICIOUS_TLDS[] = {
    ".xyz",".top",".club",".site",".online",".live",".stream",
    ".ru",".cn",".tk",".ml",".ga",".cf",".gq",
    NULL
};

static int str_contains_ci(const char *haystack, size_t hlen,
                            const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen > hlen) return 0;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        size_t j;
        for (j = 0; j < nlen; j++) {
            if (tolower((unsigned char)haystack[i+j]) !=
                (unsigned char)needle[j]) break;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

int tf_check_links(const char *text, size_t len, TF_Result *res)
{
    /* Quick scan for URL schemes */
    static const char *schemes[] = { "http://","https://","ftp://", NULL };
    int found = 0;

    for (int si = 0; schemes[si]; si++) {
        const char *sch = schemes[si];
        size_t slen = strlen(sch);
        for (size_t i = 0; i + slen < len; i++) {
            /* Case-insensitive prefix match */
            size_t j;
            for (j = 0; j < slen; j++) {
                if (tolower((unsigned char)text[i+j]) != (unsigned char)sch[j])
                    break;
            }
            if (j != slen) continue;

            /* Found URL start at i; extract up to next whitespace */
            size_t url_start = i;
            size_t url_end   = i + slen;
            while (url_end < len &&
                   !isspace((unsigned char)text[url_end]) &&
                   text[url_end] != '"' && text[url_end] != '\'' &&
                   text[url_end] != '>')
                url_end++;

            size_t url_len = url_end - url_start;
            const char *url = text + url_start;

            int suspicious = 0;
            uint8_t w = 2;

            /* Check suspicious TLDs */
            for (int ti = 0; SUSPICIOUS_TLDS[ti]; ti++) {
                if (str_contains_ci(url, url_len, SUSPICIOUS_TLDS[ti])) {
                    suspicious = 1; w += 2; break;
                }
            }
            /* Check suspicious keywords in URL path */
            for (int ki = 0; SUSPICIOUS_URL_KWORDS[ki]; ki++) {
                if (str_contains_ci(url, url_len, SUSPICIOUS_URL_KWORDS[ki])) {
                    suspicious = 1; w += 3; break;
                }
            }
            /* IP-based URLs are suspicious */
            {
                /* after scheme, look for digit */
                const char *host = url + slen;
                if (isdigit((unsigned char)host[0])) {
                    suspicious = 1; w += 4;
                }
            }

            if (w > 10) w = 10;
            uint32_t cat = suspicious ? TF_CAT_PHISHING : TF_CAT_SPAM_PROMO;

            found = 1;
            tf_accum_score(res, w, cat);
            res->match_count++;
            if (res->match_start == -1) {
                res->match_start    = (int)url_start;
                res->match_len      = (int)url_len;
                res->match_category = cat;
            }
            i = url_end;
        }
    }
    return found;
}

/* ── 3. Promotional spam detector ────────────────────────────────────────── */

/* Common promo keywords (Indonesian + English) */
static const char *PROMO_WORDS[] = {
    /* Indonesian */
    "gratis","diskon","promo","murah","harga","terbaik",
    "terpercaya","order","wa ","whatsapp","hubungi","klik",
    "daftar sekarang","bergabung","bonus","cashback","voucher",
    "flash sale","giveaway","menang","hadiah","jutaan",
    "investasi","profit","passive income","rekening",
    /* English */
    "free","discount","offer","limited","buy now","click here",
    "subscribe","earn money","make money","get rich","no risk",
    "guaranteed","winner","congratulations","prize","reward",
    "crypto","bitcoin","nft","pump","airdrop",
    NULL
};

int tf_check_promo(const char *text, size_t len, TF_Result *res)
{
    int found    = 0;
    int matches  = 0;

    for (int i = 0; PROMO_WORDS[i]; i++) {
        if (str_contains_ci(text, len, PROMO_WORDS[i])) {
            matches++;
        }
    }

    /* Threshold: 2+ promo keywords = likely spam */
    if (matches >= 2) {
        found = 1;
        uint8_t w = (uint8_t)(3 + (matches > 5 ? 4 : matches));
        if (w > 10) w = 10;
        tf_accum_score(res, w, TF_CAT_SPAM_PROMO);
        res->match_count += (uint32_t)matches;
        if (res->match_start == -1) {
            res->match_start    = 0;
            res->match_len      = (int)len;
            res->match_category = TF_CAT_SPAM_PROMO;
        }
    }
    return found;
}
