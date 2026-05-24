/**
 * normalize.c — UTF-8 normalization + leet-speak deobfuscation
 *
 * Strategy:
 *  1. Lowercase ASCII
 *  2. Strip / replace common Unicode substitutes (Cyrillic lookalikes, etc.)
 *  3. Map leet-speak digits/symbols → base letters
 *  4. Collapse wildcard characters (*  _ . -)
 *  5. Remove duplicate adjacent chars that result from expansion
 *     (so "aaa" stays "a" only for normalization — NOT for repeat-spam check)
 */

#include "toxifilter_internal.h"

/* ── Leet table: maps ASCII char → canonical ASCII letter ───────────────── */
/* Index = ASCII code; value = replacement (0 = no mapping)                 */
static const unsigned char leet_map[128] = {
    /* 0-47 (control + punctuation) */
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,           /* 32 space   */
    'i',         /* 33 !  → i  */
    0,           /* 34 "       */
    0,           /* 35 #       */
    's',         /* 36 $  → s  */
    0,0,0,0,0,   /* 37-41      */
    'a',         /* 42 *  → a  (wildcard treated as 'a' for deobfusc) */
    0,           /* 43 +       */
    0,           /* 44 ,       */
    0,           /* 45 -       */
    0,           /* 46 .       */
    0,           /* 47 /       */

    /* 48-57 digits */
    'o',  /* 0 → o */
    'i',  /* 1 → i */
    'z',  /* 2 → z */
    'e',  /* 3 → e */
    'a',  /* 4 → a */
    's',  /* 5 → s */
    'g',  /* 6 → g */
    't',  /* 7 → t */
    'b',  /* 8 → b */
    'g',  /* 9 → g */

    /* 58-64 */
    0,0,0,0,0,0,0,

    /* 65-90 uppercase → lowercase */
    'a','b','c','d','e','f','g','h','i','j','k','l','m',
    'n','o','p','q','r','s','t','u','v','w','x','y','z',

    /* 91-96 */
    0,0,0,0,0,0,

    /* 97-122 lowercase → lowercase (identity) */
    'a','b','c','d','e','f','g','h','i','j','k','l','m',
    'n','o','p','q','r','s','t','u','v','w','x','y','z',

    /* 123-127 */
    0,0,0,0,0
};

/* ── Unicode multi-byte: decode one codepoint, return byte length ────────── */
static int utf8_decode(const unsigned char *s, size_t avail,
                       uint32_t *cp)
{
    if (avail == 0) return 0;
    unsigned char b0 = s[0];

    if (b0 < 0x80) { *cp = b0; return 1; }
    if ((b0 & 0xE0) == 0xC0 && avail >= 2) {
        *cp = ((b0 & 0x1F) << 6) | (s[1] & 0x3F);
        return 2;
    }
    if ((b0 & 0xF0) == 0xE0 && avail >= 3) {
        *cp = ((b0 & 0x0F) << 12) | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F);
        return 3;
    }
    if ((b0 & 0xF8) == 0xF0 && avail >= 4) {
        *cp = ((b0 & 0x07) << 18) | ((s[1] & 0x3F) << 12) |
              ((s[2] & 0x3F) << 6) | (s[3] & 0x3F);
        return 4;
    }
    /* Invalid byte – skip */
    *cp = '?'; return 1;
}

/* Map Unicode codepoint → ASCII equivalent (Cyrillic/lookalike confusables) */
static unsigned char unicode_to_ascii(uint32_t cp)
{
    switch (cp) {
        /* Cyrillic lookalikes */
        case 0x0430: return 'a';  /* а */
        case 0x0435: return 'e';  /* е */
        case 0x0438: return 'i';  /* и */
        case 0x043E: return 'o';  /* о */
        case 0x0440: return 'p';  /* р */
        case 0x0441: return 'c';  /* с */
        case 0x0443: return 'u';  /* у */
        case 0x0445: return 'x';  /* х */
        /* Latin Extended / fullwidth */
        case 0xFF41 ... 0xFF5A: return (unsigned char)(cp - 0xFF41 + 'a');
        case 0xFF21 ... 0xFF3A: return (unsigned char)(cp - 0xFF21 + 'a');
        /* zero-width spaces etc. – skip */
        case 0x200B: case 0x200C: case 0x200D:
        case 0xFEFF: return 0;
        default:     return 0;
    }
}

/* ── tf_normalize ───────────────────────────────────────────────────────── */
size_t tf_normalize(const char *src, size_t src_len,
                    char *dst, size_t dst_cap)
{
    const unsigned char *s = (const unsigned char *)src;
    size_t di = 0;

    for (size_t i = 0; i < src_len && di + 1 < dst_cap; ) {
        uint32_t cp;
        int nb = utf8_decode(s + i, src_len - i, &cp);
        i += (nb > 0 ? nb : 1);

        unsigned char out = 0;
        if (cp < 128) {
            out = (unsigned char)tolower((int)cp);
        } else {
            out = unicode_to_ascii(cp);
        }
        if (out) dst[di++] = (char)out;
    }
    dst[di] = '\0';
    return di;
}

/* ── tf_deobfuscate ─────────────────────────────────────────────────────── */
size_t tf_deobfuscate(const char *src, size_t src_len,
                      char *dst, size_t dst_cap)
{
    size_t di = 0;
    for (size_t i = 0; i < src_len && di + 1 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        unsigned char mapped = 0;

        if (c < 128) mapped = leet_map[c];

        /* Separator / masking characters: skip entirely */
        if (c == '_' || c == '-' || c == ' ' || c == '.' || c == '*')
            continue;

        /* Regular characters: use leet mapping if available */
        if (mapped) {
            dst[di++] = (char)mapped;
        } else if (c >= 'a' && c <= 'z') {
            dst[di++] = (char)c;
        }
        /* else: discard non-mapped high bytes */
    }
    dst[di] = '\0';
    return di;
}
