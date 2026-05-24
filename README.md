# ToxiFilter 🛡️

**Ultra-lightweight C library for real-time toxic content detection**

Zero dependencies · UTF-8 aware · Thread-safe · Embedded-friendly

---

## Features

| Detection             | Algorithm              | Notes                                  |
|-----------------------|------------------------|----------------------------------------|
| Badwords / profanity  | Aho-Corasick           | O(n) regardless of wordlist size       |
| Hate speech           | Aho-Corasick           | Weighted severity scoring              |
| Threats               | Aho-Corasick           | Indonesian + English                   |
| Leet-speak obfuscation| Trie + DFA normalize   | `4nj1ng`, `b4b1`, `g0bl0k`, `5h1t`    |
| Wildcard masking      | Deobfuscation pipeline | `anj*ng`, `f*ck`, `b*b*`              |
| Promotional spam      | Keyword cluster DFA    | Triggers at 2+ promo keywords          |
| Phishing / links      | URL parser + heuristics| Suspicious TLD, IP URLs, keywords      |
| Repeated-char spam    | Single + bigram FSM    | `aaaaaaaa`, `hahahaha`, `!!!!!!!`      |

---

## Quick Start

```c
#include "toxifilter.h"

// 1. Create detector with all features
TF_Detector *det = tf_create(TF_FLAG_ALL);

// 2. Load wordlist
tf_load_builtin(det);           // built-in Indonesian+English
tf_load_file(det, "words.txt"); // your custom wordlist
tf_load_word(det, "custom_bad", TF_CAT_BADWORD, 8); // one-off

// 3. Compile (builds Aho-Corasick, once only — thread-safe after this)
tf_compile(det);

// 4. Scan
TF_Result result;
if (tf_scan(det, "Dasar anjing bangsat!", &result)) {
    printf("Score: %.2f  Severity: %s\n",
           result.score,
           tf_severity_label(result.score));

    if (result.categories & TF_CAT_BADWORD)
        printf("Contains profanity\n");
}

// 5. Cleanup
tf_destroy(det);
```

---

## Build

```bash
# All targets
make all

# Example program
make example && ./example

# Benchmark
make benchmark && ./benchmark

# Unit tests
make test

# Static library
make libtoxifilter.a
```

Manual compilation:
```bash
gcc -O2 -I include \
    src/toxifilter.c src/ac.c src/normalize.c src/heuristics.c \
    your_app.c -o your_app
```

---

## API Reference

### Lifecycle

```c
TF_Detector *tf_create(uint32_t flags);   // Allocate
void         tf_destroy(TF_Detector *d);  // Free
```

### Loading

```c
int tf_load_builtin(TF_Detector *det);                          // Built-in list
int tf_load_file(TF_Detector *det, const char *path);           // Text file
int tf_load_word(TF_Detector *det, const char *word,
                 uint32_t category, uint8_t weight);            // Single word
int tf_compile(TF_Detector *det);                               // Build AC automaton
```

### Scanning

```c
int tf_scan  (const TF_Detector *det, const char *text, TF_Result *r);
int tf_scan_n(const TF_Detector *det, const char *text, size_t len, TF_Result *r);
```

Returns `1` if toxic content found, `0` if clean.

### Result

```c
typedef struct {
    uint32_t categories;    // Bitmask: TF_CAT_BADWORD | TF_CAT_HATE | ...
    float    score;         // 0.0 (clean) .. 1.0 (critical)
    uint32_t match_count;   // Number of individual matches
    int      match_start;   // Byte offset of first match
    int      match_len;     // Byte length of first match
    uint32_t match_category;// Category of first match
} TF_Result;
```

### Flags

| Flag                  | Description                          |
|-----------------------|--------------------------------------|
| `TF_FLAG_NORMALIZE`   | Lowercase + strip accents            |
| `TF_FLAG_DEOBFUSCATE` | Leet-speak / wildcard mapping        |
| `TF_FLAG_DETECT_REPEAT`| Repeated-character spam             |
| `TF_FLAG_DETECT_LINKS`| URL / phishing detection             |
| `TF_FLAG_DETECT_PROMO`| Promotional spam keywords            |
| `TF_FLAG_ALL`         | Enable everything                    |

### Categories

| Constant             | Value  | Description              |
|----------------------|--------|--------------------------|
| `TF_CAT_BADWORD`     | 0x001  | General profanity        |
| `TF_CAT_HATE`        | 0x002  | Hate speech / slurs      |
| `TF_CAT_THREAT`      | 0x004  | Threats / violence       |
| `TF_CAT_SPAM_PROMO`  | 0x008  | Promotional spam         |
| `TF_CAT_PHISHING`    | 0x010  | Phishing / suspicious URL|
| `TF_CAT_REPEAT_SPAM` | 0x020  | Repeated-char spam       |
| `TF_CAT_OBFUSCATED`  | 0x040  | Matched via deobfuscation|
| `TF_CAT_NSFW`        | 0x080  | Adult / explicit         |
| `TF_CAT_CUSTOM`      | 0x100  | User-defined             |

---

## Wordlist File Format

```
# Lines starting with # are comments
# Format: word [TAB category_id] [TAB weight]
# category_id is decimal bitmask (e.g. 1=badword, 2=hate, 4=threat)
# weight is 1-10 (default 5)

anjing       1    7
bangsat      1    8
kill order   4    9
promo gratis 8    5
```

---

## Performance (benchmarks on typical laptop)

| Scenario                     | Throughput     | Latency      |
|------------------------------|----------------|--------------|
| Short chat message (28b)     | ~7 MB/s        | ~4 µs        |
| Long paragraph (450b)        | ~6 MB/s        | ~70 µs       |
| Leet-speak obfuscated (25b)  | ~8 MB/s        | ~3 µs        |
| 128 patterns compile         | —              | ~0.2 ms      |
| 5000 patterns compile        | —              | ~5 ms        |

**Memory usage:**

| Wordlist size | RAM usage |
|---------------|-----------|
| 128 patterns  | ~266 KB   |
| 578 patterns  | ~1.1 MB   |
| 5000 patterns | ~4.4 MB   |

---

## Architecture

```
Input text
    │
    ▼
tf_normalize()          ← lowercase, strip accents, Unicode confusables
    │
    ├─► Aho-Corasick scan (normalized)     ← O(n) multi-pattern
    │
    ├─► tf_deobfuscate() ► AC scan         ← leet+wildcard stripped
    │
    ├─► tf_check_repeat_spam()             ← char + bigram FSM
    │
    ├─► tf_check_links()                   ← URL parser heuristic
    │
    └─► tf_check_promo()                   ← keyword cluster count
            │
            ▼
       TF_Result { score, categories, match_count, ... }
```

### Aho-Corasick details
- Flat node array (cache-friendly, no pointer chasing)
- Alphabet: 128 ASCII (high bytes folded to slot 127)
- Failure links built via BFS — O(Σ|patterns|) build time
- Search: O(|text|) regardless of pattern count
- Memory per node: 524 bytes (128×4 child indices + fail + output + terminal)

---

## Thread Safety

`tf_create()`, `tf_load_*()`, and `tf_compile()` are **not** thread-safe
(use from one thread at setup time).

`tf_scan()` and `tf_scan_n()` are **fully thread-safe** after `tf_compile()`.
Multiple threads may scan concurrently on the same compiled detector with
no locking required — all scan state is on the stack.

---

## Embedding (IoT / microcontrollers)

For very constrained targets:
- Disable flags: use `TF_FLAG_NORMALIZE | TF_FLAG_DEOBFUSCATE` only
- Reduce `TF_MAX_NODES` in `toxifilter_internal.h`
- Reduce `TF_MAX_PATTERN_LEN` for shorter patterns
- Use a minimal wordlist (50–100 words)

At 128 patterns, the automaton fits in ~266 KB RAM — suitable for
ESP32, STM32H7, and similar MCUs with ≥512 KB RAM.

---

## License

MIT License — free to use in commercial and open-source projects.
