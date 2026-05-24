/**
 * ac.c — Aho-Corasick automaton: build + search
 *
 * Design choices:
 *  - Flat node array (cache-friendly, no pointer chasing)
 *  - Alphabet compressed to [0..127]; high bytes mapped to 127
 *  - Failure links built with BFS (O(total_pattern_bytes))
 *  - Search is O(n) in text length, regardless of pattern count
 */

#include "toxifilter_internal.h"

/* ── Alphabet mapping ───────────────────────────────────────────────────── */
static inline int ac_char(unsigned char c)
{
    return (c < TF_ALPHABET_SIZE) ? (int)c : (TF_ALPHABET_SIZE - 1);
}

/* ── Node pool ──────────────────────────────────────────────────────────── */
static int ac_new_node(TF_Detector *det)
{
    if (det->node_count >= det->node_cap) {
        size_t new_cap = det->node_cap * 2;
        if (new_cap > TF_MAX_NODES) return -1;
        AC_Node *n = realloc(det->nodes, new_cap * sizeof(AC_Node));
        if (!n) return -1;
        det->nodes    = n;
        det->node_cap = new_cap;
    }
    AC_Node *nd = &det->nodes[det->node_count];
    memset(nd->children, -1, sizeof(nd->children));
    nd->fail        = 0;
    nd->output      = -1;
    nd->is_terminal = 0;
    return (int)det->node_count++;
}

/* ── Init ───────────────────────────────────────────────────────────────── */
int tf_ac_init(TF_Detector *det)
{
    det->node_cap   = 256;
    det->node_count = 0;
    det->nodes      = malloc(det->node_cap * sizeof(AC_Node));
    if (!det->nodes) return TF_ERR_NOMEM;

    det->output_cap   = 64;
    det->output_count = 0;
    det->outputs      = malloc(det->output_cap * sizeof(TF_Output));
    if (!det->outputs) { free(det->nodes); return TF_ERR_NOMEM; }

    /* Root node */
    if (ac_new_node(det) < 0) return TF_ERR_NOMEM;
    return TF_OK;
}

/* ── Insert one pattern ─────────────────────────────────────────────────── */
int tf_ac_insert(TF_Detector *det, const char *pat, size_t len,
                 uint32_t cat, uint8_t weight)
{
    if (!pat || len == 0 || len > TF_MAX_PATTERN_LEN) return TF_ERR_INVAL;

    int cur = 0; /* root */
    for (size_t i = 0; i < len; i++) {
        int c = ac_char((unsigned char)pat[i]);
        if (det->nodes[cur].children[c] == -1) {
            int nn = ac_new_node(det);
            if (nn < 0) return TF_ERR_NOMEM;
            det->nodes[cur].children[c] = nn;
        }
        cur = det->nodes[cur].children[c];
    }

    /* Attach output record */
    if (det->output_count >= det->output_cap) {
        size_t nc = det->output_cap * 2;
        TF_Output *o = realloc(det->outputs, nc * sizeof(TF_Output));
        if (!o) return TF_ERR_NOMEM;
        det->outputs    = o;
        det->output_cap = nc;
    }
    int oi = (int)det->output_count++;
    det->outputs[oi].category   = cat;
    det->outputs[oi].weight     = weight;
    det->outputs[oi].pat_len    = (uint16_t)len;
    det->outputs[oi].next_output = det->nodes[cur].output; /* chain */

    det->nodes[cur].output      = oi;
    det->nodes[cur].is_terminal = 1;
    return TF_OK;
}

/* ── Build failure links (BFS) ──────────────────────────────────────────── */
int tf_ac_build(TF_Detector *det)
{
    /* BFS queue of node indices */
    int *queue = malloc(det->node_count * sizeof(int));
    if (!queue) return TF_ERR_NOMEM;

    int head = 0, tail = 0;

    /* Init: depth-1 nodes fail → root */
    for (int c = 0; c < TF_ALPHABET_SIZE; c++) {
        int child = det->nodes[0].children[c];
        if (child == -1) {
            det->nodes[0].children[c] = 0; /* goto root for missing */
        } else {
            det->nodes[child].fail = 0;
            queue[tail++] = child;
        }
    }

    while (head < tail) {
        int cur = queue[head++];
        for (int c = 0; c < TF_ALPHABET_SIZE; c++) {
            int child = det->nodes[cur].children[c];
            if (child == -1) {
                /* Follow failure links to find valid transition */
                det->nodes[cur].children[c] =
                    det->nodes[det->nodes[cur].fail].children[c];
            } else {
                int f = det->nodes[cur].fail;
                det->nodes[child].fail = det->nodes[f].children[c];

                /* Merge suffix outputs */
                if (det->nodes[det->nodes[child].fail].output != -1) {
                    if (det->nodes[child].output == -1) {
                        det->nodes[child].output =
                            det->nodes[det->nodes[child].fail].output;
                    } else {
                        /* Walk to end of chain and link */
                        int oi = det->nodes[child].output;
                        while (det->outputs[oi].next_output != -1)
                            oi = det->outputs[oi].next_output;
                        det->outputs[oi].next_output =
                            det->nodes[det->nodes[child].fail].output;
                    }
                }
                queue[tail++] = child;
            }
        }
    }

    free(queue);
    det->compiled = 1;
    return TF_OK;
}

/* ── Search ─────────────────────────────────────────────────────────────── */
int tf_ac_search(const TF_Detector *det,
                 const char *text, size_t len,
                 TF_Result *res)
{
    if (!det->compiled) return 0;

    int found = 0;
    int state = 0;

    for (size_t i = 0; i < len; i++) {
        int c = ac_char((unsigned char)text[i]);
        state = det->nodes[state].children[c];

        int oi = det->nodes[state].output;
        while (oi != -1) {
            TF_Output *o = &det->outputs[oi];
            found = 1;
            tf_accum_score(res, o->weight, o->category);
            res->match_count++;

            if (res->match_start == -1) {
                res->match_start    = (int)(i + 1) - o->pat_len;
                res->match_len      = o->pat_len;
                res->match_category = o->category;
            }
            oi = o->next_output;
        }
    }
    return found;
}
