// Offline branch-profile runtime for Oxozone Wave I3 training data harvest.
// Zero malloc on hot path; open-addressed table (1 << 20 slots = 24 MB BSS);
// atomic-safe for multi-threaded workloads (e.g. bgrep/oxozone).
// Dumps `id taken not_taken\n` to getenv("OXO_PROF_OUT") at process exit.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define OXO_PROF_CAP (1u << 20)
#define OXO_PROF_MASK (OXO_PROF_CAP - 1u)

typedef struct {
    uint64_t id;
    uint64_t taken;
    uint64_t not_taken;
} OxoProfEntry;

static OxoProfEntry g_prof_table[OXO_PROF_CAP];

void __oxo_prof_hit(uint64_t id, uint64_t taken) {
    if (id == 0) id = 1;
    uint64_t h = id;
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    uint32_t idx = (uint32_t)(h & OXO_PROF_MASK);

    for (uint32_t probe = 0; probe < 128; probe++) {
        uint64_t cur = __atomic_load_n(&g_prof_table[idx].id, __ATOMIC_RELAXED);
        if (cur == id) {
            if (taken) {
                __atomic_fetch_add(&g_prof_table[idx].taken, 1, __ATOMIC_RELAXED);
            } else {
                __atomic_fetch_add(&g_prof_table[idx].not_taken, 1, __ATOMIC_RELAXED);
            }
            return;
        }
        if (cur == 0) {
            uint64_t expected = 0;
            if (__atomic_compare_exchange_n(
                    &g_prof_table[idx].id, &expected, id, 0,
                    __ATOMIC_RELAXED, __ATOMIC_RELAXED) ||
                expected == id) {
                if (taken) {
                    __atomic_fetch_add(&g_prof_table[idx].taken, 1, __ATOMIC_RELAXED);
                } else {
                    __atomic_fetch_add(&g_prof_table[idx].not_taken, 1, __ATOMIC_RELAXED);
                }
                return;
            }
        }
        idx = (idx + 1u) & OXO_PROF_MASK;
    }
}

__attribute__((destructor))
static void __oxo_prof_dump(void) {
    const char *path = getenv("OXO_PROF_OUT");
    if (!path || !path[0]) return;
    FILE *fp = fopen(path, "a");
    if (!fp) return;
    for (uint32_t i = 0; i < OXO_PROF_CAP; i++) {
        uint64_t id = __atomic_load_n(&g_prof_table[i].id, __ATOMIC_RELAXED);
        if (id != 0) {
            uint64_t t = __atomic_load_n(&g_prof_table[i].taken, __ATOMIC_RELAXED);
            uint64_t nt = __atomic_load_n(&g_prof_table[i].not_taken, __ATOMIC_RELAXED);
            if (t + nt > 0) {
                fprintf(fp, "%llu %llu %llu\n",
                        (unsigned long long)id,
                        (unsigned long long)t,
                        (unsigned long long)nt);
            }
        }
    }
    fclose(fp);
}
