#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define MAX_N 2000000
#define ITERS 20

static uint64_t sieve_once(uint8_t *is_comp, int limit) {
    for (int i = 0; i <= limit; i++) {
        is_comp[i] = 0;
    }
    is_comp[0] = 1;
    is_comp[1] = 1;

    for (int p = 2; p * p <= limit; p++) {
        if (!is_comp[p]) {
            for (int m = p * p; m <= limit; m += p) {
                is_comp[m] = 1;
            }
        }
    }

    uint64_t count = 0;
    uint64_t sum = 0;
    int last_prime = 0;
    for (int i = 2; i <= limit; i++) {
        if (!is_comp[i]) {
            count++;
            sum += (uint64_t)i;
            last_prime = i;
        }
    }
    return (count * 1000003ULL) ^ sum ^ ((uint64_t)last_prime << 20);
}

int main(void) {
    uint8_t *is_comp = (uint8_t *)malloc((size_t)(MAX_N + 1));
    if (!is_comp) {
        return 1;
    }

    uint64_t checksum = 0x9e3779b97f4a7c15ULL;
    for (int iter = 0; iter < ITERS; iter++) {
        int limit = MAX_N - iter * 17;
        uint64_t h = sieve_once(is_comp, limit);
        checksum = (checksum * 6364136223846793005ULL + 1442695040888963407ULL) ^ h;
    }

    free(is_comp);
    printf("CHECKSUM=%016llx\n", (unsigned long long)checksum);
    return 0;
}
