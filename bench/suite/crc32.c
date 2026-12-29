#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define BUF_LEN (16u * 1024u * 1024u)
#define RUNS 5

static void init_crc32_table(uint32_t table[256]) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) {
            if (c & 1u) {
                c = 0xEDB88320u ^ (c >> 1);
            } else {
                c >>= 1;
            }
        }
        table[i] = c;
    }
}

static uint32_t crc32_compute(const uint32_t table[256], uint32_t seed, const uint8_t *buf, size_t len) {
    uint32_t crc = seed ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = table[(crc ^ buf[i]) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

int main(void) {
    uint32_t table[256];
    init_crc32_table(table);

    uint8_t *buf = (uint8_t *)malloc(BUF_LEN);
    if (!buf) {
        return 1;
    }

    uint64_t rng = 0x85ebca6b27d4eb2fULL;
    for (size_t i = 0; i < BUF_LEN; i += 8) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        uint64_t v = rng;
        buf[i + 0] = (uint8_t)(v & 0xFFu);
        buf[i + 1] = (uint8_t)((v >> 8) & 0xFFu);
        buf[i + 2] = (uint8_t)((v >> 16) & 0xFFu);
        buf[i + 3] = (uint8_t)((v >> 24) & 0xFFu);
        buf[i + 4] = (uint8_t)((v >> 32) & 0xFFu);
        buf[i + 5] = (uint8_t)((v >> 40) & 0xFFu);
        buf[i + 6] = (uint8_t)((v >> 48) & 0xFFu);
        buf[i + 7] = (uint8_t)((v >> 56) & 0xFFu);
    }

    uint32_t crc = 0;
    for (int run = 0; run < RUNS; run++) {
        crc = crc32_compute(table, crc, buf, BUF_LEN);
        size_t pos = ((size_t)run * 104729u + (size_t)crc) & (BUF_LEN - 1u);
        buf[pos] ^= (uint8_t)(crc & 0xFFu);
    }

    free(buf);
    printf("CHECKSUM=%08x\n", (unsigned int)crc);
    return 0;
}
