#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define DATA_LEN (8u * 1024u * 1024u)

static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4 + 0] << 24)
             | ((uint32_t)block[i * 4 + 1] << 16)
             | ((uint32_t)block[i * 4 + 2] << 8)
             | ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static void sha256_hash(const uint8_t *data, size_t len, uint32_t digest[8]) {
    digest[0] = 0x6a09e667u;
    digest[1] = 0xbb67ae85u;
    digest[2] = 0x3c6ef372u;
    digest[3] = 0xa54ff53au;
    digest[4] = 0x510e527fu;
    digest[5] = 0x9b05688cu;
    digest[6] = 0x1f83d9abu;
    digest[7] = 0x5be0cd19u;

    size_t offset = 0;
    while (offset + 64 <= len) {
        sha256_transform(digest, data + offset);
        offset += 64;
    }

    uint8_t pad[128];
    for (int i = 0; i < 128; i++) pad[i] = 0;
    size_t rem = len - offset;
    for (size_t i = 0; i < rem; i++) {
        pad[i] = data[offset + i];
    }
    pad[rem] = 0x80u;
    size_t pad_len = (rem < 56) ? 64 : 128;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        pad[pad_len - 1 - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xFFu);
    }

    sha256_transform(digest, pad);
    if (pad_len == 128) {
        sha256_transform(digest, pad + 64);
    }
}

int main(void) {
    uint8_t *buf = (uint8_t *)malloc(DATA_LEN);
    if (!buf) {
        return 1;
    }

    uint64_t rng = 0x517cc1b727220a95ULL;
    for (size_t i = 0; i < DATA_LEN; i += 8) {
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

    uint32_t digest[8];
    sha256_hash(buf, DATA_LEN, digest);
    free(buf);

    printf("CHECKSUM=%08x%08x%08x%08x%08x%08x%08x%08x\n",
           digest[0], digest[1], digest[2], digest[3],
           digest[4], digest[5], digest[6], digest[7]);
    return 0;
}
