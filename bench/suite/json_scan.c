#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define TARGET_LEN (8u * 1024u * 1024u)
#define RUNS 4

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    uint64_t objects;
    uint64_t arrays;
    uint64_t strings;
    uint64_t numbers;
    uint64_t bools;
    uint64_t nulls;
    int64_t num_sum;
    uint64_t str_hash;
} Scanner;

static size_t append_str(uint8_t *dst, size_t pos, size_t cap, const char *s) {
    while (*s && pos < cap) {
        dst[pos++] = (uint8_t)(*s++);
    }
    return pos;
}

static size_t append_i64(uint8_t *dst, size_t pos, size_t cap, int64_t v) {
    char tmp[32];
    int n = 0;
    uint64_t u;
    if (v < 0) {
        if (pos < cap) dst[pos++] = '-';
        u = (uint64_t)(-(v + 1)) + 1ULL;
    } else {
        u = (uint64_t)v;
    }
    if (u == 0) {
        tmp[n++] = '0';
    } else {
        while (u > 0) {
            tmp[n++] = (char)('0' + (u % 10u));
            u /= 10u;
        }
    }
    while (n > 0 && pos < cap) {
        dst[pos++] = (uint8_t)tmp[--n];
    }
    return pos;
}

static size_t generate_json(uint8_t *buf, size_t cap) {
    size_t pos = 0;
    pos = append_str(buf, pos, cap, "[");
    int rec = 0;
    while (pos + 200 < cap) {
        if (rec > 0) {
            pos = append_str(buf, pos, cap, ",");
        }
        int64_t val = (rec % 2 == 0) ? (int64_t)(rec * 37 + 19) : -(int64_t)(rec * 13 + 7);
        pos = append_str(buf, pos, cap, "{\"id\":");
        pos = append_i64(buf, pos, cap, (int64_t)rec);
        pos = append_str(buf, pos, cap, ",\"val\":");
        pos = append_i64(buf, pos, cap, val);
        pos = append_str(buf, pos, cap, ",\"ok\":");
        pos = append_str(buf, pos, cap, (rec & 1) ? "true" : "false");
        pos = append_str(buf, pos, cap, ",\"name\":\"item_");
        pos = append_i64(buf, pos, cap, (int64_t)(rec & 1023));
        pos = append_str(buf, pos, cap, "\\\"tag\",\"nums\":[");
        pos = append_i64(buf, pos, cap, (int64_t)(rec % 97));
        pos = append_str(buf, pos, cap, ",");
        pos = append_i64(buf, pos, cap, (int64_t)(-(rec % 53)));
        pos = append_str(buf, pos, cap, "],\"meta\":");
        pos = append_str(buf, pos, cap, (rec % 3 == 0) ? "null" : "{\"k\":1}");
        pos = append_str(buf, pos, cap, "}\n");
        rec++;
    }
    pos = append_str(buf, pos, cap, "]");
    return pos;
}

static void scan_string(Scanner *sc) {
    sc->pos++;
    uint64_t h = sc->str_hash;
    while (sc->pos < sc->len) {
        uint8_t c = sc->buf[sc->pos++];
        if (c == '"') {
            break;
        }
        if (c == '\\' && sc->pos < sc->len) {
            c = sc->buf[sc->pos++];
        }
        h = (h ^ (uint64_t)c) * 1099511628211ULL;
    }
    sc->str_hash = h;
    sc->strings++;
}

static void scan_number(Scanner *sc) {
    int neg = 0;
    if (sc->buf[sc->pos] == '-') {
        neg = 1;
        sc->pos++;
    }
    uint64_t acc = 0;
    while (sc->pos < sc->len) {
        uint8_t c = sc->buf[sc->pos];
        if (c >= '0' && c <= '9') {
            acc = acc * 10ULL + (uint64_t)(c - '0');
            sc->pos++;
        } else {
            break;
        }
    }
    if (neg) {
        sc->num_sum -= (int64_t)acc;
    } else {
        sc->num_sum += (int64_t)acc;
    }
    sc->numbers++;
}

static void scan_json(Scanner *sc) {
    const uint8_t *buf = sc->buf;
    size_t len = sc->len;
    while (sc->pos < len) {
        uint8_t c = buf[sc->pos];
        switch (c) {
            case ' ':
            case '\t':
            case '\n':
            case '\r':
            case ',':
            case ':':
            case '}':
            case ']':
                sc->pos++;
                break;
            case '{':
                sc->objects++;
                sc->pos++;
                break;
            case '[':
                sc->arrays++;
                sc->pos++;
                break;
            case '"':
                scan_string(sc);
                break;
            case 't':
                sc->bools++;
                sc->pos += 4;
                break;
            case 'f':
                sc->bools++;
                sc->pos += 5;
                break;
            case 'n':
                sc->nulls++;
                sc->pos += 4;
                break;
            case '-':
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
                scan_number(sc);
                break;
            default:
                sc->pos++;
                break;
        }
    }
}

int main(void) {
    uint8_t *buf = (uint8_t *)malloc(TARGET_LEN);
    if (!buf) {
        return 1;
    }
    size_t actual_len = generate_json(buf, TARGET_LEN);

    uint64_t total_objs = 0;
    uint64_t total_arrs = 0;
    uint64_t total_strs = 0;
    uint64_t total_nums = 0;
    uint64_t total_lits = 0;
    int64_t total_sum = 0;
    uint64_t total_hash = 14695981039346656037ULL;

    for (int run = 0; run < RUNS; run++) {
        Scanner sc;
        sc.buf = buf;
        sc.len = actual_len;
        sc.pos = 0;
        sc.objects = 0;
        sc.arrays = 0;
        sc.strings = 0;
        sc.numbers = 0;
        sc.bools = 0;
        sc.nulls = 0;
        sc.num_sum = 0;
        sc.str_hash = total_hash;

        scan_json(&sc);

        total_objs += sc.objects;
        total_arrs += sc.arrays;
        total_strs += sc.strings;
        total_nums += sc.numbers;
        total_lits += sc.bools + sc.nulls;
        total_sum += sc.num_sum;
        total_hash = sc.str_hash;

        // Mutate a digit inside the first record's "id":0 to prevent hoisting
        if (actual_len > 10 && buf[7] >= '0' && buf[7] <= '8') {
            buf[7] = (uint8_t)(buf[7] + 1);
        }
    }

    free(buf);
    printf("CHECKSUM=%llu:%llu:%llu:%llu:%llu:%lld:%016llx\n",
           (unsigned long long)total_objs,
           (unsigned long long)total_arrs,
           (unsigned long long)total_strs,
           (unsigned long long)total_nums,
           (unsigned long long)total_lits,
           (long long)total_sum,
           (unsigned long long)total_hash);
    return 0;
}
