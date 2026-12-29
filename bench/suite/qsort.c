#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define COUNT 200000
#define RUNS 5

static uint64_t next_rand(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void insertion_sort(int64_t *a, int64_t lo, int64_t hi) {
    for (int64_t i = lo + 1; i <= hi; i++) {
        int64_t key = a[i];
        int64_t j = i - 1;
        while (j >= lo && a[j] > key) {
            a[j + 1] = a[j];
            j--;
        }
        a[j + 1] = key;
    }
}

static int64_t median_of_three(int64_t *a, int64_t lo, int64_t mid, int64_t hi) {
    int64_t x = a[lo];
    int64_t y = a[mid];
    int64_t z = a[hi];
    if (x < y) {
        if (y < z) return y;
        return (x < z) ? z : x;
    } else {
        if (x < z) return x;
        return (y < z) ? z : y;
    }
}

static void quicksort(int64_t *a, int64_t lo, int64_t hi) {
    while (hi - lo > 16) {
        int64_t mid = lo + ((hi - lo) >> 1);
        int64_t pivot = median_of_three(a, lo, mid, hi);
        int64_t i = lo;
        int64_t j = hi;
        for (;;) {
            while (a[i] < pivot) i++;
            while (a[j] > pivot) j--;
            if (i >= j) break;
            int64_t tmp = a[i];
            a[i] = a[j];
            a[j] = tmp;
            i++;
            j--;
        }
        if (j - lo < hi - j) {
            quicksort(a, lo, j);
            lo = j + 1;
        } else {
            quicksort(a, j + 1, hi);
            hi = j;
        }
    }
    if (lo < hi) {
        insertion_sort(a, lo, hi);
    }
}

int main(void) {
    int64_t *arr = (int64_t *)malloc((size_t)COUNT * sizeof(int64_t));
    if (!arr) {
        return 1;
    }

    uint64_t rng = 0x243f6a8885a308d3ULL;
    uint64_t checksum = 0x13198a2e03707344ULL;

    for (int run = 0; run < RUNS; run++) {
        for (int i = 0; i < COUNT; i++) {
            uint64_t r = next_rand(&rng);
            arr[i] = (int64_t)(r ^ (r >> 1));
        }
        quicksort(arr, 0, COUNT - 1);

        int sorted_ok = 1;
        uint64_t h = 14695981039346656037ULL;
        for (int i = 0; i < COUNT; i++) {
            if (i > 0 && arr[i - 1] > arr[i]) {
                sorted_ok = 0;
            }
            h ^= (uint64_t)arr[i];
            h *= 1099511628211ULL;
        }
        if (!sorted_ok) {
            checksum ^= 0xdeadbeefdeadbeefULL;
        }
        checksum = (checksum * 1315423911ULL) ^ h;
    }

    free(arr);
    printf("CHECKSUM=%016llx\n", (unsigned long long)checksum);
    return 0;
}
