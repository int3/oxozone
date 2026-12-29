#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define N 256
#define ITERS 24

static void matmul_ikj(const double *a, const double *b, double *c, int n) {
    int total = n * n;
    for (int idx = 0; idx < total; idx++) {
        c[idx] = 0.0;
    }
    for (int i = 0; i < n; i++) {
        double *ci = c + i * n;
        const double *ai = a + i * n;
        for (int k = 0; k < n; k++) {
            double aik = ai[k];
            const double *bk = b + k * n;
            for (int j = 0; j < n; j++) {
                ci[j] += aik * bk[j];
            }
        }
    }
}

int main(void) {
    size_t elems = (size_t)N * (size_t)N;
    double *a = (double *)malloc(elems * sizeof(double));
    double *b = (double *)malloc(elems * sizeof(double));
    double *c = (double *)malloc(elems * sizeof(double));
    if (!a || !b || !c) {
        free(a);
        free(b);
        free(c);
        return 1;
    }

    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            int idx = i * N + j;
            a[idx] = (double)((i * 31 + j * 17) % 97 - 48) * 0.0125;
            b[idx] = (double)((i * 13 + j * 29) % 89 - 44) * 0.0125;
        }
    }

    double total = 0.0;
    for (int iter = 0; iter < ITERS; iter++) {
        matmul_ikj(a, b, c, N);
        double trace = 0.0;
        for (int i = 0; i < N; i++) {
            trace += c[i * N + i] + 0.25 * c[i * N + ((i * 7 + iter) & (N - 1))];
        }
        total += trace;
        int pi = (iter * 19) & (N - 1);
        int pj = (iter * 37) & (N - 1);
        a[pi * N + pj] += 1e-4;
        b[pj * N + pi] -= 1e-4;
    }

    free(a);
    free(b);
    free(c);
    printf("CHECKSUM=%.6f\n", total);
    return 0;
}
