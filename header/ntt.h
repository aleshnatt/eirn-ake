#ifndef NTT_H
#define NTT_H
#include <stdint.h>
#define N 256
#define Q 3329
void ntt_init(void);
void ntt(int16_t r[N]);
void invntt(int16_t r[N]);
void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);
void poly_mul_ntt_internal(int16_t r[N], const int16_t a[N], const int16_t b[N]);
int16_t barrett_reduce(int32_t a);
int16_t fqmul(int16_t a, int16_t b);
extern int16_t zetas[128];
#endif
