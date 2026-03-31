#include "ntt.h"
#include <stdint.h>

int16_t zetas[128];
static int8_t initialized = 0;

int16_t barrett_reduce(int32_t a) {
  int32_t t = ((int64_t)20159 * a + (1 << 25)) >> 26;
  return (int16_t)(a - t * Q);
}

int16_t fqmul(int16_t a, int16_t b) { return barrett_reduce((int32_t)a * b); }

static int16_t modpow(int32_t base, int32_t exp, int32_t mod) {
  int32_t result = 1;
  base %= mod;
  for (; exp > 0; exp >>= 1) {
    if (exp & 1)
      result = result * base % mod;
    base = base * base % mod;
  }
  return (int16_t)result;
}

static uint8_t brv7(uint8_t x) {
  uint8_t r = 0;
  for (int i = 0; i < 7; i++) {
    r = (uint8_t)((r << 1) | (x & 1));
    x >>= 1;
  }
  return r;
}

void ntt_init(void) {
  if (initialized)
    return;
  for (int k = 0; k < 128; k++)
    zetas[k] = modpow(17, brv7((uint8_t)(k + 1)), Q);
  initialized = 1;
}

void ntt(int16_t r[N]) {
  int k = 0;
  for (int len = 128; len >= 2; len >>= 1) {
    for (int start = 0; start < N; start += 2 * len) {
      int16_t zeta = zetas[k++];
      for (int j = start; j < start + len; j++) {
        int16_t t = fqmul(zeta, r[j + len]);
        r[j + len] = barrett_reduce(r[j] - t + Q);
        r[j] = barrett_reduce(r[j] + t);
      }
    }
  }
}

void invntt(int16_t r[N]) {
  int k = 126;
  for (int len = 2; len <= 128; len <<= 1) {
    for (int start = 0; start < N; start += 2 * len) {
      int16_t zeta = zetas[k--];
      for (int j = start; j < start + len; j++) {
        int16_t t = r[j];
        r[j] = barrett_reduce(t + r[j + len]);
        r[j + len] = fqmul(zeta, barrett_reduce(r[j + len] - t + Q));
      }
    }
  }
  for (int j = 0; j < N; j++)
    r[j] = fqmul(r[j], 3303);
}

void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2],
             int16_t zeta) {
  r[0] = barrett_reduce(fqmul(a[1], b[1]));
  r[0] = barrett_reduce(fqmul(r[0], zeta) + fqmul(a[0], b[0]));
  r[1] = barrett_reduce(fqmul(a[0], b[1]) + fqmul(a[1], b[0]));
}

void poly_mul_ntt_internal(int16_t r[N], const int16_t a[N],
                           const int16_t b[N]) {
  int16_t a_ntt[N], b_ntt[N];
  for (int i = 0; i < N; i++) {
    a_ntt[i] = a[i];
    b_ntt[i] = b[i];
  }
  ntt(a_ntt);
  ntt(b_ntt);
  for (int i = 0; i < 64; i++) {
    basemul(&r[4 * i], &a_ntt[4 * i], &b_ntt[4 * i], zetas[63 + i]);
    basemul(&r[4 * i + 2], &a_ntt[4 * i + 2], &b_ntt[4 * i + 2],
            (int16_t)(Q - zetas[63 + i]));
  }
  invntt(r);
}
