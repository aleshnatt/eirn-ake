#include "kem.h"
#include <stdio.h>

void randombytes(uint8_t *out, size_t outlen) {
  FILE *f = fopen("/dev/urandom", "rb");
  if (!f)
    return;
  fread(out, 1, outlen, f);
  fclose(f);
}

static void keccak_f1600(uint64_t *state) {
  const uint64_t RC[24] = {
      0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
      0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
      0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
      0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
      0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
      0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
      0x8000000000008080, 0x0000000080000001, 0x8000000080008008};
  const int ROT[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                       27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
  const int PILN[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                        15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};
  for (int round = 0; round < 24; round++) {
    uint64_t C[5], D[5];
    for (int i = 0; i < 5; i++)
      C[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^
             state[i + 20];
    for (int i = 0; i < 5; i++)
      D[i] = C[(i + 4) % 5] ^ ((C[(i + 1) % 5] << 1) ^ (C[(i + 1) % 5] >> 63));
    for (int i = 0; i < 25; i++)
      state[i] ^= D[i % 5];
    uint64_t t = state[1], next;
    for (int i = 0; i < 24; i++) {
      next = state[PILN[i]];
      state[PILN[i]] = (t << ROT[i]) ^ (t >> (64 - ROT[i]));
      t = next;
    }
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; i++)
        C[i] = state[j + i];
      for (int i = 0; i < 5; i++)
        state[j + i] ^= (~C[(i + 1) % 5]) & C[(i + 2) % 5];
    }
    state[0] ^= RC[round];
  }
}

void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen) {
  uint64_t state[25] = {0};
  uint8_t *st = (uint8_t *)state;
  size_t i, p = 0;
  for (i = 0; i < inlen; i++) {
    st[p++] ^= in[i];
    if (p == 136) {
      keccak_f1600(state);
      p = 0;
    }
  }
  st[p] ^= 0x06;
  st[135] ^= 0x80;
  keccak_f1600(state);
  for (i = 0; i < 32; i++)
    out[i] = st[i];
}
