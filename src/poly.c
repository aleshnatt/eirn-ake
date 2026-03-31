#include "poly.h"
#include "kem.h"
#include "ntt.h"

/* ------------------------------------------------------------------ *
 * 12-bit packed serialization (canonical Kyber-compatible format)
 * Each coefficient ∈ [0, q) fits in 12 bits.
 * 2 coefficients → 3 bytes.   N=256 coefficients → 384 bytes per poly.
 * ------------------------------------------------------------------ */
void poly_tobytes(uint8_t *r, const poly *p) {
    for (int i = 0; i < N / 2; i++) {
        uint16_t t0 = (uint16_t)(((p->coeffs[2*i]   % Q) + Q) % Q);
        uint16_t t1 = (uint16_t)(((p->coeffs[2*i+1] % Q) + Q) % Q);
        r[3*i]   = (uint8_t)(t0 & 0xFF);
        r[3*i+1] = (uint8_t)((t0 >> 8) | ((t1 & 0x0F) << 4));
        r[3*i+2] = (uint8_t)(t1 >> 4);
    }
}

void poly_frombytes(poly *r, const uint8_t *a) {
    for (int i = 0; i < N / 2; i++) {
        r->coeffs[2*i]   = (int16_t)(((uint16_t)a[3*i]
                             | ((uint16_t)(a[3*i+1] & 0x0F) << 8)) % Q);
        r->coeffs[2*i+1] = (int16_t)(((uint16_t)(a[3*i+1] >> 4)
                             | ((uint16_t)a[3*i+2] << 4)) % Q);
    }
}

/* ------------------------------------------------------------------ *
 * Message encode/decode  (1 bit → q/2 rounding)
 * ------------------------------------------------------------------ */
void poly_frommsg(poly *r, const uint8_t msg[32]) {
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 8; j++)
            r->coeffs[8*i+j] = ((msg[i] >> j) & 1) ? ((Q + 1) / 2) : 0;
}

void poly_tomsg(uint8_t msg[32], const poly *r) {
    for (int i = 0; i < 32; i++) msg[i] = 0;
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 8; j++) {
            int16_t c = (r->coeffs[8*i+j] % Q + Q) % Q;
            msg[i] |= (uint8_t)((c > Q/4 && c < 3*Q/4) << j);
        }
}

/* ------------------------------------------------------------------ *
 * Arithmetic
 * ------------------------------------------------------------------ */
void poly_add(poly *c, const poly *a, const poly *b) {
    for (int i = 0; i < N; i++)
        c->coeffs[i] = barrett_reduce(a->coeffs[i] + b->coeffs[i]);
}

void poly_sub(poly *c, const poly *a, const poly *b) {
    for (int i = 0; i < N; i++)
        c->coeffs[i] = barrett_reduce(a->coeffs[i] - b->coeffs[i] + Q);
}

/*
 * poly_mul_ntt: NTT-based multiplication in R_q = Z_q[X]/(X^256+1).
 * Cost: 2 × NTT + 128 basemul + 1 × INTT = O(n log n).
 * Delegates to poly_mul_ntt() in ntt.c.
 */
void poly_mul(poly *c, const poly *a, const poly *b) {
    poly_mul_ntt_internal(c->coeffs, a->coeffs, b->coeffs);
}

/*
 * poly_mul_schoolbook: O(n²) reference implementation kept for benchmarks.
 * NOT used in the protocol — only for comparison.
 */
void poly_mul_schoolbook(poly *c, const poly *a, const poly *b) {
    int32_t r[N * 2] = {0};
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++)
            r[i + j] = barrett_reduce(r[i + j] + (int32_t)a->coeffs[i] * b->coeffs[j]);
    for (int i = 0; i < N; i++) {
        int32_t val = barrett_reduce(r[i] - r[i + N] + Q);
        c->coeffs[i] = (int16_t)((val % Q + Q) % Q);
    }
}

/* ------------------------------------------------------------------ *
 * Polyvec serialization (uses 12-bit poly_tobytes/frombytes)
 * ------------------------------------------------------------------ */
void polyvec_frombytes(polyvec *r, const uint8_t *a) {
    for (int i = 0; i < K; i++)
        poly_frombytes(&r->vec[i], a + i * POLY_BYTES);
}

void polyvec_tobytes(uint8_t *r, const polyvec *p) {
    for (int i = 0; i < K; i++)
        poly_tobytes(r + i * POLY_BYTES, &p->vec[i]);
}

/* ------------------------------------------------------------------ *
 * Uniform sampling via rejection sampling from SHA3-256 output
 * ------------------------------------------------------------------ */
void poly_uniform(poly *r, const uint8_t *seed, uint8_t n1, uint8_t n2) {
    uint8_t in[35], out[32];
    for (int i = 0; i < 32; i++) in[i] = seed[i];
    in[32] = n1; in[33] = n2;
    int count = 0, block = 0;
    while (count < N) {
        in[34] = (uint8_t)(block++);
        sha3_256(out, in, 35);
        for (int i = 0; i + 2 < 32 && count < N; i += 3) {
            uint16_t d1 = (uint16_t)(out[i] | ((out[i+1] & 0x0F) << 8));
            uint16_t d2 = (uint16_t)((out[i+1] >> 4) | ((uint16_t)out[i+2] << 4));
            if (d1 < Q && count < N) r->coeffs[count++] = (int16_t)d1;
            if (d2 < Q && count < N) r->coeffs[count++] = (int16_t)d2;
        }
    }
}

/* ------------------------------------------------------------------ *
 * Centered binomial noise η=2: each coeff = Σa_i - Σb_i, a,b ∈ {0,1}
 * ------------------------------------------------------------------ */
void poly_getnoise(poly *r, const uint8_t *seed, uint8_t nonce) {
    uint8_t buf[128], in[34];
    for (int i = 0; i < 32; i++) in[i] = seed[i];
    in[32] = nonce;
    for (int i = 0; i < 4; i++) { in[33] = (uint8_t)i; sha3_256(buf + i*32, in, 34); }
    for (int i = 0; i < N; i++) {
        uint8_t a = (buf[i/2] >> (4*(i%2))) & 0x0F;
        int t1 = (a & 1) + ((a >> 1) & 1);
        int t2 = ((a >> 2) & 1) + ((a >> 3) & 1);
        int16_t val = (int16_t)(t1 - t2);
        r->coeffs[i] = val < 0 ? (int16_t)(val + Q) : val;
    }
}

/* ------------------------------------------------------------------ *
 * Matrix / vector operations
 * ------------------------------------------------------------------ */
void polyvec_matrix_expand(polyvec a[K], const uint8_t *seed) {
    for (int i = 0; i < K; i++)
        for (int j = 0; j < K; j++)
            poly_uniform(&a[i].vec[j], seed, (uint8_t)i, (uint8_t)j);
}

void polyvec_getnoise(polyvec *r, const uint8_t *seed, uint8_t nonce) {
    for (int i = 0; i < K; i++)
        poly_getnoise(&r->vec[i], seed, nonce + i);
}

void polyvec_add(polyvec *c, const polyvec *a, const polyvec *b) {
    for (int i = 0; i < K; i++)
        poly_add(&c->vec[i], &a->vec[i], &b->vec[i]);
}

void polyvec_mul_matrix(polyvec *t, const polyvec a[K], const polyvec *s) {
    for (int i = 0; i < K; i++)
        polyvec_inner_product(&t->vec[i], &a[i], s);
}

void polyvec_inner_product(poly *r, const polyvec *a, const polyvec *b) {
    poly tmp;
    for (int i = 0; i < N; i++) r->coeffs[i] = 0;
    for (int i = 0; i < K; i++) {
        poly_mul(&tmp, &a->vec[i], &b->vec[i]);
        poly_add(r, r, &tmp);
    }
}
