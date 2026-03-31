#include "kem.h"
#include "ntt.h"
#include <string.h>

/* ------------------------------------------------------------------
 * Domain-separated SHA3-256 calls for G (splits 64-byte output)
 * G(x) = SHA3-256(0x00||x) || SHA3-256(0x01||x)
 * ------------------------------------------------------------------ */
static void hash_g(uint8_t out[64], const uint8_t *in, size_t inlen) {
    uint8_t buf[inlen + 1];
    buf[0] = 0x00;
    memcpy(buf + 1, in, inlen);
    sha3_256(out, buf, inlen + 1);
    buf[0] = 0x01;
    sha3_256(out + 32, buf, inlen + 1);
}

/* ------------------------------------------------------------------
 * IND-CPA Key Generation
 * pk = (t, ρ)  where t = As + e,  A = Expand(ρ)
 * sk = s
 * ------------------------------------------------------------------ */
void indcpa_keypair(uint8_t *pk, uint8_t *sk) {
    ntt_init();
    uint8_t seed[32], buf[64];
    randombytes(seed, 32);
    hash_g(buf, seed, 32);

    polyvec a[K], s, e, t;
    polyvec_matrix_expand(a, buf);          /* A  ← Expand(ρ = buf[0..31]) */
    polyvec_getnoise(&s, buf + 32, 0);      /* s  ← CBD(σ) */
    polyvec_getnoise(&e, buf + 32, K);      /* e  ← CBD(σ) */
    polyvec_mul_matrix(&t, a, &s);          /* t  = As      */
    polyvec_add(&t, &t, &e);               /* t  = As + e  */

    polyvec_tobytes(pk, &t);               /* pk[0..K×POLY_BYTES-1] = t  */
    memcpy(pk + K * POLY_BYTES, buf, 32);  /* pk[K×POLY_BYTES..+31]  = ρ */
    polyvec_tobytes(sk, &s);               /* sk = s */
}

/* ------------------------------------------------------------------
 * IND-CPA Encryption
 * ct = (u = A^T r + e1, v = t^T r + e2 + msg_poly)
 * ------------------------------------------------------------------ */
void indcpa_enc(uint8_t *c, const uint8_t *m, const uint8_t *pk,
                const uint8_t *coins) {
    polyvec pk_t, y, e1, u, a[K], at[K];
    poly v, e2, k_poly;

    polyvec_frombytes(&pk_t, pk);
    polyvec_matrix_expand(a, pk + K * POLY_BYTES);

    /* Transpose A */
    for (int i = 0; i < K; i++)
        for (int j = 0; j < K; j++)
            at[i].vec[j] = a[j].vec[i];

    polyvec_getnoise(&y,  coins, 0);
    polyvec_getnoise(&e1, coins, K);
    poly_getnoise(&e2, coins, 2 * K);

    polyvec_mul_matrix(&u, at, &y);        /* u = A^T r + e1 */
    polyvec_add(&u, &u, &e1);

    polyvec_inner_product(&v, &pk_t, &y);  /* v = t^T r + e2 + msg */
    poly_add(&v, &v, &e2);
    poly_frommsg(&k_poly, m);
    poly_add(&v, &v, &k_poly);

    polyvec_tobytes(c, &u);
    poly_tobytes(c + K * POLY_BYTES, &v);
}

/* ------------------------------------------------------------------
 * IND-CPA Decryption
 * w = v - s^T u  →  decode bits
 * ------------------------------------------------------------------ */
void indcpa_dec(uint8_t *m, const uint8_t *c, const uint8_t *sk) {
    polyvec u, s;
    poly v, tmp;

    polyvec_frombytes(&u, c);
    poly_frombytes(&v, c + K * POLY_BYTES);
    polyvec_frombytes(&s, sk);

    polyvec_inner_product(&tmp, &u, &s);
    poly_sub(&tmp, &v, &tmp);
    poly_tomsg(m, &tmp);
}

/* ------------------------------------------------------------------
 * IND-CCA2 Key Generation
 * KEM sk = (ik_sk || pk || H(pk) || z)
 * ------------------------------------------------------------------ */
void crypto_kem_keypair(uint8_t *pk, uint8_t *sk) {
    indcpa_keypair(pk, sk);
    memcpy(sk + K * POLY_BYTES, pk, KEM_PUBLICKEYBYTES);
    sha3_256(sk + K * POLY_BYTES + KEM_PUBLICKEYBYTES, pk, KEM_PUBLICKEYBYTES);
    randombytes(sk + K * POLY_BYTES + KEM_PUBLICKEYBYTES + 32, 32);
}

/* ------------------------------------------------------------------
 * IND-CCA2 Encapsulation  (FO with implicit rejection)
 * ------------------------------------------------------------------ */
void crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    uint8_t m[32], buf[64], pk_hash[32];
    randombytes(m, 32);
    sha3_256(m, m, 32);                          /* m' = H(m) */
    sha3_256(pk_hash, pk, KEM_PUBLICKEYBYTES);   /* H(pk) */

    uint8_t in[64];
    memcpy(in, m, 32);
    memcpy(in + 32, pk_hash, 32);
    hash_g(buf, in, 64);                         /* (K̄, r) = G(m'||H(pk)) */

    indcpa_enc(ct, m, pk, buf + 32);

    uint8_t shared_in[64];
    memcpy(shared_in, buf, 32);
    sha3_256(shared_in + 32, ct, KEM_CIPHERTEXTBYTES);
    sha3_256(ss, shared_in, 64);
}

/* ------------------------------------------------------------------
 * Constant-time ciphertext comparison
 * ------------------------------------------------------------------ */
static uint8_t ct_verify(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t r = 0;
    for (size_t i = 0; i < len; i++) r |= a[i] ^ b[i];
    r = (uint8_t)((r >> 4) | (r & 15));
    r = (uint8_t)((r >> 2) | (r & 3));
    r = (uint8_t)((r >> 1) | (r & 1));
    return r;  /* 0 = equal, 1 = different */
}

/* Constant-time conditional move: r ← x if b=1 */
static void cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b) {
    b = (uint8_t)(-(int8_t)b);
    for (size_t i = 0; i < len; i++)
        r[i] ^= b & (x[i] ^ r[i]);
}

/* ------------------------------------------------------------------
 * IND-CCA2 Decapsulation
 * ------------------------------------------------------------------ */
void crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    const uint8_t *pk      = sk + K * POLY_BYTES;
    const uint8_t *pk_hash = pk + KEM_PUBLICKEYBYTES;
    const uint8_t *z       = pk_hash + 32;

    uint8_t m[32], buf[64], ct_check[KEM_CIPHERTEXTBYTES];

    indcpa_dec(m, ct, sk);

    uint8_t in[64];
    memcpy(in, m, 32);
    memcpy(in + 32, pk_hash, 32);
    hash_g(buf, in, 64);

    indcpa_enc(ct_check, m, pk, buf + 32);

    uint8_t fail = ct_verify(ct, ct_check, KEM_CIPHERTEXTBYTES);

    uint8_t shared_in[64];
    memcpy(shared_in, buf, 32);
    cmov(shared_in, z, 32, fail);            /* implicit rejection */
    sha3_256(shared_in + 32, ct, KEM_CIPHERTEXTBYTES);
    sha3_256(ss, shared_in, 64);
}
