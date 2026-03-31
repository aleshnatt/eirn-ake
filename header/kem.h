#ifndef KEM_H
#define KEM_H
#include "poly.h"
#include <stddef.h>
#include <stdint.h>

/*
 * Eirn-512 parameter set (k=2, n=256, q=3329, η=2)
 * Serialization: 12-bit packed → 384 bytes per poly
 *
 * Public key  = k polyvec (t) + 32-byte seed (ρ)
 *             = K × POLY_BYTES + 32  =  2×384+32  = 800 bytes
 *
 * Secret key  = polyvec (s) + pk + H(pk) + rejection seed z
 *             = K×POLY_BYTES + KEM_PUBLICKEYBYTES + 32 + 32
 *             = 768 + 800 + 64 = 1632 bytes
 *
 * Ciphertext  = k polyvec (u) + 1 poly (v)
 *             = K×POLY_BYTES + POLY_BYTES  =  3×384  = 1152 bytes
 */
#define KEM_PUBLICKEYBYTES  (K * POLY_BYTES + 32)          /* 800  bytes */
#define KEM_SECRETKEYBYTES  (K * POLY_BYTES + KEM_PUBLICKEYBYTES + 64) /* 1632 bytes */
#define KEM_CIPHERTEXTBYTES ((K + 1) * POLY_BYTES)         /* 1152 bytes */
#define KEM_BYTES           32

/* Internal IND-CPA PKE */
void indcpa_keypair(uint8_t *pk, uint8_t *sk);
void indcpa_enc(uint8_t *c, const uint8_t *m, const uint8_t *pk, const uint8_t *coins);
void indcpa_dec(uint8_t *m, const uint8_t *c, const uint8_t *sk);

/* IND-CCA2 KEM (FO transform with implicit rejection) */
void crypto_kem_keypair(uint8_t *pk, uint8_t *sk);
void crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
void crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* Utility */
void randombytes(uint8_t *out, size_t outlen);
void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen);

#endif
