#ifndef POLY_H
#define POLY_H
#include <stdint.h>
#include "ntt.h"

#define K          2
#define POLY_BYTES 384   /* 12-bit packing: N=256 coeffs × 12 bits / 8 = 384 bytes */

typedef struct { int16_t coeffs[N]; } poly;
typedef struct { poly vec[K]; }       polyvec;

/* Serialization (12-bit packed) */
void poly_tobytes(uint8_t *r, const poly *p);
void poly_frombytes(poly *r, const uint8_t *a);

/* Message encode/decode */
void poly_frommsg(poly *r, const uint8_t msg[32]);
void poly_tomsg(uint8_t msg[32], const poly *r);

/* Arithmetic */
void poly_add(poly *c, const poly *a, const poly *b);
void poly_sub(poly *c, const poly *a, const poly *b);
void poly_mul(poly *c, const poly *a, const poly *b);          /* NTT-based O(n log n) */
void poly_mul_schoolbook(poly *c, const poly *a, const poly *b); /* reference O(n²)    */

/* Polyvec */
void polyvec_tobytes(uint8_t *r, const polyvec *p);
void polyvec_frombytes(polyvec *r, const uint8_t *a);

/* Sampling */
void poly_uniform(poly *r, const uint8_t *seed, uint8_t nonce1, uint8_t nonce2);
void poly_getnoise(poly *r, const uint8_t *seed, uint8_t nonce);

/* Module operations */
void polyvec_matrix_expand(polyvec a[K], const uint8_t *seed);
void polyvec_getnoise(polyvec *r, const uint8_t *seed, uint8_t nonce);
void polyvec_add(polyvec *c, const polyvec *a, const polyvec *b);
void polyvec_mul_matrix(polyvec *t, const polyvec a[K], const polyvec *s);
void polyvec_inner_product(poly *r, const polyvec *a, const polyvec *b);

#endif
