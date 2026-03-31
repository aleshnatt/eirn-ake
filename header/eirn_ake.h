/*
 * eirn_ake.h — Eirn-AKE: Pure MLWE Asynchronous Authenticated Key Exchange
 */
#ifndef EIRN_AKE_H
#define EIRN_AKE_H

#include "kem.h"
#include <stdint.h>

/* Number of one-time prekeys Bob uploads per bundle */
#define AKE_MAX_ONETIME_PREKEYS  10

/*
 * Bob's prekey bundle (what he uploads to the server)
 */
typedef struct {
    uint8_t pk_B [KEM_PUBLICKEYBYTES];               /* identity pk */
    uint8_t spk_B[KEM_PUBLICKEYBYTES];               /* signed prekey pk */
    uint8_t opk_B[AKE_MAX_ONETIME_PREKEYS][KEM_PUBLICKEYBYTES];
    uint8_t com_B[32];   /* KEM commitment = H(ssk_B || spk_B || "prekey") */
    int     n_opk;       /* number of available one-time prekeys */
} eirn_ake_bundle;

#define AKE_MSG0_BYTES  (KEM_PUBLICKEYBYTES * 2 + KEM_CIPHERTEXTBYTES * 4 + 1)

/*
 * Generate Bob's full prekey bundle.
 */
void eirn_ake_prekey_gen(
    eirn_ake_bundle *bundle,
    uint8_t          sk_B [KEM_SECRETKEYBYTES],
    uint8_t          ssk_B[KEM_SECRETKEYBYTES],
    uint8_t          osk_B[AKE_MAX_ONETIME_PREKEYS][KEM_SECRETKEYBYTES]
);

/*
 * Alice constructs initial message.
 */
void eirn_ake_send(
    uint8_t                *msg0,
    uint8_t                 ss[32],
    const uint8_t          *pk_A,
    const uint8_t          *sk_A,   /* full KEM_SECRETKEYBYTES */
    const eirn_ake_bundle  *bundle
);

/*
 * Bob processes initial message.
 */
void eirn_ake_recv_full(
    uint8_t       ss[32],
    const uint8_t *msg0,
    const uint8_t *pk_B,   /* Bob's identity public key */
    const uint8_t *sk_B,   /* full KEM_SECRETKEYBYTES */
    const uint8_t *ssk_B,  /* full KEM_SECRETKEYBYTES */
    const uint8_t  osk_B[AKE_MAX_ONETIME_PREKEYS][KEM_SECRETKEYBYTES]
);

#endif /* EIRN_AKE_H */
