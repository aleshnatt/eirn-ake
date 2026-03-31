/*
 * eirn_ake.c — Eirn-AKE Protocol Implementation
 */
#include "eirn_ake.h"
#include "eirn_naxos.h"
#include "kem.h"
#include <string.h>

static void ake_kdf(
    uint8_t        ss[32],
    const uint8_t *input,
    size_t         input_len)
{
    const char *label    = "Eirn-AKE-v1";
    size_t      llen     = 11;
    size_t      total    = 1 + input_len + llen;
    uint8_t     buf[total];

    buf[0] = 0x53;
    memcpy(buf + 1, input, input_len);
    memcpy(buf + 1 + input_len, label, llen);
    sha3_256(ss, buf, total);
}

void eirn_ake_prekey_gen(
    eirn_ake_bundle *bundle,
    uint8_t          sk_B [KEM_SECRETKEYBYTES],
    uint8_t          ssk_B[KEM_SECRETKEYBYTES],
    uint8_t          osk_B[AKE_MAX_ONETIME_PREKEYS][KEM_SECRETKEYBYTES])
{
    /* 1. Identity keypair */
    crypto_kem_keypair(bundle->pk_B, sk_B);

    /* 2. Signed prekey */
    crypto_kem_keypair(bundle->spk_B, ssk_B);

    /* 3. KEM commitment */
    uint8_t com_in[1 + K * POLY_BYTES + KEM_PUBLICKEYBYTES + 21];
    size_t off = 0;
    com_in[off++] = 0x43;  /* 'C' for Commit */
    memcpy(com_in + off, ssk_B, K * POLY_BYTES);             off += K * POLY_BYTES;
    memcpy(com_in + off, bundle->spk_B, KEM_PUBLICKEYBYTES); off += KEM_PUBLICKEYBYTES;
    memcpy(com_in + off, "eirn-prekey-commit", 18);
    sha3_256(bundle->com_B, com_in, off + 18);

    /* 4. One-time prekeys */
    bundle->n_opk = AKE_MAX_ONETIME_PREKEYS;
    for (int i = 0; i < AKE_MAX_ONETIME_PREKEYS; i++) {
        crypto_kem_keypair(bundle->opk_B[i], osk_B[i]);
    }
}

void eirn_ake_send(
    uint8_t                *msg0,
    uint8_t                 ss[32],
    const uint8_t          *pk_A,
    const uint8_t          *sk_A,
    const eirn_ake_bundle  *bundle)
{
    int opk_idx = (bundle->n_opk > 0) ? (bundle->n_opk - 1) : 0;
    const uint8_t *opk_B = bundle->opk_B[opk_idx];

    /* Ephemeral keypair */
    uint8_t ek_A[KEM_PUBLICKEYBYTES], esk_A_full[KEM_SECRETKEYBYTES];
    crypto_kem_keypair(ek_A, esk_A_full);
    const uint8_t *esk_A = esk_A_full;

    uint8_t ct_1[KEM_CIPHERTEXTBYTES], K_1[32];
    uint8_t ct_2[KEM_CIPHERTEXTBYTES], K_2[32];
    uint8_t ct_3[KEM_CIPHERTEXTBYTES], K_3[32];
    uint8_t ct_4[KEM_CIPHERTEXTBYTES], K_4[32];

    /* K_1: Encaps to Bob's identity key */
    crypto_kem_enc(ct_1, K_1, bundle->pk_B);

    /* K_2: Encaps to Bob's signed prekey */
    crypto_kem_enc(ct_2, K_2, bundle->spk_B);

    /* K_3: Encaps to Bob's one-time prekey */
    crypto_kem_enc(ct_3, K_3, opk_B);

    /* K_4: NAXOS authentication encapsulation */
    uint8_t ctx[KEM_PUBLICKEYBYTES * 3];
    memcpy(ctx,                          pk_A,         KEM_PUBLICKEYBYTES);
    memcpy(ctx + KEM_PUBLICKEYBYTES,     bundle->pk_B, KEM_PUBLICKEYBYTES);
    memcpy(ctx + KEM_PUBLICKEYBYTES * 2, ek_A,         KEM_PUBLICKEYBYTES);

    eirn_naxos_encaps(ct_4, K_4, bundle->spk_B, sk_A, esk_A, ctx, sizeof(ctx));

    /* KDF */
    size_t kdf_len = 4*32 + 3 * KEM_PUBLICKEYBYTES + 4 * KEM_CIPHERTEXTBYTES;
    uint8_t kdf_input[kdf_len];
    size_t  p = 0;

    memcpy(kdf_input + p, K_1, 32);  p += 32;
    memcpy(kdf_input + p, K_2, 32);  p += 32;
    memcpy(kdf_input + p, K_3, 32);  p += 32;
    memcpy(kdf_input + p, K_4, 32);  p += 32;
    memcpy(kdf_input + p, pk_A,         KEM_PUBLICKEYBYTES); p += KEM_PUBLICKEYBYTES;
    memcpy(kdf_input + p, bundle->pk_B, KEM_PUBLICKEYBYTES); p += KEM_PUBLICKEYBYTES;
    memcpy(kdf_input + p, ek_A,         KEM_PUBLICKEYBYTES); p += KEM_PUBLICKEYBYTES;
    memcpy(kdf_input + p, ct_1,         KEM_CIPHERTEXTBYTES); p += KEM_CIPHERTEXTBYTES;
    memcpy(kdf_input + p, ct_2,         KEM_CIPHERTEXTBYTES); p += KEM_CIPHERTEXTBYTES;
    memcpy(kdf_input + p, ct_3,         KEM_CIPHERTEXTBYTES); p += KEM_CIPHERTEXTBYTES;
    memcpy(kdf_input + p, ct_4,         KEM_CIPHERTEXTBYTES);

    ake_kdf(ss, kdf_input, kdf_len);

    /* MSG_0 */
    p = 0;
    memcpy(msg0 + p, pk_A,  KEM_PUBLICKEYBYTES);    p += KEM_PUBLICKEYBYTES;
    memcpy(msg0 + p, ek_A,  KEM_PUBLICKEYBYTES);    p += KEM_PUBLICKEYBYTES;
    memcpy(msg0 + p, ct_1,  KEM_CIPHERTEXTBYTES);   p += KEM_CIPHERTEXTBYTES;
    memcpy(msg0 + p, ct_2,  KEM_CIPHERTEXTBYTES);   p += KEM_CIPHERTEXTBYTES;
    memcpy(msg0 + p, ct_3,  KEM_CIPHERTEXTBYTES);   p += KEM_CIPHERTEXTBYTES;
    memcpy(msg0 + p, ct_4,  KEM_CIPHERTEXTBYTES);   p += KEM_CIPHERTEXTBYTES;
    msg0[p] = (uint8_t)opk_idx;
}

void eirn_ake_recv_full(
    uint8_t       ss[32],
    const uint8_t *msg0,
    const uint8_t *pk_B,
    const uint8_t *sk_B,
    const uint8_t *ssk_B,
    const uint8_t  osk_B[AKE_MAX_ONETIME_PREKEYS][KEM_SECRETKEYBYTES])
{
    size_t        p = 0;
    const uint8_t *pk_A  = msg0 + p;  p += KEM_PUBLICKEYBYTES;
    const uint8_t *ek_A  = msg0 + p;  p += KEM_PUBLICKEYBYTES;
    const uint8_t *ct_1  = msg0 + p;  p += KEM_CIPHERTEXTBYTES;
    const uint8_t *ct_2  = msg0 + p;  p += KEM_CIPHERTEXTBYTES;
    const uint8_t *ct_3  = msg0 + p;  p += KEM_CIPHERTEXTBYTES;
    const uint8_t *ct_4  = msg0 + p;  p += KEM_CIPHERTEXTBYTES;
    int            opk_idx = (int)msg0[p];

    uint8_t K_1[32], K_2[32], K_3[32], K_4[32];

    crypto_kem_dec(K_1, ct_1, sk_B);
    crypto_kem_dec(K_2, ct_2, ssk_B);
    crypto_kem_dec(K_3, ct_3, osk_B[opk_idx]);

    eirn_naxos_decaps(K_4, ssk_B, ct_4);

    size_t kdf_len = 4*32 + 3 * KEM_PUBLICKEYBYTES + 4 * KEM_CIPHERTEXTBYTES;
    uint8_t kdf_input[kdf_len];
    p = 0;
    memcpy(kdf_input + p, K_1, 32); p += 32;
    memcpy(kdf_input + p, K_2, 32); p += 32;
    memcpy(kdf_input + p, K_3, 32); p += 32;
    memcpy(kdf_input + p, K_4, 32); p += 32;
    memcpy(kdf_input + p, pk_A, KEM_PUBLICKEYBYTES);  p += KEM_PUBLICKEYBYTES;
    memcpy(kdf_input + p, pk_B, KEM_PUBLICKEYBYTES);  p += KEM_PUBLICKEYBYTES;
    memcpy(kdf_input + p, ek_A, KEM_PUBLICKEYBYTES);  p += KEM_PUBLICKEYBYTES;
    memcpy(kdf_input + p, ct_1, KEM_CIPHERTEXTBYTES); p += KEM_CIPHERTEXTBYTES;
    memcpy(kdf_input + p, ct_2, KEM_CIPHERTEXTBYTES); p += KEM_CIPHERTEXTBYTES;
    memcpy(kdf_input + p, ct_3, KEM_CIPHERTEXTBYTES); p += KEM_CIPHERTEXTBYTES;
    memcpy(kdf_input + p, ct_4, KEM_CIPHERTEXTBYTES);

    ake_kdf(ss, kdf_input, kdf_len);
}
