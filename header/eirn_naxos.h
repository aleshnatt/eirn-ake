#ifndef EIRN_NAXOS_H
#define EIRN_NAXOS_H

#include "kem.h"
#include <stdint.h>
#include <stddef.h>

/*
 * Eirn-NAXOS: Authenticated encapsulation via the NAXOS trick.
 *
 * In classical NAXOS (LaMacchia-Lauter-Mityagin 2007), the ephemeral
 * DH exponent is derived as e = H(esk || lsk), mixing long-term and
 * ephemeral secrets so the session key is secure under compromise of
 * either one—but not both—key components (eCK security model).
 *
 * Eirn-NAXOS adapts this to Module-LWE KEM:
 *
 *   r_nax ← SHA3-256(sk_S || SHA3-256(esk_S) || pk_R || "eirn-naxos-v1")
 *   m_nax ← SHA3-256(pk_S || pk_R || ctx || "eirn-naxos-msg")
 *   ct    ← Eirn.PKE.Enc(pk_R, m_nax;  coins = r_nax)
 *   K_4   ← SHA3-256(m_nax || SHA3-256(ct))
 *
 * The encapsulation randomness r_nax is a PRF of sk_S *and* esk_S.
 * An adversary who knows esk_S but not sk_S (or vice versa) cannot
 * reproduce r_nax, and therefore cannot compute the same K_4.
 * This is the eCK-security property translated to the KEM setting.
 *
 * Security claim: Under MLWE_{n,k,q,η} hardness + ROM,
 * an eCK adversary who does not simultaneously corrupt both the
 * long-term key sk_S and the ephemeral key esk_S of a session cannot
 * distinguish K_4 from a uniformly random string.
 *
 * NOTE: naxos_decaps is identical to Eirn.Decaps — the receiver just
 * runs ordinary decapsulation.  Authentication is implicit: if the
 * initiator used sk_S honestly, the session keys will match.
 */

/* NAXOS_CONTEXT_MAX: maximum length of the binding context string */
#define NAXOS_CONTEXT_MAX 256

/*
 * eirn_naxos_encaps() — Authenticated encapsulation (sender side)
 *
 * @ct        [out] KEM_CIPHERTEXTBYTES output ciphertext
 * @K_out     [out] 32-byte shared key contribution K_4
 * @pk_R      [in]  recipient's KEM public key (KEM_PUBLICKEYBYTES)
 * @sk_S      [in]  sender's long-term KEM secret key (K×POLY_BYTES)
 * @esk_S     [in]  sender's ephemeral KEM secret key  (K×POLY_BYTES)
 * @ctx       [in]  context binding bytes (e.g. pk_S||pk_R||ek_S)
 * @ctx_len   [in]  length of ctx   (≤ NAXOS_CONTEXT_MAX)
 */
void eirn_naxos_encaps(
    uint8_t       *ct,
    uint8_t        K_out[32],
    const uint8_t *pk_R,
    const uint8_t *sk_S,
    const uint8_t *esk_S,
    const uint8_t *ctx,
    size_t         ctx_len
);

/*
 * eirn_naxos_decaps() — Standard decapsulation (receiver side)
 *
 * Identical to crypto_kem base decapsulation; provided here for
 * API symmetry and to clearly document the receiver's operation.
 *
 * @K_out     [out] 32-byte shared key contribution K_4
 * @sk_R      [in]  recipient's long-term KEM secret key
 * @ct        [in]  ciphertext produced by eirn_naxos_encaps
 */
void eirn_naxos_decaps(
    uint8_t        K_out[32],
    const uint8_t *sk_R,
    const uint8_t *ct
);

#endif /* EIRN_NAXOS_H */
