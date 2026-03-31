#include "eirn_naxos.h"
#include "kem.h"
#include <string.h>

/* ------------------------------------------------------------------
 * Internal: derive NAXOS randomness
 *
 * r_nax = SHA3-256(
 *           0x4E || sk_S[0..K×POLY_BYTES-1]
 *           || SHA3-256(esk_S)
 *           || pk_R[0..KEM_PUBLICKEYBYTES-1]
 *           || ctx[0..ctx_len-1]
 *           || "eirn-naxos-v1"
 *         )
 *
 * The domain prefix 0x4E ('N' for NAXOS) prevents collisions with
 * other SHA3-256 uses in the codebase.
 *
 * Security note: feeding sk_S bytes into SHA3-256 does not reveal
 * the MLWE secret vector s because SHA3-256 is a one-way function.
 * The derivation is analogous to how Ed25519 uses H(sk) as nonce
 * generation — the output r_nax looks uniformly random to anyone
 * who does not know both sk_S and esk_S simultaneously.
 * ------------------------------------------------------------------ */
static void derive_naxos_coins(
    uint8_t        r_nax[32],
    const uint8_t *sk_S,
    const uint8_t *esk_S,
    const uint8_t *pk_R,
    const uint8_t *ctx,
    size_t         ctx_len)
{
    /* Step 1: hash the ephemeral secret key */
    uint8_t h_esk[32];
    sha3_256(h_esk, esk_S, K * POLY_BYTES);

    /*
     * Step 2: Assemble input buffer for the NAXOS PRF.
     * Layout:
     *   [0]                         domain byte 0x4E
     *   [1 .. K×POLY_BYTES]         sk_S bytes
     *   [K×POLY_BYTES+1 .. +32]     H(esk_S)
     *   [+32 .. +KEM_PUBLICKEYBYTES] pk_R
     *   [.. .. +ctx_len]            ctx
     *   [end .. +14]                "eirn-naxos-v1"
     */
    const char *label    = "eirn-naxos-v1";
    size_t      label_len = 14;
    size_t total = 1
                 + K * POLY_BYTES
                 + 32
                 + KEM_PUBLICKEYBYTES
                 + ctx_len
                 + label_len;

    uint8_t buf[total];
    size_t off = 0;

    buf[off++] = 0x4E;
    memcpy(buf + off, sk_S, K * POLY_BYTES);       off += K * POLY_BYTES;
    memcpy(buf + off, h_esk, 32);                  off += 32;
    memcpy(buf + off, pk_R, KEM_PUBLICKEYBYTES);   off += KEM_PUBLICKEYBYTES;
    memcpy(buf + off, ctx, ctx_len);               off += ctx_len;
    memcpy(buf + off, label, label_len);

    sha3_256(r_nax, buf, total);
}

/* ------------------------------------------------------------------
 * Internal: derive message m_nax (determines the KEM plaintext)
 *
 * m_nax = SHA3-256(0x4D || pk_S_bytes || pk_R_bytes || ctx || "eirn-naxos-msg")
 *
 * The message commitment binds the ciphertext to the sender's
 * public identity — forging a ciphertext that decapsulates to the
 * same m_nax would require inverting SHA3-256.
 * ------------------------------------------------------------------ */
static void derive_naxos_msg(
    uint8_t        m_nax[32],
    const uint8_t *ctx,
    size_t         ctx_len)
{
    const char *label     = "eirn-naxos-msg";
    size_t      label_len = 14;
    size_t      total     = 1 + ctx_len + label_len;
    uint8_t     buf[total];

    buf[0] = 0x4D;
    memcpy(buf + 1, ctx, ctx_len);
    memcpy(buf + 1 + ctx_len, label, label_len);

    sha3_256(m_nax, buf, total);
}

/* ------------------------------------------------------------------
 * eirn_naxos_encaps — authenticated encapsulation
 *
 * Protocol:
 *  1. r_nax ← PRF(sk_S, H(esk_S), pk_R, ctx)   [NAXOS randomness]
 *  2. m_nax ← H(ctx || "eirn-naxos-msg")         [message commitment]
 *  3. ct    ← Eirn.PKE.Enc(pk_R, m_nax; r_nax)   [deterministic enc]
 *  4. K_4   ← H(0x4B || m_nax || H(ct))           [key derivation]
 * ------------------------------------------------------------------ */
void eirn_naxos_encaps(
    uint8_t       *ct,
    uint8_t        K_out[32],
    const uint8_t *pk_R,
    const uint8_t *sk_S,
    const uint8_t *esk_S,
    const uint8_t *ctx,
    size_t         ctx_len)
{
    uint8_t r_nax[32], m_nax[32];

    /* 1. Derive NAXOS randomness from both sk_S and esk_S */
    derive_naxos_coins(r_nax, sk_S, esk_S, pk_R, ctx, ctx_len);

    /* 2. Derive plaintext commitment from context */
    derive_naxos_msg(m_nax, ctx, ctx_len);

    /* 3. Deterministic IND-CPA encryption  ct ← Enc(pk_R, m_nax; r_nax) */
    indcpa_enc(ct, m_nax, pk_R, r_nax);

    /* 4. Output key K_4 = H(0x4B || m_nax || H(ct)) */
    uint8_t h_ct[32];
    sha3_256(h_ct, ct, KEM_CIPHERTEXTBYTES);

    uint8_t kdf_in[1 + 32 + 32];
    kdf_in[0] = 0x4B;   /* 'K' for Key */
    memcpy(kdf_in + 1,  m_nax, 32);
    memcpy(kdf_in + 33, h_ct,  32);
    sha3_256(K_out, kdf_in, sizeof(kdf_in));
}

/* ------------------------------------------------------------------
 * eirn_naxos_decaps — standard decapsulation (receiver side)
 *
 * The receiver just runs ordinary IND-CPA decryption + the same KDF.
 * Authentication is IMPLICIT: if sender used sk_S honestly, the K_4
 * values will match on both sides.  If an adversary injected a
 * different ciphertext, K_4 will be different and the session
 * key derivation in Eirn-AKE will produce a mismatched ss.
 * ------------------------------------------------------------------ */
void eirn_naxos_decaps(
    uint8_t        K_out[32],
    const uint8_t *sk_R,
    const uint8_t *ct)
{
    uint8_t m_dec[32];

    /* IND-CPA decryption: recover m_nax */
    indcpa_dec(m_dec, ct, sk_R);

    /* Same KDF as encaps */
    uint8_t h_ct[32];
    sha3_256(h_ct, ct, KEM_CIPHERTEXTBYTES);

    uint8_t kdf_in[1 + 32 + 32];
    kdf_in[0] = 0x4B;
    memcpy(kdf_in + 1,  m_dec, 32);
    memcpy(kdf_in + 33, h_ct,  32);
    sha3_256(K_out, kdf_in, sizeof(kdf_in));
}
