#include "eirn_ratchet.h"
#include <string.h>

static void ratchet_kdf_step(uint8_t out_chain[32], uint8_t out_msg[32], const uint8_t in_chain[32], const uint8_t K_r[32]) {
    uint8_t buf[1 + 32 + 32];
    buf[0] = 0x52; // 'R' for Ratchet
    memcpy(buf + 1, in_chain, 32);
    memcpy(buf + 33, K_r, 32);

    // sha3_256 out_chain
    buf[64] = 0x01; // domain separator 1
    sha3_256(out_chain, buf, sizeof(buf));

    // sha3_256 out_msg
    buf[64] = 0x02; // domain separator 2
    sha3_256(out_msg, buf, sizeof(buf));
}

void eirn_ratchet_init(
    eirn_ratchet_state *state,
    const uint8_t root_key[32],
    const uint8_t *my_ratchet_pk,
    const uint8_t *my_ratchet_sk,
    const uint8_t *peer_ratchet_pk)
{
    memcpy(state->chain_key, root_key, 32);
    memcpy(state->ratchet_pk, my_ratchet_pk, KEM_PUBLICKEYBYTES);
    memcpy(state->ratchet_sk, my_ratchet_sk, KEM_SECRETKEYBYTES);
    memcpy(state->peer_ratchet_pk, peer_ratchet_pk, KEM_PUBLICKEYBYTES);
}

void eirn_ratchet_send(
    eirn_ratchet_state *state,
    uint8_t out_ct[KEM_CIPHERTEXTBYTES],
    uint8_t out_msg_key[32],
    uint8_t out_new_pk[KEM_PUBLICKEYBYTES])
{
    // 1. Generate new ratchet keypair
    uint8_t new_pk[KEM_PUBLICKEYBYTES];
    uint8_t new_sk[KEM_SECRETKEYBYTES];
    crypto_kem_keypair(new_pk, new_sk);

    // 2. Encapsulate to peer's current ratchet pk
    uint8_t K_r[32];
    crypto_kem_enc(out_ct, K_r, state->peer_ratchet_pk);

    // 3. Advance the chain
    uint8_t next_chain[32];
    ratchet_kdf_step(next_chain, out_msg_key, state->chain_key, K_r);

    // 4. Update state with new keys
    memcpy(state->chain_key, next_chain, 32);
    memcpy(state->ratchet_pk, new_pk, KEM_PUBLICKEYBYTES);
    memcpy(state->ratchet_sk, new_sk, KEM_SECRETKEYBYTES);
    
    // Output the new pk to send to peer
    memcpy(out_new_pk, new_pk, KEM_PUBLICKEYBYTES);
}

void eirn_ratchet_recv(
    eirn_ratchet_state *state,
    uint8_t out_msg_key[32],
    const uint8_t in_ct[KEM_CIPHERTEXTBYTES],
    const uint8_t in_new_pk[KEM_PUBLICKEYBYTES])
{
    // 1. Decapsulate the ciphertext using our current ratchet sk
    uint8_t K_r[32];
    crypto_kem_dec(K_r, in_ct, state->ratchet_sk);

    // 2. Advance the chain
    uint8_t next_chain[32];
    ratchet_kdf_step(next_chain, out_msg_key, state->chain_key, K_r);

    // 3. Update state
    memcpy(state->chain_key, next_chain, 32);
    
    // We update peer's ratchet_pk and we keep our ratchet_sk intact 
    // because we haven't sent a new one yet.
    memcpy(state->peer_ratchet_pk, in_new_pk, KEM_PUBLICKEYBYTES);
}
