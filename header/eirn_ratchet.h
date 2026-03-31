#ifndef EIRN_RATCHET_H
#define EIRN_RATCHET_H

#include "kem.h"
#include <stdint.h>

/*
 * Eirn-Ratchet: KEM-based Forward Secrecy Ratchet
 *
 * This implements the asymmetric ratcheting step for subsequent
 * messages after the initial AKE handshake.
 */

typedef struct {
    uint8_t chain_key[32];
    uint8_t ratchet_pk[KEM_PUBLICKEYBYTES];
    uint8_t ratchet_sk[KEM_SECRETKEYBYTES];
    uint8_t peer_ratchet_pk[KEM_PUBLICKEYBYTES];
} eirn_ratchet_state;

/*
 * Initialize ratchet state after AKE.
 * @root_key:  The session key (ss) derived from Eirn-AKE
 * @is_alice:  1 if initiator, 0 if responder
 * @pk_A, sk_A: Alice's initial ratchet key (can just be her ek_A newly generated)
 * @pk_B: Bob's initial ratchet key (can be his opk_B or spk_B depending on protocol design)
 */
void eirn_ratchet_init(
    eirn_ratchet_state *state,
    const uint8_t root_key[32],
    const uint8_t *my_ratchet_pk,
    const uint8_t *my_ratchet_sk,
    const uint8_t *peer_ratchet_pk
);

/*
 * Step 1: Sender advances the ratchet to send a message.
 * Generates a new ratchet keypair, encapsulates to peer's current ratchet pk,
 * advances the chain_key, and outputs a message_key to encrypt the plaintext.
 *
 * @state:        In/Out ratchet state
 * @out_ct:       The ciphertext to send alongside the message
 * @out_msg_key:  The symmetric key for AEAD
 * @out_new_pk:   The sender's new public ratchet key to send
 */
void eirn_ratchet_send(
    eirn_ratchet_state *state,
    uint8_t out_ct[KEM_CIPHERTEXTBYTES],
    uint8_t out_msg_key[32],
    uint8_t out_new_pk[KEM_PUBLICKEYBYTES]
);

/*
 * Step 2: Receiver advances the ratchet upon receiving a message.
 * Decapsulates the ciphertext using current ratchet sk to get K_r,
 * advances the chain_key, derives the message_key for AEAD decryption.
 * Then updates the peer_ratchet_pk to the newly received one.
 *
 * @state:        In/Out ratchet state
 * @in_ct:        The received ciphertext
 * @in_new_pk:    The received new public ratchet key from sender
 * @out_msg_key:  The symmetric key for AEAD decryption
 */
void eirn_ratchet_recv(
    eirn_ratchet_state *state,
    uint8_t out_msg_key[32],
    const uint8_t in_ct[KEM_CIPHERTEXTBYTES],
    const uint8_t in_new_pk[KEM_PUBLICKEYBYTES]
);

#endif /* EIRN_RATCHET_H */
