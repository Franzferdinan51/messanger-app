/*
 * quack_client.c — envelope framing + QuackSecure v1 key schedule.
 * See spec/PROTOCOL.md. C99, no dynamic allocation.
 */
#include "quack_client.h"
#include <string.h>

/* ---------------- envelope framing ---------------- */

int quack_env_encode_header(quack_envelope_header *h, uint8_t *out)
{
    uint32_t len;
    if (h->ver != QUACK_VER) return -1;
    if (h->payload_len > QUACK_MAX_PAYLOAD) return -1;
    out[0] = h->ver;
    out[1] = h->suite;
    out[2] = h->typ;
    memcpy(out + 3, h->ik_s, QUACK_IK_LEN);
    memcpy(out + 35, h->ik_r, QUACK_IK_LEN);
    len = h->payload_len;
    out[67] = (uint8_t)(len >> 24);
    out[68] = (uint8_t)(len >> 16);
    out[69] = (uint8_t)(len >> 8);
    out[70] = (uint8_t)len;
    /* Wire header is exactly 71 bytes; payload follows immediately.
     * (PROTOCOL.md's "81 bytes" is a doc bug — see gen-vectors.mjs and
     * crates/quack-core/src/envelope.rs: HEADER_LEN = 71, AAD_LEN = 67.) */
    return 0;
}

int quack_env_decode_header(const uint8_t *in, quack_envelope_header *h)
{
    if (in[0] != QUACK_VER) return -1;
    h->ver = in[0];
    h->suite = in[1];
    h->typ = in[2];
    memcpy(h->ik_s, in + 3, QUACK_IK_LEN);
    memcpy(h->ik_r, in + 35, QUACK_IK_LEN);
    h->payload_len = ((uint32_t)in[67] << 24) | ((uint32_t)in[68] << 16) |
                     ((uint32_t)in[69] << 8) | (uint32_t)in[70];
    if (h->payload_len > QUACK_MAX_PAYLOAD) return -1;
    return 0;
}

void quack_env_aad(const uint8_t *envelope, uint8_t aad_out[QUACK_AAD_LEN])
{
    /* AAD = ver||suite||typ||ik_s||ik_r (67 bytes), per gen-vectors.mjs
     * and crates/quack-core. The len field is NOT part of the AAD. */
    memcpy(aad_out, envelope, QUACK_AAD_LEN);
}

/* ---------------- key schedule ---------------- */

void quack_session_init(const uint8_t ikm[32],
                        const uint8_t ik_a[32], const uint8_t ik_b[32],
                        uint8_t root[32])
{
    uint8_t salt[32];
    uint8_t info[32];
    uint8_t concat[64];
    quack_label_sha256(QUACK_LABEL_INIT_SALT, salt);
    memcpy(concat, ik_a, 32);
    memcpy(concat + 32, ik_b, 32);
    quack_sha256(concat, 64, info);
    quack_hkdf(salt, 32, ikm, 32, info, 32, root, 32);
}

void quack_chain_a2b(const uint8_t root[32], uint8_t out[32])
{
    quack_hkdf(root, 32, root, 32,
               (const uint8_t *)QUACK_LABEL_CHAIN_A2B,
               strlen(QUACK_LABEL_CHAIN_A2B), out, 32);
}

void quack_chain_b2a(const uint8_t root[32], uint8_t out[32])
{
    quack_hkdf(root, 32, root, 32,
               (const uint8_t *)QUACK_LABEL_CHAIN_B2A,
               strlen(QUACK_LABEL_CHAIN_B2A), out, 32);
}

void quack_msg_key(const uint8_t chain[32], uint64_t counter, uint8_t out[32])
{
    /* info = "QUACK-V1-MSG" (12 bytes) || BE64(counter) = 20 bytes */
    uint8_t info[12 + 8];
    memcpy(info, QUACK_LABEL_MSG, 12);
    info[12] = (uint8_t)(counter >> 56);
    info[13] = (uint8_t)(counter >> 48);
    info[14] = (uint8_t)(counter >> 40);
    info[15] = (uint8_t)(counter >> 32);
    info[16] = (uint8_t)(counter >> 24);
    info[17] = (uint8_t)(counter >> 16);
    info[18] = (uint8_t)(counter >> 8);
    info[19] = (uint8_t)counter;
    quack_hkdf(chain, 32, chain, 32, info, 20, out, 32);
}

void quack_chain_next(const uint8_t chain[32], uint64_t counter, uint8_t out[32])
{
    /* info = "QUACK-V1-CHAIN" (14 bytes) || BE64(counter) = 22 bytes */
    uint8_t info[14 + 8];
    memcpy(info, QUACK_LABEL_CHAIN, 14);
    info[14] = (uint8_t)(counter >> 56);
    info[15] = (uint8_t)(counter >> 48);
    info[16] = (uint8_t)(counter >> 40);
    info[17] = (uint8_t)(counter >> 32);
    info[18] = (uint8_t)(counter >> 24);
    info[19] = (uint8_t)(counter >> 16);
    info[20] = (uint8_t)(counter >> 8);
    info[21] = (uint8_t)counter;
    quack_hkdf(chain, 32, chain, 32, info, 22, out, 32);
}

void quack_nonce(uint64_t counter, uint8_t nonce[12])
{
    int i;
    for (i = 0; i < 8; i++) nonce[i] = (uint8_t)(counter >> (56 - 8 * i));
    nonce[8] = 0; nonce[9] = 0; nonce[10] = 0; nonce[11] = 0;
}

void quack_rekey_root(const uint8_t ikm_r[32], const uint8_t root_old[32],
                      uint8_t root2[32])
{
    uint8_t salt[32];
    quack_label_sha256(QUACK_LABEL_REKEY_SALT, salt);
    quack_hkdf(salt, 32, ikm_r, 32, root_old, 32, root2, 32);
}
