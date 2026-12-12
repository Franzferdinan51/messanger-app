/*
 * quack_client.h — QuackSecure WireSpec v1 client library (C99, no deps).
 *
 * Implements the wire format in ../spec/PROTOCOL.md:
 *   - SHA-256, HMAC-SHA256, HKDF-SHA256 (RFC 5869)
 *   - ChaCha20 + Poly1305 + AEAD construction (RFC 7539)
 *   - X25519 (RFC 7748) scalar multiplication
 *   - envelope encode/decode (81-byte header) and the v1 key schedule
 *
 * X25519 note (honesty): this library contains a self-contained, minimal
 * C99 X25519 implementation (quack_x25519.c) derived from the public-domain
 * reference algorithm described by D. J. Bernstein ("Curve25519 and
 * Montgomery multiplication", 2006) and RFC 7748. It is NOT a vendored copy
 * of any specific upstream file; it is a from-scratch implementation of the
 * published algorithm, verified against the RFC 7748 / spec/vectors.json
 * known answers in test/test_vectors.c. If you prefer to link a hardened
 * upstream X25519 (e.g. libsodium's ref10 or djb's ccr25519), define
 * QUACK_USE_EXTERNAL_X25519 and provide:
 *   int quack_x25519(uint8_t out[32], const uint8_t scalar[32],
 *                    const uint8_t point[32]);
 * which must compute the RFC 7748 X25519 shared secret.
 *
 * Design constraints: fixed-size uint8_t buffers, explicit lengths, no
 * dynamic allocation anywhere, constant-time-ish comparisons where practical.
 */
#ifndef QUACK_CLIENT_H
#define QUACK_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QUACK_SHA256_LEN 32
#define QUACK_TAG_LEN 16
#define QUACK_NONCE_LEN 12
#define QUACK_KEY_LEN 32
#define QUACK_IK_LEN 32
/* Wire header = ver(1)+suite(1)+typ(1)+ik_s(32)+ik_r(32)+len(4) = 71 bytes.
 * AEAD AAD = ver||suite||typ||ik_s||ik_r = 67 bytes (NO len field).
 * NOTE: PROTOCOL.md section 2 says "81 bytes" — that contradicts its own
 * field table, scripts/gen-vectors.mjs, and crates/quack-core (AAD_LEN=67,
 * HEADER_LEN=71). The vectors are the binding contract; this library
 * follows them. See client-c/README.md. */
#define QUACK_HEADER_LEN 71
#define QUACK_AAD_LEN 67
#define QUACK_MAX_PAYLOAD (128u * 1024u)

/* Envelope framing constants (PROTOCOL.md sections 1-2). */
#define QUACK_VER 0x01
#define QUACK_SUITE_X25519_CHACHA20POLY1305 0x01
#define QUACK_TYPE_INIT 0x01
#define QUACK_TYPE_REKEY 0x02
#define QUACK_TYPE_APP 0x03
#define QUACK_TYPE_ACK 0x04

/* KDF labels (PROTOCOL.md sections 3-5). Salts are SHA256(label). */
#define QUACK_LABEL_INIT_SALT "QUACK-V1-INIT-SALT"
#define QUACK_LABEL_CHAIN_A2B "QUACK-V1-CHAIN-A2B"
#define QUACK_LABEL_CHAIN_B2A "QUACK-V1-CHAIN-B2A"
#define QUACK_LABEL_MSG "QUACK-V1-MSG"
#define QUACK_LABEL_CHAIN "QUACK-V1-CHAIN"
#define QUACK_LABEL_REKEY_SALT "QUACK-V1-REKEY-SALT"

/* ---------------------------------------------------------------- */
/* Primitives                                                         */
/* ---------------------------------------------------------------- */

void quack_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Streaming SHA-256 (used internally by HMAC/HKDF; public for reuse). */
typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    size_t buflen;
    uint64_t total;
} quack_sha256_ctx;
void quack_sha256_init(quack_sha256_ctx *ctx);
void quack_sha256_update(quack_sha256_ctx *ctx, const uint8_t *data, size_t len);
void quack_sha256_final(quack_sha256_ctx *ctx, uint8_t out[32]);

/* Streaming HMAC-SHA256 (used by HKDF-Expand; public for reuse). */
typedef struct {
    quack_sha256_ctx inner;
    uint8_t opad[64];
} quack_hmac_sha256_ctx;
void quack_hmac_sha256_init(quack_hmac_sha256_ctx *ctx,
                            const uint8_t *key, size_t key_len);
void quack_hmac_sha256_update(quack_hmac_sha256_ctx *ctx,
                              const uint8_t *data, size_t len);
void quack_hmac_sha256_final(quack_hmac_sha256_ctx *ctx, uint8_t out[32]);

void quack_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out[32]);

/* RFC 5869 HKDF. Returns 0 on success, -1 on bad parameters. */
int quack_hkdf_extract(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       uint8_t prk[32]);
int quack_hkdf_expand(const uint8_t *prk, size_t prk_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *okm, size_t okm_len);
/* Convenience: full HKDF (extract+expand) with explicit salt/info. */
int quack_hkdf(const uint8_t *salt, size_t salt_len,
               const uint8_t *ikm, size_t ikm_len,
               const uint8_t *info, size_t info_len,
               uint8_t *okm, size_t okm_len);

/* ChaCha20 core (RFC 7539 2.3/2.4): keystream XOR over out/in. */
void quack_chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                          uint32_t counter, uint8_t out[64]);
void quack_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                        uint32_t counter, const uint8_t *in, uint8_t *out,
                        size_t len);

/* Poly1305 MAC (RFC 7539 2.5) over msg with 32-byte one-time key. */
void quack_poly1305(const uint8_t key[32], const uint8_t *msg, size_t msg_len,
                    uint8_t tag[16]);

/* AEAD ChaCha20-Poly1305 (RFC 7539 2.8). aad_len may be 0.
 * seal:   out = pt || tag, out_len must be pt_len + 16. Returns 0/-1.
 * open:   out = pt, out_len must be ct_len - 16 (>= 16). Returns 0/-1;
 *         -1 on tag mismatch (comparison is constant-time-ish). */
int quack_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t pt_len, uint8_t *out);
int quack_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct, size_t ct_len, uint8_t *out);

/* X25519 (RFC 7748). out = scalar * point clamped-Montgomery-ladder. */
int quack_x25519(uint8_t out[32], const uint8_t scalar[32],
                 const uint8_t point[32]);

/* Constant-time-ish equality over fixed lengths. Returns 1 if equal. */
int quack_ct_eq(const uint8_t *a, const uint8_t *b, size_t len);

/* ---------------------------------------------------------------- */
/* Envelope framing                                                   */
/* ---------------------------------------------------------------- */

typedef struct {
    uint8_t ver;
    uint8_t suite;
    uint8_t typ;
    uint8_t ik_s[QUACK_IK_LEN];
    uint8_t ik_r[QUACK_IK_LEN];
    uint32_t payload_len; /* u32 BE on the wire */
} quack_envelope_header;

/* Encode the 71-byte wire header into out (>= 71 bytes). payload_len is
 * written as u32 BE at offset 67. Returns 0/-1. */
int quack_env_encode_header(quack_envelope_header *h, uint8_t *out);
/* Decode 71 bytes into h. Returns 0/-1 (rejects ver != 0x01 and
 * payload_len > QUACK_MAX_PAYLOAD). */
int quack_env_decode_header(const uint8_t *in, quack_envelope_header *h);
/* AAD = first 67 bytes of the envelope (ver||suite||typ||ik_s||ik_r;
 * the len field is NOT included — matches gen-vectors.mjs / quack-core). */
void quack_env_aad(const uint8_t *envelope, uint8_t aad_out[QUACK_AAD_LEN]);

/* ---------------------------------------------------------------- */
/* Key schedule (PROTOCOL.md sections 3-5)                            */
/* ---------------------------------------------------------------- */

/* SHA256(label) salts used by the spec. */
void quack_label_sha256(const char *label, uint8_t out[32]);

/* Session derivation from INIT.
 * ikm       = X25519(my_eph_priv, peer_ik_pub)  [caller computes via KEM]
 * ik_a/ik_b = the two identity public keys (sorted order irrelevant;
 *             info = SHA256(ik_a || ik_b) with ik_a = sender-of-INIT side).
 * Actually per spec info = SHA256(ik_a || ik_b) where ik_a is Alice's.
 * root      = HKDF(ikm, SHA256("QUACK-V1-INIT-SALT"), SHA256(ik_a||ik_b), 32)
 */
void quack_session_init(const uint8_t ikm[32],
                        const uint8_t ik_a[32], const uint8_t ik_b[32],
                        uint8_t root[32]);

/* Direction chains from root. */
void quack_chain_a2b(const uint8_t root[32], uint8_t out[32]);
void quack_chain_b2a(const uint8_t root[32], uint8_t out[32]);

/* Message key for counter i on a chain:
 * msg_key = HKDF(chain, chain, "QUACK-V1-MSG" || BE64(i), 32) */
void quack_msg_key(const uint8_t chain[32], uint64_t counter,
                   uint8_t out[32]);
/* Next chain state: chain' = HKDF(chain, chain, "QUACK-V1-CHAIN" || BE64(i), 32) */
void quack_chain_next(const uint8_t chain[32], uint64_t counter,
                      uint8_t out[32]);
/* Nonce for counter i: BE64(i) || 00 00 00 00 */
void quack_nonce(uint64_t counter, uint8_t nonce[12]);

/* REKEY derivation (PROTOCOL.md section 5).
 * ikm_r = KEM result between the two new ephemeral keys.
 * root2 = HKDF(ikm_r, SHA256("QUACK-V1-REKEY-SALT"), root_old, 32) */
void quack_rekey_root(const uint8_t ikm_r[32], const uint8_t root_old[32],
                      uint8_t root2[32]);

#ifdef __cplusplus
}
#endif

#endif /* QUACK_CLIENT_H */
