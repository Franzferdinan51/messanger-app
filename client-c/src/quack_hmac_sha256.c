/*
 * quack_hmac_sha256.c — HMAC-SHA256 (RFC 2104 / FIPS 198-1), C99.
 * Streaming SHA-256 underneath; no dynamic allocation.
 */
#include "quack_client.h"
#include <string.h>

#define QUACK_HMAC_BLOCK 64u

void quack_hmac_sha256_init(quack_hmac_sha256_ctx *ctx,
                            const uint8_t *key, size_t key_len)
{
    uint8_t k[QUACK_HMAC_BLOCK];
    uint8_t ipad[QUACK_HMAC_BLOCK];
    size_t i;

    memset(k, 0, sizeof(k));
    if (key_len > QUACK_HMAC_BLOCK) {
        quack_sha256(key, key_len, k); /* key > block size: hash it first */
    } else {
        memcpy(k, key, key_len);
    }
    for (i = 0; i < QUACK_HMAC_BLOCK; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36u);
        ctx->opad[i] = (uint8_t)(k[i] ^ 0x5cu);
    }
    quack_sha256_init(&ctx->inner);
    quack_sha256_update(&ctx->inner, ipad, QUACK_HMAC_BLOCK);
}

void quack_hmac_sha256_update(quack_hmac_sha256_ctx *ctx,
                              const uint8_t *data, size_t len)
{
    quack_sha256_update(&ctx->inner, data, len);
}

void quack_hmac_sha256_final(quack_hmac_sha256_ctx *ctx, uint8_t out[32])
{
    uint8_t inner[32];
    quack_sha256_ctx ctx2;
    quack_sha256_final(&ctx->inner, inner);
    quack_sha256_init(&ctx2);
    quack_sha256_update(&ctx2, ctx->opad, QUACK_HMAC_BLOCK);
    quack_sha256_update(&ctx2, inner, 32);
    quack_sha256_final(&ctx2, out);
}

void quack_hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out[32])
{
    uint8_t k[QUACK_HMAC_BLOCK];
    uint8_t ipad[QUACK_HMAC_BLOCK];
    uint8_t opad[QUACK_HMAC_BLOCK];
    uint8_t inner[32];
    quack_sha256_ctx ctx;
    size_t i;

    memset(k, 0, sizeof(k));
    if (key_len > QUACK_HMAC_BLOCK) {
        quack_sha256(key, key_len, k); /* key > block size: hash it first */
    } else {
        memcpy(k, key, key_len);
    }
    for (i = 0; i < QUACK_HMAC_BLOCK; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36u);
        opad[i] = (uint8_t)(k[i] ^ 0x5cu);
    }

    quack_sha256_init(&ctx);
    quack_sha256_update(&ctx, ipad, QUACK_HMAC_BLOCK);
    quack_sha256_update(&ctx, msg, msg_len);
    quack_sha256_final(&ctx, inner);

    quack_sha256_init(&ctx);
    quack_sha256_update(&ctx, opad, QUACK_HMAC_BLOCK);
    quack_sha256_update(&ctx, inner, 32);
    quack_sha256_final(&ctx, out);
}
