/*
 * quack_hkdf_sha256.c — HKDF-SHA256 (RFC 5869), C99, no dynamic allocation.
 */
#include "quack_client.h"
#include <string.h>

int quack_hkdf_extract(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       uint8_t prk[32])
{
    uint8_t salt_buf[32];
    if (salt_len == 0) {
        /* RFC 5869: if not provided, salt = zero string of HashLen */
        memset(salt_buf, 0, 32);
        salt = salt_buf;
        salt_len = 32;
    }
    /* RFC 5869: the salt is used as the HMAC key as-is (any length). */
    quack_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    return 0;
}

int quack_hkdf_expand(const uint8_t *prk, size_t prk_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *okm, size_t okm_len)
{
    uint8_t t[32];
    size_t produced = 0;
    uint8_t counter = 1;
    if (prk_len == 0 || prk_len > 32) return -1;
    if (okm_len == 0 || okm_len > 255u * 32u) return -1;
    while (produced < okm_len) {
        quack_hmac_sha256_ctx ctx;
        size_t n = okm_len - produced;
        if (n > 32) n = 32;
        /* T(n) = HMAC-PRK(T(n-1) || info || counter); T(0) = empty */
        quack_hmac_sha256_init(&ctx, prk, prk_len);
        if (produced > 0) quack_hmac_sha256_update(&ctx, t, 32);
        quack_hmac_sha256_update(&ctx, info, info_len);
        quack_hmac_sha256_update(&ctx, &counter, 1);
        quack_hmac_sha256_final(&ctx, t);
        memcpy(okm + produced, t, n);
        produced += n;
        counter++;
    }
    return 0;
}

int quack_hkdf(const uint8_t *salt, size_t salt_len,
               const uint8_t *ikm, size_t ikm_len,
               const uint8_t *info, size_t info_len,
               uint8_t *okm, size_t okm_len)
{
    uint8_t prk[32];
    if (quack_hkdf_extract(salt, salt_len, ikm, ikm_len, prk) != 0) return -1;
    if (quack_hkdf_expand(prk, 32, info, info_len, okm, okm_len) != 0) return -1;
    return 0;
}

void quack_label_sha256(const char *label, uint8_t out[32])
{
    quack_sha256((const uint8_t *)label, strlen(label), out);
}
