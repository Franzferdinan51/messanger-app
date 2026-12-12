/*
 * quack_sha256.c — FIPS 180-4 SHA-256, C99, no dependencies.
 * Streaming implementation (init/update/final) plus one-shot quack_sha256.
 * No dynamic allocation.
 */
#include "quack_client.h"
#include <string.h>

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ ((~(x)) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EPSS0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EPSS1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_compress(uint32_t h[8], const uint8_t block[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, hv;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        w[i] = SIG1(w[i - 2]) + w[i - 7] + SIG0(w[i - 15]) + w[i - 16];
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hv = h[7];
    for (i = 0; i < 64; i++) {
        uint32_t t1 = hv + EPSS1(e) + CH(e, f, g) + K[i] + w[i];
        uint32_t t2 = EPSS0(a) + MAJ(a, b, c);
        hv = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hv;
}

void quack_sha256_init(quack_sha256_ctx *ctx)
{
    ctx->h[0] = 0x6a09e667u; ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u; ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu; ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu; ctx->h[7] = 0x5be0cd19u;
    ctx->buflen = 0;
    ctx->total = 0;
}

void quack_sha256_update(quack_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    ctx->total += len;
    if (ctx->buflen > 0) {
        size_t need = 64u - ctx->buflen;
        size_t n = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buflen, data, n);
        ctx->buflen += n;
        data += n;
        len -= n;
        if (ctx->buflen == 64u) {
            sha256_compress(ctx->h, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (len >= 64u) {
        sha256_compress(ctx->h, data);
        data += 64;
        len -= 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buflen = len;
    }
}

void quack_sha256_final(quack_sha256_ctx *ctx, uint8_t out[32])
{
    uint8_t block[128];
    uint64_t bits = ctx->total * 8u;
    size_t rem = ctx->buflen;
    size_t i, j;
    memset(block, 0, 128);
    memcpy(block, ctx->buf, rem);
    block[rem] = 0x80u;
    if (rem >= 56u) {
        for (j = 0; j < 8; j++) block[127 - j] = (uint8_t)(bits >> (8 * j));
        sha256_compress(ctx->h, block);
        sha256_compress(ctx->h, block + 64);
    } else {
        for (j = 0; j < 8; j++) block[63 - j] = (uint8_t)(bits >> (8 * j));
        sha256_compress(ctx->h, block);
    }
    for (i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(ctx->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)ctx->h[i];
    }
}

void quack_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    quack_sha256_ctx ctx;
    quack_sha256_init(&ctx);
    quack_sha256_update(&ctx, data, len);
    quack_sha256_final(&ctx, out);
}

int quack_ct_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0 ? 1 : 0;
}
