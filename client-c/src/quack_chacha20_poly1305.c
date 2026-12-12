/*
 * quack_chacha20_poly1305.c — ChaCha20 (RFC 7539 §2.3/2.4),
 * Poly1305 (RFC 7539 §2.5) and the AEAD construction (RFC 7539 §2.8).
 * C99, no dynamic allocation. Poly1305 uses 26-bit limbs with 64-bit
 * intermediates (portable C99 path; not the asm-optimized donna variants).
 */
#include "quack_client.h"
#include <string.h>

/* ---------------- ChaCha20 ---------------- */

static uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

#define QUACK_QR(x, a, b, c, d)\
    do {\
        x[a] += x[b]; x[d] ^= x[a]; x[d] = rotl32(x[d], 16);\
        x[c] += x[d]; x[b] ^= x[c]; x[b] = rotl32(x[b], 12);\
        x[a] += x[b]; x[d] ^= x[a]; x[d] = rotl32(x[d], 8);\
        x[c] += x[d]; x[b] ^= x[c]; x[b] = rotl32(x[b], 7);\
    } while (0)

static void chacha_block(const uint32_t in[16], uint8_t out[64])
{
    uint32_t x[16];
    int i;
    for (i = 0; i < 16; i++) x[i] = in[i];
    for (i = 0; i < 10; i++) {
        QUACK_QR(x, 0, 4, 8, 12);
        QUACK_QR(x, 1, 5, 9, 13);
        QUACK_QR(x, 2, 6, 10, 14);
        QUACK_QR(x, 3, 7, 11, 15);
        QUACK_QR(x, 0, 5, 10, 15);
        QUACK_QR(x, 1, 6, 11, 12);
        QUACK_QR(x, 2, 7, 8, 13);
        QUACK_QR(x, 3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        out[i * 4] = (uint8_t)v;
        out[i * 4 + 1] = (uint8_t)(v >> 8);
        out[i * 4 + 2] = (uint8_t)(v >> 16);
        out[i * 4 + 3] = (uint8_t)(v >> 24);
    }
}

void quack_chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                          uint32_t counter, uint8_t out[64])
{
    uint32_t st[16];
    int i;
    st[0] = 0x61707865u; st[1] = 0x3320646eu;
    st[2] = 0x79622d32u; st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) {
        /* little-endian word load (RFC 7539 §2.3) */
        st[4 + i] = ((uint32_t)key[i * 4]) | ((uint32_t)key[i * 4 + 1] << 8) |
                    ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
    }
    st[12] = counter;
    st[13] = ((uint32_t)nonce[0]) | ((uint32_t)nonce[1] << 8) |
             ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
    st[14] = ((uint32_t)nonce[4]) | ((uint32_t)nonce[5] << 8) |
             ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
    st[15] = ((uint32_t)nonce[8]) | ((uint32_t)nonce[9] << 8) |
             ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);
    chacha_block(st, out);
}

void quack_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                        uint32_t counter, const uint8_t *in, uint8_t *out,
                        size_t len)
{
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        size_t n = len - off;
        size_t i;
        quack_chacha20_block(key, nonce, counter++, ks);
        if (n > 64) n = 64;
        for (i = 0; i < n; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        off += n;
    }
}

/* ---------------- Poly1305 ---------------- */

#define POLY_MASK 0x03FFFFFFFu /* 26-bit limb mask */

typedef struct {
    uint32_t h[5];   /* accumulator, 26-bit limbs (normalized between ops) */
    uint32_t r[5];   /* clamped multiplier, 26-bit limbs */
    uint32_t s[4];   /* adder, four LE u32 words */
    uint8_t buf[16];
    size_t buflen;
} poly_ctx;

static void poly_r_from_key(const uint8_t key[32], uint32_t out[5])
{
    uint32_t a0 = ((uint32_t)key[0]) | ((uint32_t)key[1] << 8) |
                  ((uint32_t)key[2] << 16) | ((uint32_t)key[3] << 24);
    uint32_t a1 = ((uint32_t)key[4]) | ((uint32_t)key[5] << 8) |
                  ((uint32_t)key[6] << 16) | ((uint32_t)key[7] << 24);
    uint32_t a2 = ((uint32_t)key[8]) | ((uint32_t)key[9] << 8) |
                  ((uint32_t)key[10] << 16) | ((uint32_t)key[11] << 24);
    uint32_t a3 = ((uint32_t)key[12]) | ((uint32_t)key[13] << 8) |
                  ((uint32_t)key[14] << 16) | ((uint32_t)key[15] << 24);
    /* RFC 7539 clamp: clear top 2 bits of bytes 3,7,11,15 and bottom 2 bits
     * of bytes 4,8,12 — equivalently mask each LE u32 word with 0x0FFFFFFC. */
    uint32_t c0 = a0 & 0x0FFFFFFCu, c1 = a1 & 0x0FFFFFFCu,
             c2 = a2 & 0x0FFFFFFCu, c3 = a3 & 0x0FFFFFFCu;
    out[0] = c0 & POLY_MASK;
    out[1] = ((c0 >> 26) | (c1 << 6)) & POLY_MASK;
    out[2] = ((c1 >> 20) | (c2 << 12)) & POLY_MASK;
    out[3] = ((c2 >> 16) | (c3 << 16)) & POLY_MASK;
    out[4] = (c3 >> 12) & POLY_MASK;
}

static void poly_s_from_key(const uint8_t key[32], uint32_t out[4])
{
    int i;
    for (i = 0; i < 4; i++) {
        out[i] = ((uint32_t)key[16 + i * 4]) | ((uint32_t)key[17 + i * 4] << 8) |
                 ((uint32_t)key[18 + i * 4] << 16) | ((uint32_t)key[19 + i * 4] << 24);
    }
}

static void poly_init(poly_ctx *ctx, const uint8_t key[32])
{
    int i;
    ctx->h[0] = ctx->h[1] = ctx->h[2] = ctx->h[3] = ctx->h[4] = 0;
    poly_r_from_key(key, ctx->r);
    poly_s_from_key(key, ctx->s);
    ctx->buflen = 0;
    (void)i;
}

/* Multiply h by r, fold carries (2^130 == 5 mod p), normalize limbs. */
static void poly_mul_normalize(poly_ctx *ctx)
{
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2],
             h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2],
             r3 = ctx->r[3], r4 = ctx->r[4];
    uint64_t d0, d1, d2, d3, d4, c;
    int pass;
    for (pass = 0; pass < 3; pass++) {
        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * r4 + (uint64_t)h2 * r3 +
             (uint64_t)h3 * r2 + (uint64_t)h4 * r1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * r4 +
             (uint64_t)h3 * r3 + (uint64_t)h4 * r2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
             (uint64_t)h3 * r4 + (uint64_t)h4 * r3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
             (uint64_t)h3 * r0 + (uint64_t)h4 * r4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
             (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        h0 = (uint32_t)(d0 & POLY_MASK); c = d0 >> 26;
        d1 += c; h1 = (uint32_t)(d1 & POLY_MASK); c = d1 >> 26;
        d2 += c; h2 = (uint32_t)(d2 & POLY_MASK); c = d2 >> 26;
        d3 += c; h3 = (uint32_t)(d3 & POLY_MASK); c = d3 >> 26;
        d4 += c; h4 = (uint32_t)(d4 & POLY_MASK); c = d4 >> 26;
        h0 += (uint32_t)(c * 5u); /* 2^130 == 5 (mod p) */
        /* re-propagate in case h0 overflowed 26 bits */
        c = h0 >> 26; h0 &= POLY_MASK;
        h1 += c; c = h1 >> 26; h1 &= POLY_MASK;
        h2 += c; c = h2 >> 26; h2 &= POLY_MASK;
        h3 += c; c = h3 >> 26; h3 &= POLY_MASK;
        h4 += c; c = h4 >> 26; h4 &= POLY_MASK;
        h0 += (uint32_t)(c * 5u);
        if (c == 0 && (h0 >> 26) == 0) break;
    }
    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2;
    ctx->h[3] = h3; ctx->h[4] = h4;
}

/* Add a full 16-byte block (already loaded as limbs) into h. */
static void poly_add_block(poly_ctx *ctx, uint32_t m0, uint32_t m1,
                           uint32_t m2, uint32_t m3, uint32_t pad_bit)
{
    ctx->h[0] += m0 & POLY_MASK;
    ctx->h[1] += ((m0 >> 26) | (m1 << 6)) & POLY_MASK;
    ctx->h[2] += ((m1 >> 20) | (m2 << 12)) & POLY_MASK;
    ctx->h[3] += ((m2 >> 14) | (m3 << 18)) & POLY_MASK;
    ctx->h[4] += (m3 >> 8) + pad_bit; /* pad_bit = 1<<24 == 2^128 limb bit */
    /* limbs may now reach ~2^27; normalize before next multiply */
    {
        uint32_t c;
        c = ctx->h[0] >> 26; ctx->h[0] &= POLY_MASK;
        ctx->h[1] += c; c = ctx->h[1] >> 26; ctx->h[1] &= POLY_MASK;
        ctx->h[2] += c; c = ctx->h[2] >> 26; ctx->h[2] &= POLY_MASK;
        ctx->h[3] += c; c = ctx->h[3] >> 26; ctx->h[3] &= POLY_MASK;
        ctx->h[4] += c;
    }
}

static uint32_t poly_load4(const uint8_t *p)
{
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void poly_update(poly_ctx *ctx, const uint8_t *data, size_t len)
{
    if (ctx->buflen > 0) {
        size_t need = 16 - ctx->buflen;
        size_t n = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buflen, data, n);
        ctx->buflen += n;
        data += n;
        len -= n;
        if (ctx->buflen < 16) return;
        {
            uint32_t m0 = poly_load4(ctx->buf);
            uint32_t m1 = poly_load4(ctx->buf + 4);
            uint32_t m2 = poly_load4(ctx->buf + 8);
            uint32_t m3 = poly_load4(ctx->buf + 12);
            poly_add_block(ctx, m0, m1, m2, m3, 0);
            poly_mul_normalize(ctx);
        }
        ctx->buflen = 0;
    }
    while (len >= 16) {
        uint32_t m0 = poly_load4(data);
        uint32_t m1 = poly_load4(data + 4);
        uint32_t m2 = poly_load4(data + 8);
        uint32_t m3 = poly_load4(data + 12);
        data += 16;
        len -= 16;
        poly_add_block(ctx, m0, m1, m2, m3, 0);
        poly_mul_normalize(ctx);
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buflen = len;
    }
}

void quack_poly1305_finish(poly_ctx *ctx, uint8_t tag[16]);

void quack_poly1305(const uint8_t key[32], const uint8_t *msg, size_t msg_len,
                    uint8_t tag[16])
{
    poly_ctx ctx;
    poly_init(&ctx, key);
    poly_update(&ctx, msg, msg_len);
    quack_poly1305_finish(&ctx, tag);
}

/* Finish: pad tail block with the 2^128 bit, reduce mod p, add s, output. */
void quack_poly1305_finish(poly_ctx *ctx, uint8_t tag[16])
{
    uint32_t h0, h1, h2, h3, h4, c;
    uint32_t g0, g1, g2, g3, g4, cout;
    uint32_t mask;
    uint64_t lo, mid;
    uint64_t slo, smid, carry;
    int i;

    /* tail block: remaining bytes + 0x80-style pad bit 2^128 */
    if (ctx->buflen > 0) {
        uint8_t blk[16];
        memset(blk, 0, 16);
        memcpy(blk, ctx->buf, ctx->buflen);
        {
            uint32_t m0 = poly_load4(blk);
            uint32_t m1 = poly_load4(blk + 4);
            uint32_t m2 = poly_load4(blk + 8);
            uint32_t m3 = poly_load4(blk + 12);
            poly_add_block(ctx, m0, m1, m2, m3, 1u << 24);
        }
        ctx->buflen = 0;
    }

    /* fully normalize h: fold every carry out of limb 4 as *5 (2^130 == 5) */
    h0 = ctx->h[0]; h1 = ctx->h[1]; h2 = ctx->h[2]; h3 = ctx->h[3]; h4 = ctx->h[4];
    for (i = 0; i < 4; i++) {
        c = h4 >> 26; h4 &= POLY_MASK;
        h0 += c * 5u;
        c = h0 >> 26; h0 &= POLY_MASK;
        h1 += c; c = h1 >> 26; h1 &= POLY_MASK;
        h2 += c; c = h2 >> 26; h2 &= POLY_MASK;
        h3 += c; c = h3 >> 26; h3 &= POLY_MASK;
        h4 += c;
        if (h4 < (1u << 26) && h0 < (1u << 26)) break;
    }
    /* now h < 2^130. Conditional subtract of p = 2^130 - 5:
     * compute g = h + 5; if carry out of limb 4, h >= p and h - p = g - 2^130
     * (drop the carry). Else h < p, keep h. */
    g0 = h0 + 5u; c = g0 >> 26; g0 &= POLY_MASK;
    g1 = h1 + c; c = g1 >> 26; g1 &= POLY_MASK;
    g2 = h2 + c; c = g2 >> 26; g2 &= POLY_MASK;
    g3 = h3 + c; c = g3 >> 26; g3 &= POLY_MASK;
    g4 = h4 + c; cout = g4 >> 26; g4 &= POLY_MASK;
    mask = (uint32_t)0 - cout; /* all-ones if cout == 1 */
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);
    /* h now < p < 2^130 */

    /* serialize h mod 2^128 to LE words: tag = (h + s) mod 2^128, so bits
     * 128+ of h (limb-4 high bits) are irrelevant to the tag. */
    lo = (uint64_t)h0 | ((uint64_t)h1 << 26) | ((uint64_t)(h2 & 0xFFFu) << 52);
    mid = (uint64_t)(h2 >> 12) | ((uint64_t)h3 << 14) |
          ((uint64_t)(h4 & 0xFFFFFFu) << 40);

    /* tag = (h + s) mod 2^128 */
    slo = ((uint64_t)ctx->s[0]) | ((uint64_t)ctx->s[1] << 32);
    smid = ((uint64_t)ctx->s[2]) | ((uint64_t)ctx->s[3] << 32);
    {
        uint64_t t0 = lo + slo;
        carry = (t0 < lo) ? 1u : 0u;
        lo = t0;
        uint64_t t1 = mid + smid + carry;
        mid = t1; /* mod 2^128: drop any carry out */
    }
    for (i = 0; i < 8; i++) tag[i] = (uint8_t)(lo >> (8 * i));
    for (i = 0; i < 8; i++) tag[8 + i] = (uint8_t)(mid >> (8 * i));
}

/* ---------------- AEAD ChaCha20-Poly1305 (RFC 7539 §2.8) ---------------- */

static void aead_poly_input(poly_ctx *ctx, const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct, size_t ct_len)
{
    uint8_t zeros[16];
    uint8_t lens[16];
    size_t pad, i;
    memset(zeros, 0, 16);
    poly_update(ctx, aad, aad_len);
    pad = (16 - (aad_len % 16)) % 16;
    if (pad) poly_update(ctx, zeros, pad);
    poly_update(ctx, ct, ct_len);
    pad = (16 - (ct_len % 16)) % 16;
    if (pad) poly_update(ctx, zeros, pad);
    for (i = 0; i < 8; i++) lens[i] = (uint8_t)((uint64_t)aad_len >> (8 * i));
    for (i = 0; i < 8; i++) lens[8 + i] = 0;
    poly_update(ctx, lens, 16);
    for (i = 0; i < 8; i++) lens[i] = (uint8_t)((uint64_t)ct_len >> (8 * i));
    for (i = 0; i < 8; i++) lens[8 + i] = 0;
    poly_update(ctx, lens, 16);
}

int quack_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t pt_len, uint8_t *out)
{
    uint8_t poly_key[64]; /* full block; Poly1305 uses first 32 bytes */
    uint8_t tag[16];
    poly_ctx ctx;
    if (pt_len == 0) return -1; /* spec messages always have payload */
    quack_chacha20_block(key, nonce, 0, poly_key); /* block 0 -> one-time key */
    quack_chacha20_xor(key, nonce, 1, pt, out, pt_len);
    poly_init(&ctx, poly_key);
    aead_poly_input(&ctx, aad, aad_len, out, pt_len);
    quack_poly1305_finish(&ctx, tag);
    memcpy(out + pt_len, tag, 16);
    return 0;
}

int quack_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct, size_t ct_len, uint8_t *out)
{
    uint8_t poly_key[64]; /* full block; Poly1305 uses first 32 bytes */
    uint8_t tag[16];
    uint8_t calc[16];
    poly_ctx ctx;
    if (ct_len < 17) return -1; /* at least 1 byte payload + tag */
    ct_len -= 16;
    memcpy(tag, ct + ct_len, 16);
    quack_chacha20_block(key, nonce, 0, poly_key);
    poly_init(&ctx, poly_key);
    aead_poly_input(&ctx, aad, aad_len, ct, ct_len);
    quack_poly1305_finish(&ctx, calc);
    if (!quack_ct_eq(calc, tag, 16)) return -1;
    quack_chacha20_xor(key, nonce, 1, ct, out, ct_len);
    return 0;
}
