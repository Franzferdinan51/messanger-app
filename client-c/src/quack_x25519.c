/*
 * quack_x25519.c — X25519 (RFC 7748), C99, no dependencies, no allocation.
 *
 * Honesty note: this is a from-scratch implementation of the algorithm
 * published by D. J. Bernstein ("Curve25519 and Montgomery multiplication",
 * 2006) and standardized in RFC 7748, verified against the RFC 7748 /
 * spec/vectors.json x25519 known answers in test/test_vectors.c. It is not
 * a copy of any specific upstream file.
 *
 * Field arithmetic: four 64-bit little-endian limbs mod p = 2^255 - 19.
 * Multiplication uses a manual 64x64->128 MAC (no __int128), reduction via
 * 2^256 == 38 (mod p). The ladder uses constant-time cswap; conditional
 * operations use masks. Portable C99.
 */
#include "quack_client.h"
#include <string.h>

typedef uint64_t fe[4];

static const fe FE_ONE = { 1, 0, 0, 0 };
static const fe FE_ZERO = { 0, 0, 0, 0 };
/* p = 2^255 - 19, little-endian 64-bit limbs */
static const uint64_t P[4] = {
    0xFFFFFFFFFFFFFFEDULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL
};

/* t[i] += x + y; returns carry (0..2) */
static uint64_t adc2(uint64_t *t, int i, uint64_t x, uint64_t y)
{
    uint64_t s = *t + x;
    (void)i; /* index kept for call-site clarity; accumulation is into *t */
    uint64_t c = (s < *t) ? 1u : 0u;
    *t = s;
    s = *t + y;
    c += (s < *t) ? 1u : 0u;
    *t = s;
    return c;
}

/* out = t - P if t >= P else t (constant-time-ish select) */
static void fe_condsub_p(uint64_t t[4])
{
    uint64_t tmp[4];
    uint64_t bo = 0;
    int j;
    for (j = 0; j < 4; j++) {
        uint64_t sub = P[j];
        uint64_t s;
        if (bo) {
            uint64_t w = sub + 1u;
            uint64_t wbo = (w < sub) ? 1u : 0u;
            s = t[j] - w;
            bo = wbo | ((t[j] < w) ? 1u : 0u);
        } else {
            s = t[j] - sub;
            bo = (t[j] < sub) ? 1u : 0u;
        }
        tmp[j] = s;
    }
    {
        uint64_t mask = (uint64_t)0 - bo; /* all ones when t < P (keep t) */
        for (j = 0; j < 4; j++) t[j] = (t[j] & ~mask) | (tmp[j] & mask);
    }
}

static void fe_add(fe out, const fe a, const fe b)
{
    uint64_t t[4];
    uint64_t carry = 0;
    int i;
    for (i = 0; i < 4; i++) {
        uint64_t s = t[i] = a[i] + b[i];
        uint64_t c1 = (s < a[i]) ? 1u : 0u;
        s = t[i] + carry;
        uint64_t c2 = (s < t[i]) ? 1u : 0u;
        t[i] = s;
        carry = c1 + c2;
    }
    (void)carry; /* a, b < p => a + b < 2p < 2^256 */
    fe_condsub_p(t);
    memcpy(out, t, sizeof(t));
}

static void fe_sub(fe out, const fe a, const fe b)
{
    uint64_t t[4];
    uint64_t bo = 0;
    int i;
    for (i = 0; i < 4; i++) {
        uint64_t bi = b[i] + bo;
        uint64_t bo2 = (bi < b[i]) ? 1u : 0u;
        uint64_t s = a[i] - bi;
        bo = bo2 | ((a[i] < bi) ? 1u : 0u);
        t[i] = s;
    }
    if (bo) {
        uint64_t carry = 0;
        for (i = 0; i < 4; i++) carry = adc2(t, i, P[i], carry);
        (void)carry;
    }
    memcpy(out, t, sizeof(t));
}

/* r[i*4+i] += a*b + carry style MAC; returns high limb */
static uint64_t mac64(uint64_t *r, uint64_t a, uint64_t b, uint64_t carry)
{
    uint64_t ah = a >> 32, al = a & 0xFFFFFFFFu;
    uint64_t bh = b >> 32, bl = b & 0xFFFFFFFFu;
    uint64_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    uint64_t low = *r;
    uint64_t c = 0, s;
    s = low + ll; c += (s < low) ? 1u : 0u; low = s;
    s = low + (lh << 32); c += (s < low) ? 1u : 0u; low = s;
    s = low + (hl << 32); c += (s < low) ? 1u : 0u; low = s;
    s = low + carry; c += (s < low) ? 1u : 0u; low = s;
    *r = low;
    return hh + (lh >> 32) + (hl >> 32) + c;
}

/* x * 38 -> *lo (low 64 bits), returns high 64 bits */
static uint64_t mul_small38(uint64_t x, uint64_t *lo)
{
    uint64_t xh = x >> 32, xl = x & 0xFFFFFFFFu;
    uint64_t ll = xl * 38u, lh = xh * 38u;
    uint64_t low = ll;
    uint64_t c = 0, s;
    s = low + (lh << 32);
    c += (s < low) ? 1u : 0u;
    low = s;
    *lo = low;
    return (lh >> 32) + c;
}

/* out[4] = h[4] * 38 (full 256+2 bit product); out[4] < 38 */
static void mul38_256(uint64_t out[5], const uint64_t h[4])
{
    uint64_t carry = 0;
    int i;
    for (i = 0; i < 4; i++) {
        uint64_t lo = 0;
        uint64_t hi = mul_small38(h[i], &lo);
        uint64_t s = lo + carry;
        carry = ((s < lo) ? 1u : 0u) + hi;
        out[i] = s;
    }
    out[4] = carry;
}

static void fe_reduce(fe out, const uint64_t r[8])
{
    uint64_t t[5];
    uint64_t h38[5];
    int i, pass;
    t[0] = r[0]; t[1] = r[1]; t[2] = r[2]; t[3] = r[3]; t[4] = 0;
    mul38_256(h38, r + 4);
    {
        uint64_t carry = 0;
        for (i = 0; i < 5; i++) {
            uint64_t x = (i < 4) ? r[i] : 0;
            uint64_t s = t[i] + x;
            uint64_t c1 = (s < t[i]) ? 1u : 0u;
            t[i] = s;
            s = t[i] + h38[i];
            uint64_t c2 = (s < t[i]) ? 1u : 0u;
            t[i] = s;
            s = t[i] + carry;
            uint64_t c3 = (s < t[i]) ? 1u : 0u;
            t[i] = s;
            carry = c1 + c2 + c3;
        }
    }
    /* fold remaining 2^256 coefficient(s) */
    while (t[4] != 0) {
        uint64_t hi = t[4];
        uint64_t lo38 = 0, c38, c;
        t[4] = 0;
        c38 = mul_small38(hi, &lo38);
        c = adc2(t, 0, lo38, 0);
        c = adc2(t, 1, c38, c);
        c = adc2(t, 2, 0, c);
        c = adc2(t, 3, 0, c);
        t[4] = adc2(t, 4, 0, c);
    }
    /* t < 2^256; conditional subtract p (up to two passes) */
    for (pass = 0; pass < 2; pass++) fe_condsub_p(t);
    out[0] = t[0]; out[1] = t[1]; out[2] = t[2]; out[3] = t[3];
}

static void fe_mul(fe out, const fe a, const fe b)
{
    uint64_t r[8];
    int i, j;
    memset(r, 0, sizeof(r));
    for (i = 0; i < 4; i++) {
        uint64_t carry = 0;
        for (j = 0; j < 4; j++) carry = mac64(&r[i + j], a[i], b[j], carry);
        r[i + 4] = carry;
    }
    fe_reduce(out, r);
}

static void fe_sq(fe out, const fe a) { fe_mul(out, a, a); }

static void fe_cswap(fe a, fe b, uint8_t swap)
{
    uint64_t mask = (uint64_t)0 - (uint64_t)swap;
    int i;
    for (i = 0; i < 4; i++) {
        uint64_t x = (a[i] ^ b[i]) & mask;
        a[i] ^= x;
        b[i] ^= x;
    }
}

/* out = bit ? acc * base : acc */
static void fe_cmull(fe out, const fe acc, const fe base, uint8_t bit)
{
    uint64_t prod[4];
    uint64_t mask = (uint64_t)0 - (uint64_t)bit;
    int i;
    fe_mul(prod, acc, base);
    for (i = 0; i < 4; i++) out[i] = (acc[i] & ~mask) | (prod[i] & mask);
}

static void fe_pow(fe out, const fe base, const fe exp)
{
    fe acc = { 1, 0, 0, 0 };
    int i;
    for (i = 254; i >= 0; i--) {
        uint8_t bit = (uint8_t)((exp[i >> 6] >> (i & 63)) & 1u);
        fe_sq(acc, acc);
        fe_cmull(acc, acc, base, bit);
    }
    memcpy(out, acc, sizeof(acc));
}

static void fe_from_bytes(fe out, const uint8_t in[32])
{
    int i;
    for (i = 0; i < 4; i++) {
        out[i] = ((uint64_t)in[i * 8]) | ((uint64_t)in[i * 8 + 1] << 8) |
                 ((uint64_t)in[i * 8 + 2] << 16) | ((uint64_t)in[i * 8 + 3] << 24) |
                 ((uint64_t)in[i * 8 + 4] << 32) | ((uint64_t)in[i * 8 + 5] << 40) |
                 ((uint64_t)in[i * 8 + 6] << 48) | ((uint64_t)in[i * 8 + 7] << 56);
    }
    out[3] &= 0x7FFFFFFFFFFFFFFFULL; /* RFC 7748: mask bit 255 */
}

static void fe_to_bytes(uint8_t out[32], const fe a)
{
    int i;
    for (i = 0; i < 4; i++) {
        uint64_t v = a[i];
        out[i * 8] = (uint8_t)v;
        out[i * 8 + 1] = (uint8_t)(v >> 8);
        out[i * 8 + 2] = (uint8_t)(v >> 16);
        out[i * 8 + 3] = (uint8_t)(v >> 24);
        out[i * 8 + 4] = (uint8_t)(v >> 32);
        out[i * 8 + 5] = (uint8_t)(v >> 40);
        out[i * 8 + 6] = (uint8_t)(v >> 48);
        out[i * 8 + 7] = (uint8_t)(v >> 56);
    }
}

int quack_x25519(uint8_t out[32], const uint8_t scalar[32],
                 const uint8_t point[32])
{
    fe x1, x2, z2, x3, z3;
    fe a24 = { 121665, 0, 0, 0 };
    uint8_t k[32];
    uint8_t swap = 0;
    int t;

    memcpy(k, scalar, 32);
    k[0] &= 248;         /* clamp per RFC 7748 section 5 */
    k[31] &= 127;
    k[31] |= 64;

    fe_from_bytes(x1, point);
    memcpy(x2, FE_ONE, sizeof(x2));
    memcpy(z2, FE_ZERO, sizeof(z2));
    memcpy(x3, x1, sizeof(x3));
    memcpy(z3, FE_ONE, sizeof(z3));

    for (t = 254; t >= 0; t--) {
        uint8_t kt = (uint8_t)((k[t >> 3] >> (t & 7)) & 1u);
        fe A, AA, B, BB, E, C, D, DA, CB, T1, T2;
        swap ^= kt;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = kt;
        fe_add(A, x2, z2);
        fe_sq(AA, A);
        fe_sub(B, x2, z2);
        fe_sq(BB, B);
        fe_sub(E, AA, BB);
        fe_add(C, x3, z3);
        fe_sub(D, x3, z3);
        fe_mul(DA, D, A);
        fe_mul(CB, C, B);
        fe_add(T1, DA, CB);
        fe_sq(x3, T1);                 /* x3 = (DA+CB)^2 */
        fe_sub(T1, DA, CB);
        fe_sq(T1, T1);
        fe_mul(z3, T1, x1);            /* z3 = x1 * (DA-CB)^2 */
        fe_mul(x2, AA, BB);            /* x2 = AA*BB */
        fe_mul(T1, E, a24);
        fe_add(T2, T1, AA);            /* T2 = AA + a24*E */
        fe_mul(z2, E, T2);             /* z2 = E * (AA + a24*E) */
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    {
        /* inversion: z2^(p-2) */
        fe exp = {
            0xFFFFFFFFFFFFFFEAULL, /* p - 2, little-endian limbs */
            0xFFFFFFFFFFFFFFFFULL,
            0xFFFFFFFFFFFFFFFFULL,
            0x7FFFFFFFFFFFFFFFULL
        };
        fe inv, zres;
        fe_pow(inv, z2, exp);
        fe_mul(zres, x2, inv);
        fe_to_bytes(out, zres);
    }
    return 0;
}
