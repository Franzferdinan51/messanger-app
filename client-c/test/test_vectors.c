/*
 * test_vectors.c — self-contained known-answer tests for the QuackSecure
 * C client. All vectors are hard-coded from spec/vectors.json (no JSON
 * parser needed). Prints "ALL C TESTS PASSED" on success; nonzero exit
 * on any failure.
 */
#include "quack_client.h"
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, name)\
    do {\
        if (cond) { printf("ok   %s\n", name); }\
        else { printf("FAIL %s\n", name); g_failures++; }\
        fflush(stdout);\
    } while (0)

static size_t unhex(const char *hex, uint8_t *out, size_t max)
{
    size_t n = strlen(hex);
    size_t i;
    if (n % 2 != 0) return (size_t)-1;
    n /= 2;
    if (n > max) return (size_t)-1;
    for (i = 0; i < n; i++) {
        int hi = (int)(unsigned char)hex[i * 2];
        int lo = (int)(unsigned char)hex[i * 2 + 1];
        int vh, vl;
        #define HEXV(c) ((c) <= '9' && (c) >= '0' ? (c) - '0' :\
                         ((((c) | 32) >= 'a' && ((c) | 32) <= 'f') ? ((c) | 32) - 'a' + 10 : -1))
        vh = HEXV(hi);
        vl = HEXV(lo);
        #undef HEXV
        if (vh < 0 || vl < 0) return (size_t)-1;
        out[i] = (uint8_t)((vh << 4) | vl);
    }
    return n;
}

static int hexeq(const uint8_t *got, size_t got_len, const char *want_hex)
{
    uint8_t want[512];
    size_t n = unhex(want_hex, want, sizeof(want));
    if (n == (size_t)-1 || n != got_len) return 0;
    return quack_ct_eq(got, want, n);
}

/* ---------------- primitive vectors ---------------- */

static void test_sha256(void)
{
    uint8_t out[32];
    quack_sha256((const uint8_t *)"", 0, out);
    CHECK(hexeq(out, 32,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        "sha256(empty)");
    quack_sha256((const uint8_t *)"abc", 3, out);
    CHECK(hexeq(out, 32,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        "sha256(abc)");
}

static void test_hkdf_tc1(void)
{
    uint8_t ikm[22], salt[13], info[10], okm[42];
    size_t n;
    memset(ikm, 0x0b, sizeof(ikm));
    n = unhex("000102030405060708090a0b0c", salt, sizeof(salt));
    (void)n;
    n = unhex("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));
    (void)n;
    quack_hkdf(salt, 13, ikm, 22, info, 10, okm, 42);
    CHECK(hexeq(okm, 42,
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"),
        "hkdf-sha256 RFC5869 TC1");
}

static void test_chacha20poly1305_rfc(void)
{
    uint8_t key[32], nonce[12], aad[12], sealed[160];
    const char *pt =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    size_t pt_len = strlen(pt);
    uint8_t opened[128];
    unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
          key, sizeof(key));
    unhex("070000004041424344454647", nonce, sizeof(nonce));
    unhex("50515253c0c1c2c3c4c5c6c7", aad, sizeof(aad));
    CHECK(quack_aead_seal(key, nonce, aad, 12, (const uint8_t *)pt, pt_len,
                          sealed) == 0,
        "aead seal rfc7539 2.8.2");
    CHECK(hexeq(sealed, pt_len + 16,
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca96"
        "71282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091"
        "b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b59"
        "4f09e26a7e902ecbd0600691"),
        "aead sealed bytes rfc7539 2.8.2");
    CHECK(quack_aead_open(key, nonce, aad, 12, sealed, pt_len + 16, opened) == 0
            && memcmp(opened, pt, pt_len) == 0,
        "aead open rfc7539 2.8.2");
}

static void test_x25519(void)
{
    uint8_t alice_ikm[32], alice_pub[32], bob_ikm[32], bob_pub[32];
    uint8_t sh_ab[32], sh_ba[32], basepoint[32], label[24];
    memset(basepoint, 0, 32);
    basepoint[0] = 9;
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
          alice_ikm, 32);
    /* bob_ikm = sha256("QUACK-VEC-BOB-IKM") per gen-vectors.mjs */
    memcpy(label, "QUACK-VEC-BOB-IKM", 17);
    quack_sha256(label, 17, bob_ikm);
    CHECK(hexeq(bob_ikm, 32,
        "bda74ee943b9c1be4e18442c45c78cfe2f3b73a97c655655823c86b006e4f849"),
        "x25519 bob_ikm derivation");
    CHECK(quack_x25519(alice_pub, alice_ikm, basepoint) == 0
            && hexeq(alice_pub, 32,
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        "x25519 alice pub (RFC 7748)");
    CHECK(quack_x25519(bob_pub, bob_ikm, basepoint) == 0
            && hexeq(bob_pub, 32,
        "dc9c56ef0bb0cb5fb436b17b6933908fe708ac2acacb069ffc7ac87e870f3e71"),
        "x25519 bob pub");
    quack_x25519(sh_ab, alice_ikm, bob_pub);
    quack_x25519(sh_ba, bob_ikm, alice_pub);
    CHECK(hexeq(sh_ab, 32,
        "cf58ef5e108baf99ae326673b98a889c6e166da4776d3710708293de8ff44e08"),
        "x25519 shared_ab");
    CHECK(quack_ct_eq(sh_ab, sh_ba, 32), "x25519 symmetric");
}

/* ---------------- session derivation vectors ---------------- */

static void test_session_derivation(void)
{
    uint8_t epriv_a[32], ik_pub_b[32], ikm_init[32];
    uint8_t root[32], chain_a[32], chain_b[32];
    uint8_t chain_a1[32], chain_a2[32];
    uint8_t mk[32], nonce[12];
    uint8_t epriv_a2[32], epub_b2[32], ikm_rekey[32], root2[32];
    uint8_t chain_a_new[32], chain_b_new[32];
    uint8_t mk_b0[32];

    unhex("c407ed191e33de6c1117ad112bb4110a662e377bd3060c5cef5a07d2f7361ccb",
          epriv_a, 32);
    unhex("a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161",
          ik_pub_b, 32);
    quack_x25519(ikm_init, epriv_a, ik_pub_b);
    CHECK(hexeq(ikm_init, 32,
        "3bc559e3d951a0543472ba1f14fedbf37498f07078d094dc2fe443e2800c030f"),
        "session ikm_init");

    {
        uint8_t ik_pub_a[32];
        unhex("9a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d",
              ik_pub_a, 32);
        quack_session_init(ikm_init, ik_pub_a, ik_pub_b, root);
    }
    CHECK(hexeq(root, 32,
        "ace7b51fd314fac0e58eb3a99426a69f8cd68d15ce5f496c655a3c376dfbb46a"),
        "session root");

    quack_chain_a2b(root, chain_a);
    quack_chain_b2a(root, chain_b);
    CHECK(hexeq(chain_a, 32,
        "a0742a8ba23c7807f60ee4b04d510fe5a8adee8b1c2051b8e7cd7f94d98c52f1"),
        "chain_a2b_0");
    CHECK(hexeq(chain_b, 32,
        "e8d28d3d611965f9a6086739dfd2754ba9c430530804c36c34fff5e47c3d4749"),
        "chain_b2a_0");
    quack_chain_next(chain_a, 0, chain_a1);
    quack_chain_next(chain_a1, 1, chain_a2);
    CHECK(hexeq(chain_a1, 32,
        "d96e927360eeb68c9f9a9740ce9d1c8c9d2a29e1fc7f334ec635bae94cc2c60b"),
        "chain_a2b_1");
    CHECK(hexeq(chain_a2, 32,
        "8cabbe668df866b8e10714d3530d92a1668f6f4fc72f80da2caa7fddf18e6500"),
        "chain_a2b_2");

    quack_msg_key(chain_a, 0, mk);
    CHECK(hexeq(mk, 32,
        "23e9cf759a622fa70582eae169735879349dcc8c749292619d2cb3099fff72ef"),
        "msg_key_a0");
    quack_msg_key(chain_a1, 1, mk);
    CHECK(hexeq(mk, 32,
        "bbed05bd9cc73cf115dbc5e7fc0fea9bb98fc5cab50f7fce9eaacd8057429f99"),
        "msg_key_a1");
    quack_msg_key(chain_a2, 2, mk);
    CHECK(hexeq(mk, 32,
        "53a7bfd8bd5650d9d12a28c74d818e436a631150ac3cafd8113b421e01ddf05f"),
        "msg_key_a2");
    quack_msg_key(chain_b, 0, mk_b0);
    CHECK(hexeq(mk_b0, 32,
        "a650556932496fea1640d8eef9b2164cf333d5eae2a50d13e52ad5d2602dcaa0"),
        "msg_key_b0");

    quack_nonce(0, nonce);
    CHECK(hexeq(nonce, 12, "000000000000000000000000"), "nonce_0");
    quack_nonce(1, nonce);
    CHECK(hexeq(nonce, 12, "000000000000000100000000"), "nonce_1");
    quack_nonce(2, nonce);
    CHECK(hexeq(nonce, 12, "000000000000000200000000"), "nonce_2");

    /* REKEY derivation */
    unhex("c8c230e985e6db5eb6872b5d393d5a7722746266ded5b7895c34cfed486ab6cf",
          epriv_a2, 32);
    unhex("d42ffe07a7dddddef2f302c6a24260fffcd3f6389d447a40c4c029b70902590c",
          epub_b2, 32);
    quack_x25519(ikm_rekey, epriv_a2, epub_b2);
    CHECK(hexeq(ikm_rekey, 32,
        "6d06ab8606178e15fee6ee0585ebdc3702bd54f3ee8ebfacaa8d2883ccd17707"),
        "rekey ikm");
    quack_rekey_root(ikm_rekey, root, root2);
    CHECK(hexeq(root2, 32,
        "9bb30abc7d59b8964a76673a159224cc1caffd141b370648d3c949bd1caa0e5a"),
        "rekey root2");
    quack_chain_a2b(root2, chain_a_new);
    quack_chain_b2a(root2, chain_b_new);
    CHECK(hexeq(chain_a_new, 32,
        "e687a6a5ebaa97cfb339cdd624f1da583acef134eb2ac31d7d33177dea3385f9"),
        "rekey chain_a2b_new");
    CHECK(hexeq(chain_b_new, 32,
        "dd2b055c628a760ea32f75647d685ddbb4159810ed145f6c2c471fb34288941d"),
        "rekey chain_b2a_new");
}

/* ---------------- envelope vectors ---------------- */

static const char *VEH_IK_A =
    "9a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d";
static const char *VEH_IK_B =
    "a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161";

static void build_header(quack_envelope_header *h, uint8_t typ,
                         const char *ik_s_hex, const char *ik_r_hex,
                         uint32_t payload_len)
{
    h->ver = QUACK_VER;
    h->suite = QUACK_SUITE_X25519_CHACHA20POLY1305;
    h->typ = typ;
    h->payload_len = payload_len;
    unhex(ik_s_hex, h->ik_s, 32);
    unhex(ik_r_hex, h->ik_r, 32);
}

static void test_envelopes(void)
{
    uint8_t env[256], hdr[QUACK_HEADER_LEN], aad[QUACK_AAD_LEN];
    uint8_t eph_pub_a[32], mk[32], nonce[12], pt[128], opened[128];
    quack_envelope_header h;
    const char *pt0 =
        "{\"t\":\"hello \xf0\x9f\xa6\x86\",\"ts\":1733960000000,"
        "\"id\":\"vec-msg-1\"}";
    const char *pt1 =
        "{\"t\":\"second\",\"ts\":1733960001000,\"id\":\"vec-msg-2\"}";

    /* INIT envelope, byte-exact reproduction */
    unhex("8efb6b2a489cad44e4f60954fcbe6fcb1ecacc46b56f5f457de487154ff5c509",
          eph_pub_a, 32);
    build_header(&h, QUACK_TYPE_INIT, VEH_IK_A, VEH_IK_B, 32);
    CHECK(quack_env_encode_header(&h, hdr) == 0, "encode INIT header");
    memcpy(env, hdr, QUACK_HEADER_LEN);
    memcpy(env + QUACK_HEADER_LEN, eph_pub_a, 32);
    CHECK(hexeq(env, QUACK_HEADER_LEN + 32,
        "0101019a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d"
        "a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161"
        "000000208efb6b2a489cad44e4f60954fcbe6fcb1ecacc46b56f5f457de487154ff5c509"),
        "envelope init_a_to_b byte-exact");

    /* APP message 0, byte-exact: msg_key_a0 + nonce_0, AAD = 67-byte header */
    unhex("23e9cf759a622fa70582eae169735879349dcc8c749292619d2cb3099fff72ef",
          mk, 32);
    memset(nonce, 0, 12);
    build_header(&h, QUACK_TYPE_APP, VEH_IK_A, VEH_IK_B, 0);
    quack_env_aad(env, aad); /* placeholder; real AAD built below */
    quack_env_encode_header(&h, hdr);
    {
        uint32_t pt_len = (uint32_t)strlen(pt0);
        uint8_t sealed[160];
        /* AAD = first 67 bytes of the envelope = hdr bytes 0..66 */
        CHECK(quack_aead_seal(mk, nonce, hdr, QUACK_AAD_LEN,
                              (const uint8_t *)pt0, pt_len, sealed) == 0,
              "seal app_msg0");
        build_header(&h, QUACK_TYPE_APP, VEH_IK_A, VEH_IK_B, pt_len + 16);
        quack_env_encode_header(&h, hdr);
        memcpy(env, hdr, QUACK_HEADER_LEN);
        memcpy(env + QUACK_HEADER_LEN, sealed, pt_len + 16);
        CHECK(hexeq(env, QUACK_HEADER_LEN + pt_len + 16,
            "0101039a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d"
            "a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161"
            "00000046239502ebb975e85a7a8293292aba8ae3000d5496694b6aed28a85fca21ce1d"
            "eae81e181e7b54115ffa7f60a4d381a0ec371036f22a24eee0e8ae062d01a98599c2b"
            "1b16909ba"),
            "envelope app_msg0 byte-exact");
    }

    /* APP message 1 via chain_a2b_1 / msg_key_a1 / nonce_1 */
    unhex("bbed05bd9cc73cf115dbc5e7fc0fea9bb98fc5cab50f7fce9eaacd8057429f99",
          mk, 32);
    {
        uint8_t n1[12];
        uint32_t pt_len = (uint32_t)strlen(pt1);
        uint8_t sealed[160];
        quack_nonce(1, n1);
        build_header(&h, QUACK_TYPE_APP, VEH_IK_A, VEH_IK_B, 0);
        quack_env_encode_header(&h, hdr);
        CHECK(quack_aead_seal(mk, n1, hdr, QUACK_AAD_LEN,
                              (const uint8_t *)pt1, pt_len, sealed) == 0,
              "seal app_msg1");
        build_header(&h, QUACK_TYPE_APP, VEH_IK_A, VEH_IK_B, pt_len + 16);
        quack_env_encode_header(&h, hdr);
        memcpy(env, hdr, QUACK_HEADER_LEN);
        memcpy(env + QUACK_HEADER_LEN, sealed, pt_len + 16);
        CHECK(hexeq(env, QUACK_HEADER_LEN + pt_len + 16,
            "0101039a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d"
            "a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161"
            "00000042c618115bd69e0d2f88fa7c7a5433d1615f0356701565510861b50aee974b2"
            "d635a76f480bdba17a8f8ad9b9cffc98deec73de217cd8f9a9a019b89f1baafc715f"
            "fd7"),
            "envelope app_msg1 byte-exact");
    }

    /* Decode the vector APP envelope: header check + open + plaintext */
    {
        static const char *app0_hex =
            "0101039a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d"
            "a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161"
            "00000046239502ebb975e85a7a8293292aba8ae3000d5496694b6aed28a85fca21ce1d"
            "eae81e181e7b54115ffa7f60a4d381a0ec371036f22a24eee0e8ae062d01a98599c2b"
            "1b16909ba";
        uint8_t raw[256];
        size_t raw_len = unhex(app0_hex, raw, sizeof(raw));
        CHECK(raw_len == QUACK_HEADER_LEN + 0x46, "app_msg0 vector length");
        CHECK(quack_env_decode_header(raw, &h) == 0
                && h.typ == QUACK_TYPE_APP && h.payload_len == 0x46,
              "decode app_msg0 header");
        quack_env_aad(raw, aad);
        unhex("23e9cf759a622fa70582eae169735879349dcc8c749292619d2cb3099fff72ef",
              mk, 32);
        memset(nonce, 0, 12);
        CHECK(quack_aead_open(mk, nonce, aad, QUACK_AAD_LEN,
                              raw + QUACK_HEADER_LEN, h.payload_len,
                              opened) == 0,
              "open app_msg0 (AAD binding)");
        CHECK(memcmp(opened, pt0, strlen(pt0)) == 0, "app_msg0 plaintext");
        (void)pt;
    }
}

/* ---------------- full session simulation ---------------- */

static void test_session_simulation(void)
{
    uint8_t ik_priv_a[32], ik_priv_b[32], ik_pub_a[32], ik_pub_b[32];
    uint8_t eph_priv_a[32], eph_pub_a[32];
    uint8_t ikm_a[32], ikm_b[32], root_a[32], root_b[32];
    uint8_t chain_a2b[32], chain_b2a[32];
    uint8_t mk[32], nonce[12], aad[QUACK_AAD_LEN], aad_bad[QUACK_AAD_LEN];
    uint8_t hdr[QUACK_HEADER_LEN], env[256], opened[128];
    quack_envelope_header h;
    const char *msg = "{\"t\":\"quack from the C sim\",\"ts\":1,"
                      "\"id\":\"sim-1\"}";
    uint32_t msg_len = (uint32_t)strlen(msg);

    unhex("17762ecf574235d5a9042270bfc1beab367faad7d9df5bb2ab6ead0456a7fac9",
          ik_priv_a, 32);
    unhex("90fcefafa214de7c1f8d5c3c64ce6c031d8961d2cd0a1143a4f166543e6f54dc",
          ik_priv_b, 32);
    unhex("c407ed191e33de6c1117ad112bb4110a662e377bd3060c5cef5a07d2f7361ccb",
          eph_priv_a, 32);

    /* A -> B INIT{epub_a} (plaintext) */
    {
        uint8_t basepoint[32];
        memset(basepoint, 0, 32);
        basepoint[0] = 9;
        quack_x25519(eph_pub_a, eph_priv_a, basepoint);
    }
    build_header(&h, QUACK_TYPE_INIT, VEH_IK_A, VEH_IK_B, 32);
    quack_env_encode_header(&h, hdr);
    memcpy(env, hdr, QUACK_HEADER_LEN);
    memcpy(env + QUACK_HEADER_LEN, eph_pub_a, 32);
    CHECK(hexeq(env, QUACK_HEADER_LEN + 32,
        "0101019a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d"
        "a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161"
        "000000208efb6b2a489cad44e4f60954fcbe6fcb1ecacc46b56f5f457de487154ff5c509"),
        "sim INIT envelope matches vector");

    /* Both sides derive the same root and chains */
    quack_x25519(ikm_a, eph_priv_a, ik_pub_b); /* placeholder, set below */
    unhex("9a7fdf3d23331855540baa7a7e357f8a5e1c0463e36aea46a51a2d49eef85b2d",
          ik_pub_a, 32);
    unhex("a9887092a49c8b0dd41e318cade2d63d93758b9e9c3d70e6778ed6a6b340e161",
          ik_pub_b, 32);
    quack_x25519(ikm_a, eph_priv_a, ik_pub_b);
    quack_x25519(ikm_b, ik_priv_b, eph_pub_a);
    CHECK(quack_ct_eq(ikm_a, ikm_b, 32), "sim ECDH symmetric");
    quack_session_init(ikm_a, ik_pub_a, ik_pub_b, root_a);
    quack_session_init(ikm_b, ik_pub_a, ik_pub_b, root_b);
    CHECK(quack_ct_eq(root_a, root_b, 32), "sim roots agree");
    quack_chain_a2b(root_a, chain_a2b);
    quack_chain_b2a(root_a, chain_b2a);

    /* A encrypts an APP message on chain_a2b counter 0 */
    build_header(&h, QUACK_TYPE_APP, VEH_IK_A, VEH_IK_B, msg_len + 16);
    quack_env_encode_header(&h, hdr);
    quack_msg_key(chain_a2b, 0, mk);
    quack_nonce(0, nonce);
    memcpy(env, hdr, QUACK_HEADER_LEN);
    CHECK(quack_aead_seal(mk, nonce, hdr, QUACK_AAD_LEN,
                          (const uint8_t *)msg, msg_len, env + QUACK_HEADER_LEN) == 0,
        "sim seal APP");

    /* B decodes header, verifies AAD binding, decrypts */
    CHECK(quack_env_decode_header(env, &h) == 0
            && h.typ == QUACK_TYPE_APP
            && h.payload_len == msg_len + 16,
        "sim decode header");
    quack_env_aad(env, aad);
    CHECK(quack_ct_eq(aad, hdr, QUACK_AAD_LEN), "sim AAD = header prefix");
    quack_msg_key(chain_a2b, 0, mk);
    quack_nonce(0, nonce);
    CHECK(quack_aead_open(mk, nonce, aad, QUACK_AAD_LEN,
                          env + QUACK_HEADER_LEN, h.payload_len, opened) == 0,
        "sim open APP");
    CHECK(memcmp(opened, msg, msg_len) == 0, "sim plaintext matches");

    /* Negative test: flipping one AAD byte must fail to open */
    memcpy(aad_bad, aad, QUACK_AAD_LEN);
    aad_bad[0] ^= 0x01;
    CHECK(quack_aead_open(mk, nonce, aad_bad, QUACK_AAD_LEN,
                          env + QUACK_HEADER_LEN, h.payload_len, opened) != 0,
        "sim AAD tamper rejected");
    /* Negative test: flipping one ciphertext byte must fail to open */
    {
        uint8_t env_bad[256];
        memcpy(env_bad, env, QUACK_HEADER_LEN + h.payload_len);
        env_bad[QUACK_HEADER_LEN] ^= 0x80;
        CHECK(quack_aead_open(mk, nonce, aad, QUACK_AAD_LEN,
                              env_bad + QUACK_HEADER_LEN, h.payload_len,
                              opened) != 0,
              "sim ciphertext tamper rejected");
    }
    (void)chain_b2a;
}

int main(void)
{
    test_sha256();
    test_hkdf_tc1();
    test_chacha20poly1305_rfc();
    test_x25519();
    test_session_derivation();
    test_envelopes();
    test_session_simulation();
    if (g_failures != 0) {
        printf("%d CHECK(S) FAILED\n", g_failures);
        return 1;
    }
    printf("ALL C TESTS PASSED\n");
    return 0;
}
