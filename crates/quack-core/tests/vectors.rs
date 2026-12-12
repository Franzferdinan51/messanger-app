//! Interop tests: every known-answer vector in spec/vectors.json plus a full
//! two-party session round-trip. Run with: cargo test -p quack-core
use quack_core::appmsg::AppMessage;
use quack_core::envelope::{Envelope, Typ};
use quack_core::keys::Identity;
use quack_core::session::{Role, Session};
use quack_core::{aead, hexmod, kdf};
use rand::rngs::OsRng;
use serde_json::Value;
use std::fs;

fn vectors() -> Value {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let path = format!("{}/../../spec/vectors.json", manifest);
    let text = fs::read_to_string(&path).expect("read spec/vectors.json");
    serde_json::from_str(&text).expect("parse vectors.json")
}

fn hx(s: impl AsRef<str>) -> Vec<u8> {
    hexmod::decode(s.as_ref()).unwrap_or_else(|e| panic!("hex decode: {e}"))
}
fn get_str(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for p in path {
        cur = &cur[p];
    }
    cur.as_str().unwrap().to_string()
}

#[test]
fn sha256_vectors() {
    let v = vectors();
    use sha2::{Digest, Sha256};
    for case in ["empty", "abc"] {
        let input = v["sha256"][case]["in"].as_str().unwrap();
        let want = v["sha256"][case]["out"].as_str().unwrap();
        let mut h = Sha256::new();
        h.update(input.as_bytes());
        assert_eq!(hexmod::encode(&h.finalize()), want, "sha256({input})");
    }
}

#[test]
fn hkdf_rfc5869_tc1() {
    let v = vectors();
    let t = &v["hkdf_sha256_rfc5869_tc1"];
    let ikm = hx(t["ikm"].as_str().unwrap());
    let salt = hx(t["salt"].as_str().unwrap());
    let info = hx(t["info"].as_str().unwrap());
    let len = t["len"].as_u64().unwrap() as usize;
    let want = t["okm"].as_str().unwrap();
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = vec![0u8; len];
    hk.expand(&info, &mut okm).unwrap();
    assert_eq!(hexmod::encode(&okm), want);
}

#[test]
fn chacha20poly1305_rfc7539() {
    let v = vectors();
    let t = &v["chacha20poly1305_rfc7539_2_8_2"];
    let key: [u8; 32] = hx(t["key"].as_str().unwrap()).try_into().unwrap();
    let nonce: [u8; 12] = hx(t["nonce"].as_str().unwrap()).try_into().unwrap();
    let aad = hx(t["aad"].as_str().unwrap());
    let pt = t["plaintext"].as_str().unwrap().as_bytes();
    let want = hx(t["sealed_hex"].as_str().unwrap());
    // suite 0x01 = ChaCha20-Poly1305
    let sealed = aead::seal(0x01, &key, &nonce, &aad, pt).unwrap();
    assert_eq!(sealed, want, "seal must match RFC 7539 vector");
    let opened = aead::open(0x01, &key, &nonce, &aad, &sealed).unwrap();
    assert_eq!(opened, pt);
}

#[test]
fn x25519_vector() {
    let v = vectors();
    let t = &v["x25519"];
    let alice_ikm: [u8; 32] = hx(t["alice_ikm"].as_str().unwrap()).try_into().unwrap();
    let bob_pub = hx(t["bob_pub"].as_str().unwrap());
    let alice = Identity::from_x25519_secret(alice_ikm);
    assert_eq!(alice.wire_public().to_vec(), hx(t["alice_pub"].as_str().unwrap()));
    let shared = alice.shared_with(&bob_pub).unwrap();
    assert_eq!(shared.to_vec(), hx(t["shared_ab"].as_str().unwrap()));
}

#[test]
fn session_derivation_suite1() {
    let v = vectors();
    let s = &v["quack_session_suite1"];
    let priv_a: [u8; 32] = hx(get_str(s, &["ik_priv_a"])).try_into().unwrap();
    let pub_a = hx(get_str(s, &["ik_pub_a"]));
    let pub_b = hx(get_str(s, &["ik_pub_b"]));
    let epriv_a = hx(get_str(s, &["eph_priv_a"]));
    let epub_a = hx(get_str(s, &["eph_pub_a"]));
    let epriv_b = hx(get_str(s, &["eph_priv_b"]));
    let _epub_b = hx(get_str(s, &["eph_pub_b"]));

    let id_a = Identity::from_x25519_secret(priv_a);
    assert_eq!(id_a.wire_public().to_vec(), pub_a);

    // ikm_init = X25519(eph_priv_a, ik_pub_b) == X25519(ik_priv_b, eph_pub_a)
    let ikm = id_a.shared_ephemeral(&epriv_a, &pub_b).unwrap();
    assert_eq!(ikm.to_vec(), hx(get_str(s, &["ikm_init"])));
    let id_b = Identity::from_x25519_secret(
        hx(get_str(s, &["ik_priv_b"])).try_into().unwrap(),
    );
    let ikm_b = id_b.shared_with(&epub_a).unwrap();
    assert_eq!(ikm_b.to_vec(), ikm.to_vec(), "ECDH must be symmetric");

    let root = kdf::root_from_ikm(&ikm, &pub_a.try_into().unwrap(), &pub_b.try_into().unwrap());
    assert_eq!(root.to_vec(), hx(get_str(s, &["root"])));

    let chain_a0 = kdf::chain_from_root(&root, true);
    let chain_b0 = kdf::chain_from_root(&root, false);
    assert_eq!(chain_a0.to_vec(), hx(get_str(s, &["chain_a2b_0"])));
    assert_eq!(chain_b0.to_vec(), hx(get_str(s, &["chain_b2a_0"])));
    let chain_a1 = kdf::chain_advance(&chain_a0, 0);
    let chain_a2 = kdf::chain_advance(&chain_a1, 1);
    assert_eq!(chain_a1.to_vec(), hx(get_str(s, &["chain_a2b_1"])));
    assert_eq!(chain_a2.to_vec(), hx(get_str(s, &["chain_a2b_2"])));

    assert_eq!(kdf::msg_key(&chain_a0, 0).to_vec(), hx(get_str(s, &["msg_key_a0"])));
    assert_eq!(kdf::msg_key(&chain_a1, 1).to_vec(), hx(get_str(s, &["msg_key_a1"])));
    assert_eq!(kdf::msg_key(&chain_a2, 2).to_vec(), hx(get_str(s, &["msg_key_a2"])));
    assert_eq!(kdf::msg_key(&chain_b0, 0).to_vec(), hx(get_str(s, &["msg_key_b0"])));

    assert_eq!(kdf_nonce(0), hx(get_str(s, &["nonce_0"])));
    assert_eq!(kdf_nonce(1), hx(get_str(s, &["nonce_1"])));
    assert_eq!(kdf_nonce(2), hx(get_str(s, &["nonce_2"])));

    // REKEY derivation
    let r = &s["rekey"];
    let epriv_a2 = hx(get_str(r, &["eph_priv_a2"]));
    let epub_b2 = hx(get_str(r, &["eph_pub_b2"]));
    let ikm_r = id_a.shared_ephemeral(&epriv_a2, &epub_b2).unwrap();
    assert_eq!(ikm_r.to_vec(), hx(get_str(r, &["ikm_rekey"])));
    let root2 = kdf::rekey_root(&ikm_r, &root);
    assert_eq!(root2.to_vec(), hx(get_str(r, &["root2"])));
    assert_eq!(kdf::chain_from_root(&root2, true).to_vec(), hx(get_str(r, &["chain_a2b_new"])));
    assert_eq!(kdf::chain_from_root(&root2, false).to_vec(), hx(get_str(r, &["chain_b2a_new"])));
}

fn kdf_nonce(i: u64) -> Vec<u8> {
    let mut n = Vec::new();
    n.extend_from_slice(&i.to_be_bytes());
    n.extend_from_slice(&[0u8; 4]);
    n
}

#[test]
fn envelope_vectors_byte_exact() {
    let v = vectors();
    let e = &v["envelopes"];
    let s = &v["quack_session_suite1"];
    let pub_a: [u8; 32] = hx(get_str(s, &["ik_pub_a"])).try_into().unwrap();
    let pub_b: [u8; 32] = hx(get_str(s, &["ik_pub_b"])).try_into().unwrap();
    let epub_a = hx(get_str(s, &["eph_pub_a"]));

    // INIT: plaintext ephemeral, exact bytes
    let init_bytes = hx(e["init_a_to_b"].as_str().unwrap());
    let init = Envelope::decode(&init_bytes).unwrap();
    assert_eq!(init.typ, Typ::Init);
    assert_eq!(init.ik_s, pub_a);
    assert_eq!(init.ik_r, pub_b);
    assert_eq!(init.payload, epub_a);
    assert_eq!(init.encode(), init_bytes, "INIT re-encode must be byte-exact");

    // APP msg0 at counter 0
    let mk0: [u8; 32] = hx(get_str(s, &["msg_key_a0"])).try_into().unwrap();
    let n0: [u8; 12] = kdf_nonce_vec(0).try_into().unwrap();
    let app0_bytes = hx(e["app_msg0"].as_str().unwrap());
    let app0 = Envelope::decode(&app0_bytes).unwrap();
    let pt0 = aead::open(0x01, &mk0, &n0, &app0.aad(), &app0.payload).unwrap();
    assert_eq!(String::from_utf8_lossy(&pt0), e["app_msg0_plain"].as_str().unwrap());
    // encoder reproduces exact bytes
    let resealed = aead::seal(0x01, &mk0, &n0, &app0.aad(), &pt0).unwrap();
    let app0_env = Envelope::new(0x01, Typ::App, pub_a, pub_b, resealed);
    assert_eq!(app0_env.encode(), app0_bytes, "APP msg0 re-encode must be byte-exact");

    // APP msg1 at counter 1
    let mk1: [u8; 32] = hx(get_str(s, &["msg_key_a1"])).try_into().unwrap();
    let n1: [u8; 12] = kdf_nonce_vec(1).try_into().unwrap();
    let app1_bytes = hx(e["app_msg1"].as_str().unwrap());
    let app1 = Envelope::decode(&app1_bytes).unwrap();
    let pt1 = aead::open(0x01, &mk1, &n1, &app1.aad(), &app1.payload).unwrap();
    assert_eq!(String::from_utf8_lossy(&pt1), e["app_msg1_plain"].as_str().unwrap());

    // REKEY at counter 2
    let mk2: [u8; 32] = hx(get_str(s, &["msg_key_a2"])).try_into().unwrap();
    let n2: [u8; 12] = kdf_nonce_vec(2).try_into().unwrap();
    let rekey_bytes = hx(e["rekey_a_to_b"].as_str().unwrap());
    let rekey = Envelope::decode(&rekey_bytes).unwrap();
    assert_eq!(rekey.typ, Typ::Rekey);
    let epub_a2 = aead::open(0x01, &mk2, &n2, &rekey.aad(), &rekey.payload).unwrap();
    assert_eq!(epub_a2, hx(get_str(s, &["rekey", "eph_pub_a2"])));

    // ACK seq 7 on B->A chain counter 0
    let mb0: [u8; 32] = hx(get_str(s, &["msg_key_b0"])).try_into().unwrap();
    let ack_bytes = hx(e["ack_seq7"].as_str().unwrap());
    let ack = Envelope::decode(&ack_bytes).unwrap();
    assert_eq!(ack.typ, Typ::Ack);
    let seq_pt = aead::open(0x01, &mb0, &n0, &ack.aad(), &ack.payload).unwrap();
    assert_eq!(u64::from_be_bytes(seq_pt.try_into().unwrap()), 7);
}

fn kdf_nonce_vec(i: u64) -> Vec<u8> {
    let mut n = Vec::new();
    n.extend_from_slice(&i.to_be_bytes());
    n.extend_from_slice(&[0u8; 4]);
    n
}

#[test]
fn aead_tamper_fails() {
    let key = [1u8; 32];
    let nonce = [2u8; 12];
    let aad = b"header-aad-bytes";
    let pt = b"quack says quack";
    let mut sealed = aead::seal(0x01, &key, &nonce, aad, pt).unwrap();
    // flip a ciphertext byte
    let last_ct = sealed.len() - 17;
    sealed[last_ct] ^= 0x01;
    assert!(aead::open(0x01, &key, &nonce, aad, &sealed).is_err());
    // wrong AAD
    let sealed2 = aead::seal(0x01, &key, &nonce, aad, pt).unwrap();
    assert!(aead::open(0x01, &key, &nonce, b"other-aad", &sealed2).is_err());
}

#[test]
fn session_roundtrip_both_directions() {
    let mut rng = OsRng;
    let id_a = Identity::generate(0x01, &mut rng).unwrap();
    let id_b = Identity::generate(0x01, &mut rng).unwrap();
    let pub_a = id_a.wire_public();
    let pub_b = id_b.wire_public();

    let mut alice = Session::new(id_a, pub_b, pub_b.to_vec(), Role::Initiator).unwrap();
    let mut bob = Session::new(id_b, pub_a, pub_a.to_vec(), Role::Responder).unwrap();

    let init = alice.init_envelope(&mut rng).unwrap();
    bob.accept_init(&Envelope::decode(&init.encode()).unwrap()).unwrap();
    assert!(alice.is_established() && bob.is_established());
    assert_eq!(alice.root_key(), bob.root_key(), "roots must agree");

    // A -> B
    let m1 = AppMessage::text("m1", 1733960000000, "hello from alice \u{1f986}");
    let e1 = alice.seal_app(&m1).unwrap();
    let got1 = bob.open_app(&Envelope::decode(&e1.encode()).unwrap()).unwrap().unwrap();
    assert_eq!(got1.t.as_deref(), Some("hello from alice \u{1f986}"));
    assert_eq!(got1.id, "m1");

    // B -> A
    let m2 = AppMessage::text("m2", 1733960001000, "hi bob");
    let e2 = bob.seal_app(&m2).unwrap();
    let got2 = alice.open_app(&Envelope::decode(&e2.encode()).unwrap()).unwrap().unwrap();
    assert_eq!(got2.t.as_deref(), Some("hi bob"));

    // ACK A -> B
    let e3 = alice.seal_ack(99).unwrap();
    let ack = bob.open_ack(&Envelope::decode(&e3.encode()).unwrap()).unwrap().unwrap();
    assert_eq!(ack, 99);

    // replay must fail
    let replay = bob.open_app(&Envelope::decode(&e1.encode()).unwrap());
    assert!(replay.is_err(), "replayed envelope must be rejected");
}

#[test]
fn session_rekey_then_message() {
    let mut rng = OsRng;
    let id_a = Identity::generate(0x01, &mut rng).unwrap();
    let id_b = Identity::generate(0x01, &mut rng).unwrap();
    let pub_a = id_a.wire_public();
    let pub_b = id_b.wire_public();
    let mut alice = Session::new(id_a.clone(), pub_b, pub_b.to_vec(), Role::Initiator).unwrap();
    let mut bob = Session::new(id_b, pub_a, pub_a.to_vec(), Role::Responder).unwrap();
    let init = alice.init_envelope(&mut rng).unwrap();
    bob.accept_init(&Envelope::decode(&init.encode()).unwrap()).unwrap();
    let root_before = alice.root_key();

    // A initiates rekey
    let rekey = alice.initiate_rekey(&mut rng).unwrap();
    let reply = bob.accept_rekey(&Envelope::decode(&rekey.encode()).unwrap(), &mut rng).unwrap().unwrap();
    alice.complete_rekey(&Envelope::decode(&reply.encode()).unwrap()).unwrap();
    assert_ne!(alice.root_key(), root_before, "root must rotate");
    assert_eq!(alice.root_key(), bob.root_key(), "post-rekey roots must agree");
    assert_eq!(alice.messages_out(), 0, "counters reset");

    // message after rekey works
    let m = AppMessage::text("m9", 1733960002000, "after rekey");
    let e = alice.seal_app(&m).unwrap();
    let got = bob.open_app(&Envelope::decode(&e.encode()).unwrap()).unwrap().unwrap();
    assert_eq!(got.t.as_deref(), Some("after rekey"));
}

#[test]
fn suite2_aes_gcm_roundtrip() {
    let v = vectors();
    let s = &v["quack_session_suite2"];
    let mk: [u8; 32] = hx(get_str(s, &["msg_key_0"])).try_into().unwrap();
    let nonce: [u8; 12] = kdf_nonce_vec(0).try_into().unwrap();
    let env_bytes = hx(get_str(s, &["envelope_app"]));
    let env = Envelope::decode(&env_bytes).unwrap();
    assert_eq!(env.suite, 0x02);
    let pt = aead::open(0x02, &mk, &nonce, &env.aad(), &env.payload).unwrap();
    assert_eq!(String::from_utf8_lossy(&pt), s["envelope_plain"].as_str().unwrap());
    let resealed = aead::seal(0x02, &mk, &nonce, &env.aad(), &pt).unwrap();
    let env2 = Envelope::new(0x02, Typ::App, env.ik_s, env.ik_r, resealed);
    assert_eq!(env2.encode(), env_bytes, "suite2 envelope re-encode byte-exact");
}

#[test]
fn fingerprint_display_format() {
    let seed = [0xa1u8, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let disp = quack_core::keys::fingerprint_display(&seed);
    assert_eq!(disp, "a1b2 c3d4 e5f6 0708 1122 3344 5566 7788");
    assert_eq!(disp.split(' ').count(), 8);
}
