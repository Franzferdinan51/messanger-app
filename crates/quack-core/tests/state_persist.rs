//! Session state persistence: save -> JSON -> reload -> continue the session,
//! including a REKEY with the ephemeral private key in flight, and identity
//! import tamper checks.

use quack_core::appmsg::AppMessage;
use quack_core::keys::Identity;
use quack_core::session::{Role, Session, SessionState};
use rand::rngs::OsRng;

fn roundtrip(s: &Session) -> Session {
    let st = s.to_state().expect("to_state");
    let json = serde_json::to_string(&st).expect("serialize");
    let st2: SessionState = serde_json::from_str(&json).expect("deserialize");
    Session::from_state(st2).expect("from_state")
}

#[test]
fn persist_roundtrip_x25519_messages_and_rekey() {
    let mut rng = OsRng;
    let id_a = Identity::generate(0x01, &mut rng).unwrap();
    let id_b = Identity::generate(0x01, &mut rng).unwrap();
    let mut a = Session::new(id_a.clone(), id_b.wire_public(), id_b.full_public(), Role::Initiator).unwrap();
    let mut b = Session::new(id_b, id_a.wire_public(), id_a.full_public(), Role::Responder).unwrap();
    let init = a.init_envelope(&mut rng).unwrap();
    b.accept_init(&init).unwrap();

    // Two messages before persistence.
    let e1 = a.seal_app(&AppMessage::text("m1", 1, "before save")).unwrap();
    let e2 = a.seal_app(&AppMessage::text("m2", 2, "also before")).unwrap();
    assert_eq!(b.open_app(&e1).unwrap().unwrap().t.as_deref(), Some("before save"));
    assert_eq!(b.open_app(&e2).unwrap().unwrap().t.as_deref(), Some("also before"));

    // Persist both sides and reload.
    let mut a2 = roundtrip(&a);
    let mut b2 = roundtrip(&b);
    assert_eq!(a2.messages_out(), a.messages_out());
    assert_eq!(b2.messages_in(), b.messages_in());

    // Continue after reload: a -> b.
    let e3 = a2.seal_app(&AppMessage::text("m3", 3, "after reload")).unwrap();
    let m3 = b2.open_app(&e3).unwrap().expect("app msg");
    assert_eq!(m3.t.as_deref(), Some("after reload"));

    // REKEY with state persisted while the ephemeral private key is in flight.
    let rk = a2.initiate_rekey(&mut rng).unwrap();
    let mut a3 = roundtrip(&a2); // pending_rekey_priv must survive the round trip
    let reply = b2.accept_rekey(&rk, &mut rng).unwrap().expect("rekey reply");
    a3.complete_rekey(&reply).unwrap().expect("rekey done");
    let mut b3 = roundtrip(&b2);

    // Fresh chains work in both directions.
    let e4 = a3.seal_app(&AppMessage::text("m4", 4, "post rekey")).unwrap();
    assert_eq!(b3.open_app(&e4).unwrap().unwrap().t.as_deref(), Some("post rekey"));
    let e5 = b3.seal_app(&AppMessage::text("m5", 5, "reply post rekey")).unwrap();
    assert_eq!(a3.open_app(&e5).unwrap().unwrap().t.as_deref(), Some("reply post rekey"));
}

#[test]
fn persist_roundtrip_p256() {
    let mut rng = OsRng;
    let id_a = Identity::generate(0x02, &mut rng).unwrap();
    let id_b = Identity::generate(0x02, &mut rng).unwrap();
    let mut b = Session::new(id_b.clone(), id_a.wire_public(), id_a.full_public(), Role::Responder).unwrap();
    let mut a = Session::new(id_a, id_b.wire_public(), id_b.full_public(), Role::Initiator).unwrap();
    let init = a.init_envelope(&mut rng).unwrap();
    b.accept_init(&init).unwrap();
    let mut a2 = roundtrip(&a);
    let mut b2 = roundtrip(&b);
    let e = a2.seal_app(&AppMessage::text("p1", 1, "p256 after reload")).unwrap();
    assert_eq!(b2.open_app(&e).unwrap().unwrap().t.as_deref(), Some("p256 after reload"));
}

#[test]
fn import_rejects_tampered_material() {
    let mut rng = OsRng;
    let id = Identity::generate(0x01, &mut rng).unwrap();
    let secret = id.secret_x25519().unwrap();
    let mut wire = id.wire_public();
    wire[0] ^= 1;
    assert!(Identity::import(0x01, &secret, &wire, None).is_err());
    // P-256 import requires the y coordinate.
    let id2 = Identity::generate(0x02, &mut rng).unwrap();
    let s2 = id2.secret_p256().unwrap();
    let w2 = id2.wire_public();
    assert!(Identity::import(0x02, &s2, &w2, None).is_err());
    // A P-256 secret reinterpreted as X25519 must not match the P-256 wire key.
    assert!(Identity::import(0x01, &s2, &w2, None).is_err());
}
