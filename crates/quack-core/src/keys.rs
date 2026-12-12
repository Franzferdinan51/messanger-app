//! Identity keys for both cipher suites.
//!
//! Suite 0x01: X25519 static secret; wire identity = 32-byte public key.
//! Suite 0x02: P-256; wire identity = 32-byte x coordinate (full KEM points
//! are exchanged out-of-band / via relay registration).

use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::generic_array::GenericArray;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand::{CryptoRng, RngCore};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::error::{QuackError, Result};

pub const SUITE_X25519: u8 = 0x01;
pub const SUITE_P256: u8 = 0x02;

#[derive(Clone)]
pub enum Identity {
    X25519(X25519StaticSecret, [u8; 32]),
    P256(P256SecretKey, [u8; 32], [u8; 32]), // secret, x, y
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Identity(suite=0x{:02x}, wire={})",
            self.suite(),
            crate::hexmod::encode(&self.wire_public())
        )
    }
}

/// Build a P-256 secret key from 32 big-endian bytes (vector fixtures and
/// ephemeral reconstruction). Rejects zero / non-canonical scalars.
fn p256_secret(b: &[u8; 32]) -> Result<P256SecretKey> {
    let ga: GenericArray<u8, p256::U32> = GenericArray::clone_from_slice(b);
    P256SecretKey::from_bytes(&ga).map_err(|e| QuackError::Key(format!("p256 secret: {e}")))
}

/// ECDH from a P-256 static secret against a SEC1-encoded peer point.
fn shared_p256(sk: &P256SecretKey, peer_full: &[u8]) -> Result<[u8; 32]> {
    let point = P256PublicKey::from_sec1_bytes(peer_full)
        .map_err(|e| QuackError::Key(format!("p256 peer point: {e}")))?;
    let ss = diffie_hellman(sk.to_nonzero_scalar(), point.as_affine());
    let ssb = ss.raw_secret_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(ssb.as_slice());
    Ok(out)
}

impl Identity {
    pub fn generate(suite: u8, rng: &mut (impl CryptoRng + RngCore)) -> Result<Identity> {
        match suite {
            SUITE_X25519 => {
                let mut b = [0u8; 32];
                rng.fill_bytes(&mut b);
                let sk = X25519StaticSecret::from(b);
                let pk = X25519PublicKey::from(&sk);
                Ok(Identity::X25519(sk, pk.to_bytes()))
            }
            SUITE_P256 => {
                let mut b = [0u8; 32];
                rng.fill_bytes(&mut b);
                let sk = p256_secret(&b)?;
                let ep = sk.public_key().to_encoded_point(false);
                let x: [u8; 32] = (*ep.x().ok_or_else(|| QuackError::Key("missing x".into()))?).into();
                let y: [u8; 32] = (*ep.y().ok_or_else(|| QuackError::Key("missing y".into()))?).into();
                Ok(Identity::P256(sk, x, y))
            }
            s => Err(QuackError::Suite(s)),
        }
    }

    pub fn from_x25519_secret(b: [u8; 32]) -> Identity {
        let sk = X25519StaticSecret::from(b);
        let pk = X25519PublicKey::from(&sk);
        Identity::X25519(sk, pk.to_bytes())
    }

    pub fn suite(&self) -> u8 {
        match self {
            Identity::X25519(_, _) => SUITE_X25519,
            Identity::P256(_, _, _) => SUITE_P256,
        }
    }

    /// 32-byte wire identity (X25519 public key / P-256 x coordinate).
    pub fn wire_public(&self) -> [u8; 32] {
        match self {
            Identity::X25519(_, pk) => *pk,
            Identity::P256(_, x, _) => *x,
        }
    }

    /// Full KEM public material: X25519 -> wire bytes; P-256 -> uncompressed SEC1 point.
    pub fn full_public(&self) -> Vec<u8> {
        match self {
            Identity::X25519(_, pk) => pk.to_vec(),
            Identity::P256(_, x, y) => {
                let mut v = Vec::with_capacity(65);
                v.push(0x04);
                v.extend_from_slice(x);
                v.extend_from_slice(y);
                v
            }
        }
    }

    /// Shared secret (32 bytes) with a peer full public point.
    /// X25519: peer_full = 32-byte wire key. P-256: encoded point (33/65 bytes).
    pub fn shared_with(&self, peer_full: &[u8]) -> Result<[u8; 32]> {
        match self {
            Identity::X25519(sk, _) => {
                if peer_full.len() != 32 {
                    return Err(QuackError::Key("x25519 peer key must be 32 bytes".into()));
                }
                let pk = X25519PublicKey::from(<[u8; 32]>::try_from(peer_full).unwrap());
                Ok(*sk.diffie_hellman(&pk).as_bytes())
            }
            Identity::P256(sk, _, _) => shared_p256(sk, peer_full),
        }
    }

    /// Fresh ephemeral keypair: returns (private material, public material per suite).
    pub fn ephemeral(&self, rng: &mut (impl CryptoRng + RngCore)) -> Result<(Vec<u8>, Vec<u8>)> {
        match self {
            Identity::X25519(_, _) => {
                let mut b = [0u8; 32];
                rng.fill_bytes(&mut b);
                let esk = X25519StaticSecret::from(b);
                Ok((b.to_vec(), X25519PublicKey::from(&esk).to_bytes().to_vec()))
            }
            Identity::P256(_, _, _) => {
                let mut b = [0u8; 32];
                rng.fill_bytes(&mut b);
                let sk = p256_secret(&b)?;
                let epk = sk.public_key().to_encoded_point(false);
                Ok((b.to_vec(), epk.as_bytes().to_vec()))
            }
        }
    }

    /// ECDH with our ephemeral private material against a peer public point.
    pub fn shared_ephemeral(&self, our_eph_priv: &[u8], peer_full: &[u8]) -> Result<[u8; 32]> {
        match self {
            Identity::X25519(_, _) => {
                if our_eph_priv.len() != 32 || peer_full.len() != 32 {
                    return Err(QuackError::Key("x25519 ephemeral shape".into()));
                }
                let esk = X25519StaticSecret::from(<[u8; 32]>::try_from(our_eph_priv).unwrap());
                let pk = X25519PublicKey::from(<[u8; 32]>::try_from(peer_full).unwrap());
                Ok(*esk.diffie_hellman(&pk).as_bytes())
            }
            Identity::P256(_, _, _) => {
                if our_eph_priv.len() != 32 {
                    return Err(QuackError::Key("p256 ephemeral shape".into()));
                }
                let mut b = [0u8; 32];
                b.copy_from_slice(our_eph_priv);
                let sk = p256_secret(&b)?;
                shared_p256(&sk, peer_full)
            }
        }
    }

    /// Export the raw private scalar for persistence (X25519 suite only).
    pub fn secret_x25519(&self) -> Option<[u8; 32]> {
        match self {
            Identity::X25519(sk, _) => Some(sk.to_bytes()),
            Identity::P256(_, _, _) => None,
        }
    }

    /// Export the raw private scalar for persistence (P-256 suite only).
    pub fn secret_p256(&self) -> Option<[u8; 32]> {
        match self {
            Identity::X25519(_, _) => None,
            Identity::P256(sk, _, _) => {
                let g = sk.to_bytes();
                let mut out = [0u8; 32];
                out.copy_from_slice(&g);
                Some(out)
            }
        }
    }

    /// Rebuild an identity from persisted material, verifying the wire key
    /// matches the secret. The y coordinate is required for P-256 (full
    /// point rebuild); pass None for X25519.
    pub fn import(
        suite: u8,
        secret: &[u8; 32],
        wire: &[u8; 32],
        y: Option<&[u8; 32]>,
    ) -> Result<Identity> {
        match suite {
            SUITE_X25519 => {
                let id = Identity::from_x25519_secret(*secret);
                if id.wire_public() != *wire {
                    return Err(QuackError::Key("x25519 import: wire mismatch".into()));
                }
                Ok(id)
            }
            SUITE_P256 => {
                let y = y.ok_or_else(|| QuackError::Key("p256 import: missing y".into()))?;
                let sk = p256_secret(secret)?;
                let ep = sk.public_key().to_encoded_point(false);
                let x: [u8; 32] = (*ep.x().ok_or_else(|| QuackError::Key("missing x".into()))?).into();
                if x != *wire {
                    return Err(QuackError::Key("p256 import: wire mismatch".into()));
                }
                Ok(Identity::P256(sk, x, *y))
            }
            s => Err(QuackError::Suite(s)),
        }
    }
}

/// Safety-number seed: SHA-256(ik_s || ik_r), first 16 bytes (spec 6.4:
/// displayed as 8 groups of 4 hex chars).
pub fn fingerprint_seed(ik_s: &[u8; 32], ik_r: &[u8; 32]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(ik_s);
    h.update(ik_r);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Display form: 8 groups of 4 hex chars, e.g. "a1b2 c3d4 e5f6 0708 ...".
pub fn fingerprint_display(seed: &[u8; 16]) -> String {
    let hex = crate::hexmod::encode(seed);
    let mut out = String::with_capacity(39);
    for i in 0..8 {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&hex[i * 4..i * 4 + 4]);
    }
    out
}
