//! HKDF-SHA256 key schedule helpers — exact match to spec/PROTOCOL.md sections 3-5.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

pub const LABEL_MSG: &[u8] = b"QUACK-V1-MSG";
pub const LABEL_CHAIN: &[u8] = b"QUACK-V1-CHAIN";
pub const LABEL_CHAIN_A2B: &[u8] = b"QUACK-V1-CHAIN-A2B";
pub const LABEL_CHAIN_B2A: &[u8] = b"QUACK-V1-CHAIN-B2A";

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn salt_init() -> [u8; 32] {
    sha256(&[b"QUACK-V1-INIT-SALT"])
}

pub fn salt_rekey() -> [u8; 32] {
    sha256(&[b"QUACK-V1-REKEY-SALT"])
}

/// HKDF-SHA256 expand to exactly 32 bytes (always a valid length).
pub fn hkdf32(ikm: &[u8], salt: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn be64(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

/// msg_key_i = HKDF(chain_i, chain_i, "QUACK-V1-MSG" || BE64(i), 32)
pub fn msg_key(chain: &[u8; 32], counter: u64) -> [u8; 32] {
    let mut info = Vec::with_capacity(16);
    info.extend_from_slice(LABEL_MSG);
    info.extend_from_slice(&be64(counter));
    hkdf32(chain, chain, &info)
}

/// chain_{i+1} = HKDF(chain_i, chain_i, "QUACK-V1-CHAIN" || BE64(i), 32)
pub fn chain_advance(chain: &[u8; 32], counter: u64) -> [u8; 32] {
    let mut info = Vec::with_capacity(16);
    info.extend_from_slice(LABEL_CHAIN);
    info.extend_from_slice(&be64(counter));
    hkdf32(chain, chain, &info)
}

/// Initial per-direction chain from a root key.
pub fn chain_from_root(root: &[u8; 32], a2b: bool) -> [u8; 32] {
    let label: &[u8] = if a2b { LABEL_CHAIN_A2B } else { LABEL_CHAIN_B2A };
    hkdf32(root, root, label)
}

/// Session root from the initial key-agreement material.
pub fn root_from_ikm(ikm: &[u8], ik_self: &[u8; 32], ik_peer: &[u8; 32]) -> [u8; 32] {
    let info = sha256(&[&ik_self[..], &ik_peer[..]]);
    hkdf32(ikm, &salt_init(), &info)
}

/// root' = HKDF(ikm_r, salt = SHA256("QUACK-V1-REKEY-SALT"), info = root_old, 32)
pub fn rekey_root(ikm_r: &[u8], root_old: &[u8; 32]) -> [u8; 32] {
    hkdf32(ikm_r, &salt_rekey(), root_old)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn labels_are_stable() {
        assert_eq!(LABEL_MSG, b"QUACK-V1-MSG");
        assert_eq!(salt_init(), sha256(&[b"QUACK-V1-INIT-SALT"]));
    }
}
