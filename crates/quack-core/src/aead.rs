//! AEAD seal/open for both suites. Wire ciphertext encoding: ct || tag(16).

use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};

use crate::error::{QuackError, Result};
use crate::keys::{SUITE_P256, SUITE_X25519};

pub const TAG_LEN: usize = 16;

pub fn seal(suite: u8, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let payload = Payload { msg: pt, aad };
    match suite {
        SUITE_X25519 => {
            let c = ChaCha20Poly1305::new(key.into());
            c.encrypt(nonce.into(), payload).map_err(|_| QuackError::Decryption)
        }
        SUITE_P256 => {
            let c = Aes256Gcm::new(key.into());
            c.encrypt(nonce.into(), payload).map_err(|_| QuackError::Decryption)
        }
        s => Err(QuackError::Suite(s)),
    }
}

pub fn open(suite: u8, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct_tag: &[u8]) -> Result<Vec<u8>> {
    if ct_tag.len() < TAG_LEN {
        return Err(QuackError::Decryption);
    }
    match suite {
        SUITE_X25519 => {
            let c = ChaCha20Poly1305::new(key.into());
            c.decrypt(nonce.into(), Payload { msg: ct_tag, aad }).map_err(|_| QuackError::Decryption)
        }
        SUITE_P256 => {
            let c = Aes256Gcm::new(key.into());
            c.decrypt(nonce.into(), Payload { msg: ct_tag, aad }).map_err(|_| QuackError::Decryption)
        }
        s => Err(QuackError::Suite(s)),
    }
}
