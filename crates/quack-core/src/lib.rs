//! QuackSecure core protocol library.
//!
//! Implements QUACK WireSpec v1: X25519 / P-256 identities, HKDF-SHA256 key
//! schedule, per-direction message-key ratchets, ChaCha20-Poly1305 or
//! AES-256-GCM AEAD, and the envelope format in spec/PROTOCOL.md.
#![deny(unsafe_code)]

pub mod aead;
pub mod appmsg;
pub mod envelope;
pub mod error;
pub mod hexmod;
pub mod kdf;
pub mod keys;
pub mod ratchet;
pub mod session;

pub use appmsg::{AppMessage, ReactRef, StickerRef};
pub use envelope::{Envelope, Typ, AAD_LEN, HEADER_LEN, VERSION, MAX_ENVELOPE};
pub use error::{QuackError, Result};
pub use keys::Identity;
pub use session::{Role, Session};
