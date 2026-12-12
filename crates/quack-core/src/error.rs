use thiserror::Error;

pub type Result<T> = std::result::Result<T, QuackError>;

#[derive(Debug, Error)]
pub enum QuackError {
    #[error("invalid envelope: {0}")]
    Envelope(String),
    #[error("unsupported cipher suite: 0x{0:02x} (v1 supports 0x01 X25519+ChaCha20Poly1305 and 0x02 P-256+AES-GCM)")]
    Suite(u8),
    #[error("unknown message type: 0x{0:02x}")]
    Type(u8),
    #[error("AEAD decryption failed: wrong key, tampered ciphertext, or stale counter")]
    Decryption,
    #[error("replayed or out-of-window message counter {0}")]
    Replay(u64),
    #[error("session not established yet")]
    NotReady,
    #[error("identity/key error: {0}")]
    Key(String),
    #[error("hex decode: {0}")]
    Hex(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}


