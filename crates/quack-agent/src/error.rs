//! Mesh error type.
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MeshError {
    #[error("quack: {0}")]
    Quack(#[from] quack_core::error::QuackError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("mesh: {0}")]
    Mesh(String),
    #[error("hex: {0}")]
    Hex(String),
}

pub type Result<T> = std::result::Result<T, MeshError>;

impl MeshError {
    pub fn mesh(msg: impl Into<String>) -> MeshError {
        MeshError::Mesh(msg.into())
    }
}
